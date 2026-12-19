"""Recovery lock and the shipper/recovery handshake marker."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from sentinel_shipper import recovery_lock as rl

BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


# --- recovery_lock ---------------------------------------------------------------

def test_lock_creates_state_dir_and_lock_file(tmp_path):
    state = tmp_path / "a" / "state"
    with rl.recovery_lock(state):
        assert (state / "recovery.lock").exists()


def test_second_holder_times_out_while_first_holds(tmp_path):
    with rl.recovery_lock(tmp_path):
        with pytest.raises(TimeoutError, match="recovery lock timeout"):
            with rl.recovery_lock(tmp_path, timeout=0.2):
                pytest.fail("must not enter while the lock is held")


def test_lock_is_reusable_after_release(tmp_path):
    with rl.recovery_lock(tmp_path):
        pass
    with rl.recovery_lock(tmp_path, timeout=0.2):
        pass


def test_lock_is_released_when_the_body_raises(tmp_path):
    with pytest.raises(ValueError):
        with rl.recovery_lock(tmp_path):
            raise ValueError("boom")
    with rl.recovery_lock(tmp_path, timeout=0.2):  # not stuck behind the failed holder
        pass


def test_failed_acquire_does_not_release_the_holders_lock(tmp_path):
    with rl.recovery_lock(tmp_path):
        with pytest.raises(TimeoutError):
            with rl.recovery_lock(tmp_path, timeout=0.1):
                pass
        with pytest.raises(TimeoutError):  # the first holder still owns it
            with rl.recovery_lock(tmp_path, timeout=0.1):
                pass


# --- process_start_ticks -----------------------------------------------------------

def fake_proc(monkeypatch, files: dict[str, str]):
    real = Path.read_text

    def read_text(self, *a, **k):
        if str(self) in files:
            return files[str(self)]
        if str(self).startswith("/proc"):
            raise FileNotFoundError(str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", read_text)


def stat_line(pid: int, comm: str) -> str:
    # fields 3..52; field 22 (starttime) is the 20th value after the command name
    return f"{pid} ({comm}) " + " ".join(f"f{n}" for n in range(3, 53))


def test_start_ticks_is_field_22(monkeypatch):
    fake_proc(monkeypatch, {"/proc/42/stat": stat_line(42, "sentinel-shipper")})
    assert rl.process_start_ticks(42) == "f22"


def test_start_ticks_survives_parentheses_and_spaces_in_the_command_name(monkeypatch):
    fake_proc(monkeypatch, {"/proc/7/stat": stat_line(7, "evil) S 1 (name")})
    assert rl.process_start_ticks(7) == "f22"


def test_start_ticks_for_a_missing_process_raises(monkeypatch):
    fake_proc(monkeypatch, {})
    with pytest.raises(FileNotFoundError):
        rl.process_start_ticks(999999)


# --- handshake ---------------------------------------------------------------------

@pytest.fixture
def as_pid_one(monkeypatch):
    """Pretend to be PID 1 in a container with a known boot id and start time."""
    fake_proc(monkeypatch, {BOOT_ID_PATH: "boot-aaaa\n"})
    monkeypatch.setattr(rl, "process_start_ticks", lambda pid: "12345")
    monkeypatch.setattr(os, "getpid", lambda: 1)


def read_marker(state: Path) -> dict:
    return json.loads((state / "recovery-protocol.json").read_text())


def test_handshake_roundtrip(tmp_path, as_pid_one):
    rl.write_handshake(tmp_path)
    assert read_marker(tmp_path) == {"protocol": 1, "pid": 1, "start_ticks": "12345", "boot_id": "boot-aaaa"}
    rl.check_handshake(tmp_path)  # does not raise


def test_handshake_file_is_private_and_leaves_no_temp_files(tmp_path, as_pid_one):
    rl.write_handshake(tmp_path)
    marker = tmp_path / "recovery-protocol.json"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["recovery-protocol.json"]


def test_handshake_is_replaced_not_appended(tmp_path, as_pid_one, monkeypatch):
    rl.write_handshake(tmp_path)
    monkeypatch.setattr(rl, "process_start_ticks", lambda pid: "99999")
    rl.write_handshake(tmp_path)
    assert read_marker(tmp_path)["start_ticks"] == "99999"
    assert len(list(tmp_path.iterdir())) == 1


@pytest.mark.parametrize("field,value", [
    ("protocol", 2),
    ("pid", 4242),
    ("start_ticks", "11111"),
    ("boot_id", "boot-bbbb"),
])
def test_handshake_rejects_each_mismatch(tmp_path, as_pid_one, field, value):
    rl.write_handshake(tmp_path)
    marker = read_marker(tmp_path)
    marker[field] = value
    (tmp_path / "recovery-protocol.json").write_text(json.dumps(marker))
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)


def test_handshake_rejects_a_marker_missing_a_field(tmp_path, as_pid_one):
    rl.write_handshake(tmp_path)
    marker = read_marker(tmp_path)
    del marker["boot_id"]
    (tmp_path / "recovery-protocol.json").write_text(json.dumps(marker))
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)


def test_handshake_missing_or_corrupt_marker_fails_closed(tmp_path, as_pid_one):
    with pytest.raises(FileNotFoundError):
        rl.check_handshake(tmp_path)
    (tmp_path / "recovery-protocol.json").write_text("{not json")
    with pytest.raises(ValueError):  # json.JSONDecodeError is a ValueError
        rl.check_handshake(tmp_path)


def test_handshake_from_a_different_process_is_rejected(tmp_path, monkeypatch):
    """A marker written by a shipper that is not PID 1 can never match the running container."""
    fake_proc(monkeypatch, {BOOT_ID_PATH: "boot-aaaa\n"})
    monkeypatch.setattr(rl, "process_start_ticks", lambda pid: "12345")
    monkeypatch.setattr(os, "getpid", lambda: 777)
    rl.write_handshake(tmp_path)
    monkeypatch.setattr(os, "getpid", lambda: 1)
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)
