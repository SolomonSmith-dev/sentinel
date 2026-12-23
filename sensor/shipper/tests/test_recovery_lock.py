"""Recovery lock and the shipper/recovery handshake marker."""

from __future__ import annotations

import json
import os
import stat
import threading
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


def test_waiter_acquires_once_the_holder_releases(tmp_path):
    entered, release, done = threading.Event(), threading.Event(), threading.Event()

    def holder():
        with rl.recovery_lock(tmp_path):
            entered.set()
            release.wait(10)
        done.set()

    thread = threading.Thread(target=holder, daemon=True)
    thread.start()
    assert entered.wait(10)
    timer = threading.Timer(0.3, release.set)
    timer.daemon = True
    timer.start()
    try:
        with rl.recovery_lock(tmp_path, timeout=10):  # blocks, retries, then gets it
            # mutual exclusion: the holder let go before this waiter was admitted
            assert release.is_set()
    finally:
        timer.cancel()
        release.set()
    assert done.wait(10)
    thread.join(10)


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
def proc(monkeypatch):
    """A fake /proc with a known boot id. Records which pids process_start_ticks is asked about."""
    fake_proc(monkeypatch, {BOOT_ID_PATH: "boot-aaaa\n"})
    asked: list[int] = []

    def start_ticks(pid: int) -> str:
        asked.append(pid)
        return "12345"

    monkeypatch.setattr(rl, "process_start_ticks", start_ticks)
    return asked


def marker_file(state: Path, **override) -> None:
    """A marker as the running container's shipper (PID 1) would have written it."""
    marker = {"protocol": 1, "pid": 1, "start_ticks": "12345", "boot_id": "boot-aaaa", **override}
    (state / "recovery-protocol.json").write_text(json.dumps(marker))


def read_marker(state: Path) -> dict:
    return json.loads((state / "recovery-protocol.json").read_text())


def test_write_handshake_records_this_process(tmp_path, proc):
    rl.write_handshake(tmp_path)
    assert read_marker(tmp_path) == {"protocol": 1, "pid": os.getpid(), "start_ticks": "12345",
                                     "boot_id": "boot-aaaa"}
    assert proc == [os.getpid()]  # start ticks come from this process, not a hardcoded pid


def test_write_handshake_file_is_private_and_leaves_no_temp_files(tmp_path, proc):
    rl.write_handshake(tmp_path)
    marker = tmp_path / "recovery-protocol.json"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["recovery-protocol.json"]


def test_write_handshake_replaces_an_existing_marker(tmp_path, proc, monkeypatch):
    marker_file(tmp_path, start_ticks="stale")
    rl.write_handshake(tmp_path)
    assert read_marker(tmp_path)["start_ticks"] == "12345"
    assert len(list(tmp_path.iterdir())) == 1


def test_check_accepts_the_container_init_process(tmp_path, proc):
    marker_file(tmp_path)
    rl.check_handshake(tmp_path)  # does not raise
    assert proc == [1]  # it verifies PID 1, the running shipper, not the checking process


@pytest.mark.parametrize("field,value", [
    ("protocol", 2),
    ("pid", 4242),
    ("start_ticks", "11111"),
    ("boot_id", "boot-bbbb"),
])
def test_check_rejects_each_mismatch(tmp_path, proc, field, value):
    marker_file(tmp_path, **{field: value})
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)


def test_check_rejects_a_marker_missing_a_field(tmp_path, proc):
    marker_file(tmp_path)
    marker = read_marker(tmp_path)
    del marker["boot_id"]
    (tmp_path / "recovery-protocol.json").write_text(json.dumps(marker))
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)


def test_check_missing_or_corrupt_marker_fails_closed(tmp_path, proc):
    with pytest.raises(FileNotFoundError):
        rl.check_handshake(tmp_path)
    (tmp_path / "recovery-protocol.json").write_text("{not json")
    with pytest.raises(ValueError):  # json.JSONDecodeError is a ValueError
        rl.check_handshake(tmp_path)


def test_marker_from_the_test_process_is_not_accepted_as_the_container(tmp_path, proc):
    """The pytest process is not PID 1, so the marker it writes can never match the running container."""
    assert os.getpid() != 1
    rl.write_handshake(tmp_path)
    with pytest.raises(ValueError, match="handshake mismatch"):
        rl.check_handshake(tmp_path)
