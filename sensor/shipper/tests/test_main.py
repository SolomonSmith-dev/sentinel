"""The `sentinel-shipper` entrypoint: config refusal, one real tick, failure handling, shutdown."""

from __future__ import annotations

import gzip
import json
import logging
import signal

import httpx
import pytest
import respx

from conftest import FIXTURES, SALT, T0, TOKEN, window_dict, write_window_file

from sentinel_shipper import main as main_mod
from sentinel_shipper.pipeline import Pipeline
from sentinel_shipper.queue import DiskQueue

INGEST = "https://sentinel.example.test/api/ingest"
ENV_NAMES = ("SENTINEL_TOKEN", "SENTINEL_TOKEN_FILE", "SENTINEL_SALT", "SENTINEL_SALT_FILE",
             "SENTINEL_API", "SENTINEL_ML", "SENTINEL_RETRAIN_AT", "SENTINEL_WAN_IP",
             "SENTINEL_SENSOR_ID", "SENTINEL_INTERVAL_S")


@pytest.fixture(autouse=True)
def restore_signal_handlers():
    """main() installs SIGTERM/SIGINT handlers; put the originals back."""
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    yield
    for sig, handler in saved.items():
        signal.signal(sig, handler)


@pytest.fixture
def env(tmp_path, monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    windows = tmp_path / "windows"
    windows.mkdir()
    monkeypatch.setenv("SENTINEL_TOKEN", TOKEN)
    monkeypatch.setenv("SENTINEL_SALT", SALT)
    monkeypatch.setenv("SENTINEL_API", "https://sentinel.example.test")
    monkeypatch.setenv("SENTINEL_ML", "off")
    monkeypatch.setenv("SENTINEL_WINDOWS_DIR", str(windows))
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SENTINEL_EVE", str(tmp_path / "eve.json"))
    monkeypatch.setenv("SENTINEL_GEO_DB", str(FIXTURES / "ip2country-v4.tsv"))
    monkeypatch.setenv("SENTINEL_OUI_DB", str(FIXTURES / "oui.csv"))
    # write_handshake reads /proc, which only Linux has. The handshake has its own tests.
    handshakes: list = []
    monkeypatch.setattr(main_mod, "write_handshake", handshakes.append)
    return {"windows": windows, "state": tmp_path / "state", "handshakes": handshakes}


def seed_minute(windows, start=T0):
    for i in range(6):
        write_window_file(windows, start + 10 * i, [window_dict(window_start=start + 10 * i)])


def test_missing_token_and_salt_refuse_to_start(env, monkeypatch, capsys):
    monkeypatch.delenv("SENTINEL_TOKEN")
    monkeypatch.delenv("SENTINEL_SALT")
    assert main_mod.main(["--once"]) == 2
    err = capsys.readouterr().err
    assert "SENTINEL_TOKEN" in err and "SENTINEL_SALT" in err
    assert not env["state"].exists()  # nothing was created before the refusal


def test_bad_retrain_time_refuses_to_start(env, monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_RETRAIN_AT", "25:99")
    assert main_mod.main(["--once"]) == 2
    assert "bad HH:MM" in capsys.readouterr().err


def test_once_ships_one_batch_and_empties_the_queue(env, caplog, monkeypatch):
    wan_ip = "203.0.113.9"
    monkeypatch.setenv("SENTINEL_WAN_IP", wan_ip)
    seed_minute(env["windows"])
    with caplog.at_level(logging.INFO), respx.mock(assert_all_called=True) as router:
        route = router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main(["--once"]) == 0
    assert route.call_count == 1
    request = route.calls.last.request
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    assert request.headers["content-encoding"] == "gzip"
    assert request.headers["user-agent"].startswith("sentinel-shipper/")
    raw = gzip.decompress(request.content)
    body = json.loads(raw)
    assert body["sensor_id"] == "sensor-01"
    assert body["windows"] and body["windows"][0]["score"] is None  # ML is off: scores are null
    assert request.headers["idempotency-key"]
    assert len(DiskQueue(env["state"])) == 0
    assert not list(env["windows"].glob("*.ndjson"))  # inputs removed once the batch is durable
    # the privacy contract: no raw MAC, IP, token or salt in what left the process
    assert b"a4:83:e7" not in raw and b"192.168" not in raw
    assert b"142.250.72.14" not in raw  # not even the remote endpoint: only country codes leave
    for secret in (TOKEN, SALT, wan_ip):
        assert secret.encode() not in raw and secret not in request.content.decode("latin-1")
        assert secret not in caplog.text
    assert "starting" in caplog.text and "stopped" in caplog.text
    assert env["handshakes"] == [env["state"]]  # the recovery handshake is written under the lock, once


def test_unreachable_api_keeps_the_batch_for_the_next_run(env):
    seed_minute(env["windows"])
    with respx.mock() as router:
        router.post(INGEST).mock(side_effect=httpx.ConnectError("down"))
        assert main_mod.main(["--once"]) == 0
    assert len(DiskQueue(env["state"])) == 1  # durable: nothing lost while offline
    with respx.mock() as router:
        route = router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main(["--once"]) == 0
    assert route.call_count == 1
    assert len(DiskQueue(env["state"])) == 0


def test_a_failing_tick_is_logged_and_does_not_crash(env, monkeypatch, caplog):
    def boom(self, now=None):
        raise RuntimeError("tick exploded")

    monkeypatch.setattr(Pipeline, "tick", boom)
    # a batch is already queued, so a drain that wrongly ran after the failed tick would send it
    DiskQueue(env["state"]).put({"sensor_id": "sensor-01", "devices": [], "windows": [], "alerts": []}, now=1000.0)
    with caplog.at_level(logging.ERROR), respx.mock(assert_all_called=False) as router:
        route = router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main(["--once"]) == 0
    assert route.call_count == 0  # a failed tick skips that interval's drain too
    assert len(DiskQueue(env["state"])) == 1  # and the queued batch is untouched
    assert "tick failed; will retry next interval" in caplog.text


def test_the_next_interval_recovers_after_a_failed_tick(env, monkeypatch):
    seed_minute(env["windows"])
    monkeypatch.setenv("SENTINEL_INTERVAL_S", "0")
    real_tick = Pipeline.tick
    calls = []

    def flaky(self, now=None):
        calls.append(now)
        if len(calls) == 1:
            raise RuntimeError("transient")
        try:
            return real_tick(self, now)
        finally:
            if len(calls) >= 2:  # stop after the second interval, even if it failed (no endless retry)
                signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(Pipeline, "tick", flaky)
    with respx.mock() as router:
        route = router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main([]) == 0
    assert len(calls) == 2 and route.call_count == 1
    assert len(DiskQueue(env["state"])) == 0


def test_ml_on_without_a_model_still_runs_rules_and_ships(env, monkeypatch, caplog):
    monkeypatch.setenv("SENTINEL_ML", "on")  # skips the probe; there is no model.joblib yet
    seed_minute(env["windows"])
    with caplog.at_level(logging.INFO), respx.mock() as router:
        route = router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main(["--once"]) == 0
    assert "no model yet" in caplog.text
    body = json.loads(gzip.decompress(route.calls.last.request.content))
    assert body["windows"][0]["score"] is None  # null until a model is trained
    assert [a["type"] for a in body["alerts"]] == ["new_device"]  # the rules ran


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])  # `docker stop`, and Ctrl-C
def test_a_stop_signal_ends_the_loop_cleanly(env, monkeypatch, caplog, sig):
    calls = []
    real_tick = Pipeline.tick

    def tick_then_terminate(self, now=None):
        calls.append(now)
        res = real_tick(self, now)
        signal.raise_signal(sig)
        return res

    monkeypatch.setattr(Pipeline, "tick", tick_then_terminate)
    monkeypatch.setenv("SENTINEL_INTERVAL_S", "3600")  # the stop event must cut this wait short
    with caplog.at_level(logging.INFO), respx.mock(assert_all_called=False) as router:
        router.post(INGEST).mock(return_value=httpx.Response(200, json={"status": "ok"}))
        assert main_mod.main([]) == 0
    assert len(calls) == 1
    assert "stopped" in caplog.text


def test_main_reads_argv_when_not_given(env, monkeypatch):
    monkeypatch.setattr(main_mod.sys, "argv", ["sentinel-shipper", "--once"])
    monkeypatch.setenv("SENTINEL_INTERVAL_S", "0")
    ticks = []
    real_tick = Pipeline.tick

    def count_ticks(self, now=None):
        ticks.append(now)
        if len(ticks) >= 3:  # safety net: end the loop if --once was ignored
            signal.raise_signal(signal.SIGTERM)
        return real_tick(self, now)

    monkeypatch.setattr(Pipeline, "tick", count_ticks)
    with respx.mock(assert_all_called=False):
        assert main_mod.main() == 0
    assert len(ticks) == 1
