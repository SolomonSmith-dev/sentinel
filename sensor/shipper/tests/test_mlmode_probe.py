"""Probe failure details and SENTINEL_ML parsing edge cases (the SIGILL fallback path)."""

from __future__ import annotations

import logging
import subprocess

import pytest

from sentinel_shipper import mlmode


def completed(returncode: int, stderr: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["x"], returncode, b"", stderr)


def patch_run(monkeypatch, result=None, exc=None):
    def run(*a, **k):
        if exc is not None:
            raise exc
        return result

    monkeypatch.setattr(mlmode.subprocess, "run", run)


def test_probe_ok(monkeypatch):
    patch_run(monkeypatch, completed(0))
    assert mlmode.probe_ml() == (True, "ok")


def test_probe_timeout_detail_names_the_limit(monkeypatch):
    patch_run(monkeypatch, exc=subprocess.TimeoutExpired("x", 5))
    assert mlmode.probe_ml(timeout_s=5) == (False, "probe timed out after 5s")


def test_probe_that_cannot_start_reports_the_error_type_only(monkeypatch):
    patch_run(monkeypatch, exc=FileNotFoundError("/secret/path/python"))
    ok, detail = mlmode.probe_ml()
    assert ok is False and detail == "probe could not start (FileNotFoundError)"
    assert "/secret/path" not in detail


@pytest.mark.parametrize("rc,name", [(-4, "SIGILL"), (-9, "SIGKILL"), (-11, "SIGSEGV"), (-6, "SIGABRT")])
def test_probe_killed_by_signal_is_named(monkeypatch, rc, name):
    patch_run(monkeypatch, completed(rc))
    assert mlmode.probe_ml() == (False, f"probe killed by {name}")


def test_probe_killed_by_unknown_signal_number(monkeypatch):
    patch_run(monkeypatch, completed(-250))
    assert mlmode.probe_ml() == (False, "probe killed by signal 250")


def test_probe_nonzero_exit_reports_last_stderr_line(monkeypatch):
    patch_run(monkeypatch, completed(1, b"Traceback (most recent call last):\n  File x\nImportError: no numpy\n"))
    assert mlmode.probe_ml() == (False, "probe exited 1: ImportError: no numpy")


def test_probe_nonzero_exit_with_empty_stderr(monkeypatch):
    patch_run(monkeypatch, completed(3, b"  \n"))
    assert mlmode.probe_ml() == (False, "probe exited 3")


def test_probe_stderr_that_is_not_utf8_does_not_crash(monkeypatch):
    patch_run(monkeypatch, completed(2, b"bad \xff\xfe bytes"))
    ok, detail = mlmode.probe_ml()
    assert ok is False and detail.startswith("probe exited 2: bad ")


def test_probe_runs_a_child_python_with_the_probe_code(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"], seen["kw"] = cmd, kw
        return completed(0)

    monkeypatch.setattr(mlmode.subprocess, "run", run)
    mlmode.probe_ml(timeout_s=7)
    assert seen["cmd"][1] == "-c" and seen["cmd"][2] == mlmode.PROBE_CODE
    assert seen["kw"]["timeout"] == 7 and seen["kw"]["capture_output"] is True


def test_probe_code_imports_every_ml_dependency_and_fits():
    for needle in ("numpy", "scipy", "sklearn.ensemble", "joblib", "IsolationForest", ".fit(", "score_samples"):
        assert needle in mlmode.PROBE_CODE


# --- SENTINEL_ML parsing -------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("", "auto"), ("   ", "auto"), ("ON", "on"), (" On ", "on"), ("Off", "off"), ("auto", "auto"),
])
def test_ml_mode_normalizes_case_and_blank(raw, expected):
    assert mlmode.ml_mode({"SENTINEL_ML": raw}) == expected


def test_ml_mode_reads_the_process_environment(monkeypatch):
    monkeypatch.setenv("SENTINEL_ML", "off")
    assert mlmode.ml_mode() == "off"
    monkeypatch.delenv("SENTINEL_ML")
    assert mlmode.ml_mode() == "auto"


def test_invalid_mode_warns_and_uses_auto(caplog):
    with caplog.at_level(logging.WARNING):
        assert mlmode.ml_mode({"SENTINEL_ML": "maybe"}) == "auto"
    assert "not auto|on|off" in caplog.text


def test_auto_with_failed_probe_logs_the_reason_and_the_override(monkeypatch, caplog):
    patch_run(monkeypatch, completed(1, b"ImportError: cannot import name x\n"))
    with caplog.at_level(logging.WARNING):
        assert mlmode.ml_enabled({"SENTINEL_ML": "auto"}) is False
    assert "ML DISABLED: probe exited 1: ImportError: cannot import name x" in caplog.text
    assert "SENTINEL_ML=on" in caplog.text


def test_invalid_mode_still_probes_like_auto(monkeypatch):
    calls = []
    monkeypatch.setattr(mlmode.subprocess, "run", lambda *a, **k: calls.append(1) or completed(0))
    assert mlmode.ml_enabled({"SENTINEL_ML": "garbage"}) is True
    assert calls == [1]
