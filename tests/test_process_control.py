# SPDX-License-Identifier: Apache-2.0

"""Hardened T1 process-tree termination and platform limitation reporting (ADR-086)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.core.execution import CommandProfile, _ProcessControl, _run_limited

SECRET = "PROCESS-SECRET-SENTINEL"
TREE_SCRIPT = (
    "import subprocess, sys, time\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
    "print(child.pid, flush=True)\n"
    "time.sleep(120)\n"
)
runner = CliRunner()


def _alive(pid: int) -> bool:
    if os.name == "nt":
        output = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        return str(pid) in output
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _wait_dead(pid: int, seconds: float = 8.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.2)
    return not _alive(pid)


def test_timeout_terminates_the_process_tree(tmp_path: Path) -> None:
    profile = CommandProfile(
        profile_id="tree",
        argv=(sys.executable, "-c", TREE_SCRIPT),
        timeout_seconds=5,
        output_cap_bytes=4096,
    )
    result = _run_limited(profile, tmp_path, run_id="run_" + "a" * 32)
    assert result.timed_out is True
    assert result.error_code == "timeout"
    assert result.status == "failed"
    pid = int(result.stdout.split()[0])
    assert _wait_dead(pid), f"grandchild {pid} outlived the operation"


def test_output_overflow_is_bounded_and_terminates(tmp_path: Path) -> None:
    profile = CommandProfile(
        profile_id="flood",
        argv=(sys.executable, "-c", "print('x' * 200000)"),
        timeout_seconds=30,
        output_cap_bytes=1024,
    )
    result = _run_limited(profile, tmp_path, run_id="run_" + "b" * 32)
    assert result.truncated is True
    assert len(result.stdout) <= 1024
    assert result.error_code in {"output_truncated", "process_cleanup_failed"}
    assert result.status == "failed"


def test_cleanup_failure_is_reported_with_a_safe_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    method = "_terminate_windows" if os.name == "nt" else "_terminate_posix"
    original = getattr(_ProcessControl, method)

    def failing(self: _ProcessControl, *args: object) -> str | None:
        original(self, *args)
        return "process_cleanup_failed"

    monkeypatch.setattr(_ProcessControl, method, failing)
    profile = CommandProfile(
        profile_id="slow",
        argv=(sys.executable, "-c", "import time; time.sleep(30)"),
        timeout_seconds=1,
        output_cap_bytes=1024,
    )
    result = _run_limited(profile, tmp_path, run_id="run_" + "c" * 32)
    assert result.status == "failed"
    assert result.error_code == "process_cleanup_failed"


def test_unavailable_executable_raises(tmp_path: Path) -> None:
    profile = CommandProfile(
        profile_id="missing",
        argv=(str(tmp_path / "does-not-exist.exe"),),
        timeout_seconds=5,
        output_cap_bytes=1024,
    )
    with pytest.raises(FileNotFoundError):
        _run_limited(profile, tmp_path, run_id="run_" + "d" * 32)


def test_environment_scrubbing_and_fixed_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_TEST_SECRET", SECRET)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET)
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)
    monkeypatch.setenv("HOME", SECRET)
    script = (
        "import json, os, sys; print(json.dumps({"
        "'argv': sys.argv, "
        "'secret': os.environ.get('EIS_TEST_SECRET', ''), "
        "'aws': os.environ.get('AWS_SECRET_ACCESS_KEY', ''), "
        "'key': os.environ.get('OPENAI_API_KEY', ''), "
        "'home': os.environ.get('HOME', '')}))"
    )
    profile = CommandProfile(
        profile_id="env",
        argv=(sys.executable, "-c", script),
        timeout_seconds=30,
        output_cap_bytes=4096,
    )
    result = _run_limited(profile, tmp_path, run_id="run_" + "e" * 32)
    payload = json.loads(result.stdout)
    assert payload["argv"] == ["-c"]
    assert payload["secret"] == ""
    assert payload["aws"] == ""
    assert payload["key"] == ""
    assert payload["home"] == ""
    assert SECRET not in result.stdout.decode()
    assert SECRET not in result.stderr.decode()


def test_doctor_reports_platform_limitations_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    expected = "true" if os.name == "nt" else "false"
    assert f"t1_windows_not_a_security_boundary={expected}" in result.output
    assert "platform=" in result.output
    if os.name == "nt":
        assert "T1 is not a security boundary on Windows" in result.output
    assert SECRET not in result.output
