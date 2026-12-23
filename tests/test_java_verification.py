# SPDX-License-Identifier: Apache-2.0

"""Bounded Java JUnit verification with structured evidence (ADR-095)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.core.execution import ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification_runtime import (
    JavaTestConfig,
    PytestConfig,
    PytestVerifier,
    java_test_profile,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

runner = CliRunner()


class ReportRunner:
    def __init__(self, reports_dir: Path, report: bytes, exit_code: int = 0) -> None:
        self.reports_dir = reports_dir
        self.report = report
        self.exit_code = exit_code

    def run_profile(self, project_id: str, profile_id: str, *, principal: str):
        Path(self.reports_dir).mkdir(parents=True, exist_ok=True)
        (Path(self.reports_dir) / "TEST-junit.xml").write_bytes(self.report)
        return ExecutionResult(
            "run_" + "a" * 32,
            "success" if self.exit_code == 0 else "failed",
            self.exit_code,
            b"",
            b"",
            False,
            False,
            None,
        )


class _Fixture:
    def __init__(self, tmp_path: Path) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.java = tmp_path / "java.exe"
        self.java.write_bytes(b"approved-java")
        self.digest = hashlib.sha256(b"approved-java").hexdigest()
        self.jar = tmp_path / "junit.jar"
        self.jar.write_bytes(b"approved-jar")
        self.database = SqliteDatabase(tmp_path / "eis.sqlite3")
        policy = Policy.from_dict(
            {
                "version": "m7-java-v1",
                "default": "deny",
                "rules": [
                    {
                        "id": "verify",
                        "principal": "agent:eis.primary",
                        "action": "project.verify",
                        "resource": "project:demo",
                        "effect": "allow",
                    }
                ],
            }
        )
        self.policy = PolicyService(PolicyEngine(policy), SqlitePolicyDecisionSink(self.database))
        self.store = SqliteVerificationStore(self.database)
        self.now = int(time.time() * 1000)

    def run(self, report: bytes, exit_code: int = 0):
        verifier = PytestVerifier(
            runner_factory=lambda exe, reports: ReportRunner(reports, report, exit_code),
            policy=self.policy,
            store=self.store,
            config=PytestConfig(executable=self.java, approved_sha256=self.digest),
            runner_kind="java-test",
        )
        return verifier.run("demo", now_ms=self.now)


def test_java_verifier_evidence_mapping(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    record = fixture.run(
        b'<testsuite time="2.0"><testcase name="a"/><testcase name="b"/></testsuite>'
    )
    assert record.status == "completed" and record.reason_code == "tests_passed"
    tests = fixture.store.get_test_results(record.run_id)
    assert tests is not None and (tests.total, tests.passed) == (2, 2)

    failed = fixture.run(b'<testsuite><testcase name="a"><failure/></testcase></testsuite>', 1)
    assert failed.status == "failed" and failed.reason_code == "tests_failed"
    skipped = fixture.run(b'<testsuite><testcase name="a"><skipped/></testcase></testsuite>')
    assert skipped.status == "failed" and skipped.reason_code == "all_tests_skipped"
    empty = fixture.run(b"<testsuites></testsuites>")
    assert empty.status == "failed" and empty.reason_code == "no_tests"
    malformed = fixture.run(b"not-xml")
    assert malformed.status == "failed" and malformed.reason_code == "invalid_output"
    entity = fixture.run(b'<!DOCTYPE x [<!ENTITY y "z">]><testsuite/>')
    assert entity.status == "failed" and entity.reason_code == "unsafe_xml"


def test_java_profile_is_fixed_and_offline(tmp_path: Path) -> None:
    report = tmp_path / "reports"
    profile = java_test_profile(
        JavaTestConfig(
            executable=tmp_path / "java.exe",
            approved_sha256="a" * 64,
            launcher_jar=tmp_path / "junit.jar",
            launcher_jar_sha256="b" * 64,
        ),
        report,
    )
    assert profile.argv[1] == "-jar"
    assert "execute" in profile.argv and "--fail-if-no-tests" in profile.argv
    assert profile.argv[profile.argv.index("--reports-dir") + 1] == str(report)
    assert not any(item in profile.argv for item in ("mvn", "gradle", "install"))


def test_java_cli_unavailable_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    for name in (
        "EIS_JAVA_PATH",
        "EIS_JAVA_SHA256",
        "EIS_JAVA_LAUNCHER_JAR",
        "EIS_JAVA_LAUNCHER_JAR_SHA256",
    ):
        monkeypatch.delenv(name, raising=False)
    result = runner.invoke(app, ["verify", "demo", "--scanner", "java"])
    assert result.exit_code == 1
    assert "verification_error: scanner_unavailable" in result.output
