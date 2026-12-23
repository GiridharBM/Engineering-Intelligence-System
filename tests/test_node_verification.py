# SPDX-License-Identifier: Apache-2.0

"""Bounded Node.js test verification with structured JUnit evidence (ADR-094)."""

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
    NodeTestConfig,
    PytestConfig,
    PytestVerifier,
    node_test_profile,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

runner = CliRunner()


class ReportRunner:
    def __init__(self, report_path: Path, report: bytes, exit_code: int = 0) -> None:
        self.report_path = report_path
        self.report = report
        self.exit_code = exit_code

    def run_profile(self, project_id: str, profile_id: str, *, principal: str):
        Path(self.report_path).write_bytes(self.report)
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
    def __init__(self, tmp_path: Path, *, allow_policy: bool = True) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.node = tmp_path / "node.exe"
        self.node.write_bytes(b"approved-node")
        self.digest = hashlib.sha256(b"approved-node").hexdigest()
        self.database = SqliteDatabase(tmp_path / "eis.sqlite3")
        rules = (
            [
                {
                    "id": "verify",
                    "principal": "agent:eis.primary",
                    "action": "project.verify",
                    "resource": "project:demo",
                    "effect": "allow",
                }
            ]
            if allow_policy
            else []
        )
        self.policy = PolicyService(
            PolicyEngine(
                Policy.from_dict({"version": "m7-node-v1", "default": "deny", "rules": rules})
            ),
            SqlitePolicyDecisionSink(self.database),
        )
        self.store = SqliteVerificationStore(self.database)
        self.now = int(time.time() * 1000)

    def run(self, report: bytes, exit_code: int = 0, *, digest: str | None = None):
        verifier = PytestVerifier(
            runner_factory=lambda exe, report_path: ReportRunner(report_path, report, exit_code),
            policy=self.policy,
            store=self.store,
            config=PytestConfig(
                executable=self.node,
                approved_sha256=self.digest if digest is None else digest,
            ),
            runner_kind="node-test",
        )
        return verifier.run("demo", now_ms=self.now)


def _suite(*cases: str) -> bytes:
    return f"<testsuite>{''.join(cases)}</testsuite>".encode()


def test_node_verifier_evidence_mapping(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    record = fixture.run(_suite("<testcase/>", "<testcase/>"))
    assert record.status == "completed" and record.reason_code == "tests_passed"
    tests = fixture.store.get_test_results(record.run_id)
    assert tests is not None and (tests.total, tests.passed) == (2, 2)

    failed = fixture.run(_suite("<testcase><failure/></testcase>"), 1)
    assert failed.status == "failed" and failed.reason_code == "tests_failed"

    inconsistent = fixture.run(_suite("<testcase><failure/></testcase>"), 0)
    assert inconsistent.status == "failed" and inconsistent.reason_code == "tests_failed"

    skipped = fixture.run(_suite("<testcase><skipped/></testcase>"))
    assert skipped.status == "failed" and skipped.reason_code == "all_tests_skipped"

    empty = fixture.run(b"<testsuites></testsuites>")
    assert empty.status == "failed" and empty.reason_code == "no_tests"


def test_node_verifier_rejects_bad_reports_and_interpreters(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    for report in (b"not-xml", b'<!DOCTYPE x [<!ENTITY y "z">]><testsuite/>'):
        record = fixture.run(report)
        assert record.status == "failed"
        assert record.reason_code in {"invalid_output", "unsafe_xml"}
    unapproved = fixture.run(_suite("<testcase/>"), digest="f" * 64)
    assert unapproved.reason_code == "scanner_unapproved"
    missing = PytestVerifier(
        runner_factory=lambda exe, report: ReportRunner(report, _suite("<testcase/>")),
        policy=fixture.policy,
        store=fixture.store,
        config=PytestConfig(executable=tmp_path / "absent", approved_sha256=fixture.digest),
        runner_kind="node-test",
    )
    assert missing.run("demo", now_ms=fixture.now).reason_code == "scanner_unavailable"


def test_node_verifier_policy_denial_and_cli_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    denied = _Fixture(tmp_path / "denied", allow_policy=False)
    record = denied.run(_suite("<testcase/>"))
    assert record.reason_code == "policy_denied"

    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.delenv("EIS_NODE_PATH", raising=False)
    monkeypatch.delenv("EIS_NODE_SHA256", raising=False)
    result = runner.invoke(app, ["verify", "demo", "--scanner", "node"])
    assert result.exit_code == 1
    assert "verification_error: scanner_unavailable" in result.output


def test_node_profile_is_fixed(tmp_path: Path) -> None:
    report = tmp_path / "report.xml"
    profile = node_test_profile(
        NodeTestConfig(executable=tmp_path / "node.exe", approved_sha256="a" * 64), report
    )
    assert "--test" in profile.argv and "--test-reporter=junit" in profile.argv
    assert profile.argv[profile.argv.index("--test-reporter-destination") + 1] == str(report)
    assert not any(item in profile.argv for item in ("install", "npm", "run", "exec"))
