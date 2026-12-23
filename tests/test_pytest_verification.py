# SPDX-License-Identifier: Apache-2.0

"""Bounded pytest verification with structured JUnit evidence (ADR-093)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from eis.core.audit_chain import AuditIntegrityError
from eis.core.execution import ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification import VerificationError, normalize_junit_xml
from eis.core.verification_runtime import PytestConfig, PytestVerifier
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

PRIVATE_TRACEBACK = "PRIVATE-TRACEBACK-SENTINEL"
PRIVATE_TEST_NAME = "test_private_name_sentinel"


class ReportRunner:
    def __init__(self, report_path: Path, report: bytes, exit_code: int = 0) -> None:
        self.report_path = report_path
        self.report = report
        self.exit_code = exit_code
        self.calls = 0

    def run_profile(self, project_id: str, profile_id: str, *, principal: str):
        self.calls += 1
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
        self.interpreter = tmp_path / "python.exe"
        self.interpreter.write_bytes(b"approved-interpreter")
        self.digest = hashlib.sha256(b"approved-interpreter").hexdigest()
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
                Policy.from_dict({"version": "m7-pytest-v1", "default": "deny", "rules": rules})
            ),
            SqlitePolicyDecisionSink(self.database),
        )
        self.store = SqliteVerificationStore(self.database)
        self.now = int(time.time() * 1000)

    def verifier(self, runner: ReportRunner, *, digest: str | None = None) -> PytestVerifier:
        return PytestVerifier(
            runner_factory=lambda exe, report: runner,
            policy=self.policy,
            store=self.store,
            config=PytestConfig(
                executable=self.interpreter,
                approved_sha256=self.digest if digest is None else digest,
            ),
        )


def _run(fixture: _Fixture, report: bytes, exit_code: int = 0):
    runner = ReportRunner(Path("unused"), report, exit_code)
    verifier = PytestVerifier(
        runner_factory=lambda exe, report_path: ReportRunner(report_path, report, exit_code),
        policy=fixture.policy,
        store=fixture.store,
        config=PytestConfig(executable=fixture.interpreter, approved_sha256=fixture.digest),
    )
    return verifier.run("demo", now_ms=fixture.now), runner.calls


def test_passing_suite_persists_counts(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    record, _ = _run(
        fixture,
        b'<testsuite time="1.0"><testcase name="a" time="0.5"/><testcase name="b"/></testsuite>',
    )
    assert record.status == "completed"
    assert record.reason_code == "tests_passed"
    tests = fixture.store.get_test_results(record.run_id)
    assert tests is not None
    assert (tests.total, tests.passed, tests.failed, tests.skipped) == (2, 2, 0, 0)


def test_failing_and_skipped_only_suites_never_pass(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    report = (
        f'<testsuite><testcase name="{PRIVATE_TEST_NAME}">'
        f"<failure>{PRIVATE_TRACEBACK}</failure></testcase></testsuite>"
    )
    failing, _ = _run(fixture, report.encode(), 1)
    assert failing.status == "failed" and failing.reason_code == "tests_failed"
    skipped, _ = _run(
        fixture,
        b'<testsuite><testcase name="a"><skipped/></testcase></testsuite>',
    )
    assert skipped.status == "failed" and skipped.reason_code == "all_tests_skipped"
    empty, _ = _run(fixture, b"<testsuites></testsuites>", 5)
    assert empty.status == "failed" and empty.reason_code == "no_tests_collected"


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (b"not-xml", "invalid_output"),
        (b'<!DOCTYPE foo [<!ENTITY x "y">]><testsuite/>', "unsafe_xml"),
        (b'<testsuite><testcase time="nan"/></testsuite>', "invalid_output"),
        (b"x" * (4 * 1024 * 1024 + 1), "output_too_large"),
    ],
)
def test_malicious_reports_are_rejected(payload: bytes, code: str) -> None:
    with pytest.raises(VerificationError) as exc:
        normalize_junit_xml(payload)
    assert exc.value.code == code


def test_missing_unapproved_or_changed_interpreter(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    missing = PytestVerifier(
        runner_factory=lambda exe, report: ReportRunner(report, b"<testsuite/>"),
        policy=fixture.policy,
        store=fixture.store,
        config=PytestConfig(executable=tmp_path / "absent", approved_sha256=fixture.digest),
    )
    assert missing.run("demo", now_ms=fixture.now).reason_code == "scanner_unavailable"
    unapproved = PytestVerifier(
        runner_factory=lambda exe, report: ReportRunner(report, b"<testsuite/>"),
        policy=fixture.policy,
        store=fixture.store,
        config=PytestConfig(executable=fixture.interpreter, approved_sha256="f" * 64),
    )
    assert unapproved.run("demo", now_ms=fixture.now).reason_code == "scanner_unapproved"


def test_policy_denial_and_audit_failure(tmp_path: Path) -> None:
    denied = _Fixture(tmp_path / "denied", allow_policy=False)
    record, _ = _run(denied, b"<testsuite/>")
    assert record.reason_code == "policy_denied"

    broken = _Fixture(tmp_path / "broken")
    from eis.storage.audit_chain import AuditChainStore

    AuditChainStore(broken.database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": "x"},
    )
    with broken.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        _run(broken, b"<testsuite/>")


def test_terminal_audit_failure_requires_explicit_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _Fixture(tmp_path)
    original = SqliteVerificationStore.record_terminal

    def fail_terminal(self: SqliteVerificationStore, *args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    monkeypatch.setattr(SqliteVerificationStore, "record_terminal", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        _run(fixture, b"<testsuite><testcase/></testsuite>")
    monkeypatch.setattr(SqliteVerificationStore, "record_terminal", original)
    restarted = SqliteVerificationStore(fixture.database)
    running = restarted.list_runs()[0]
    assert running.status == "running"
    recovered = restarted.recover_unverified(running.run_id)
    assert recovered.status == "verification_unverified"
    assert restarted.get_test_results(running.run_id) is None


def test_privacy_sentinels_absent_from_ledger_and_audit(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    report = (
        f'<testsuite><testcase name="{PRIVATE_TEST_NAME}">'
        f"<failure>{PRIVATE_TRACEBACK}</failure>"
        f"<system-out>CAPTURED-OUTPUT-SENTINEL</system-out></testcase></testsuite>"
    ).encode()
    record, _ = _run(fixture, report, 1)
    with fixture.database.connect() as connection:
        rows = [
            str(value)
            for value in connection.execute("SELECT payload_json FROM audit_events").fetchall()
        ]
        rows += [
            str(value)
            for value in connection.execute(
                "SELECT coverage_json FROM verification_run_outcomes"
            ).fetchall()
        ]
        rows += [
            str(value)
            for value in connection.execute(
                "SELECT report_sha256 FROM verification_test_results"
            ).fetchall()
        ]
    rendered = "\n".join(rows)
    for sentinel in (PRIVATE_TEST_NAME, PRIVATE_TRACEBACK, "CAPTURED-OUTPUT-SENTINEL"):
        assert sentinel not in rendered
    assert record.reason_code == "tests_failed"
