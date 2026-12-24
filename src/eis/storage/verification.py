# SPDX-License-Identifier: Apache-2.0

"""Append-only verification runs, findings and coverage with atomic audit (ADR-089)."""

from __future__ import annotations

import json
import re
import sqlite3
import time

from eis.core.verification import (
    Coverage,
    Finding,
    NormalizedTestRun,
    TerminalRunStatus,
    VerificationOutcome,
    VerificationRunRecord,
    VerificationRunStart,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_RUN_RE = re.compile(r"^vrun_[0-9a-f]{32}$")
_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RULE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CATEGORY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_EVIDENCE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_STATUSES = frozenset({"completed", "failed", "unavailable", "verification_unverified"})


def _now_ms() -> int:
    return int(time.time() * 1000)


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise ValueError("invalid_actor")


def _safe_text(value: object, pattern: re.Pattern[str], code: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(code)
    return value


def _coverage_json(coverage: Coverage) -> str:
    if not isinstance(coverage, Coverage):
        raise ValueError("invalid_coverage")
    for count in (coverage.scanned_files, coverage.skipped_files):
        if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= 1_000_000:
            raise ValueError("invalid_coverage")
    if not isinstance(coverage.truncated, bool):
        raise ValueError("invalid_coverage")
    limitations = coverage.limitations
    if not isinstance(limitations, tuple) or len(limitations) > 20:
        raise ValueError("invalid_coverage")
    for item in limitations:
        if (
            not isinstance(item, str)
            or not 1 <= len(item) <= 200
            or any(ord(char) < 0x20 for char in item)
        ):
            raise ValueError("invalid_coverage")
    payload = {
        "limitations": list(limitations),
        "scanned_files": coverage.scanned_files,
        "skipped_files": coverage.skipped_files,
        "truncated": coverage.truncated,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(encoded) > 4096:
        raise ValueError("invalid_coverage")
    return encoded


def _coverage_from_json(value: str) -> Coverage:
    try:
        data = json.loads(value)
    except ValueError:
        raise ValueError("invalid_coverage") from None
    if not isinstance(data, dict) or set(data) != {
        "limitations",
        "scanned_files",
        "skipped_files",
        "truncated",
    }:
        raise ValueError("invalid_coverage")
    limitations = data["limitations"]
    if not isinstance(limitations, list) or not all(isinstance(item, str) for item in limitations):
        raise ValueError("invalid_coverage")
    for key in ("scanned_files", "skipped_files"):
        if isinstance(data[key], bool) or not isinstance(data[key], int):
            raise ValueError("invalid_coverage")
    if not isinstance(data["truncated"], bool):
        raise ValueError("invalid_coverage")
    return Coverage(
        scanned_files=int(data["scanned_files"]),
        skipped_files=int(data["skipped_files"]),
        truncated=bool(data["truncated"]),
        limitations=tuple(limitations),
    )


def _validate_finding(finding: Finding) -> None:
    if not isinstance(finding, Finding):
        raise ValueError("invalid_finding")
    if finding.scanner not in {
        "gitleaks",
        "semgrep",
        "osv-scanner",
        "trivy",
        "pytest",
        "node-test",
        "java-test",
        "flutter-test",
        "container-build",
    }:
        raise ValueError("invalid_finding")
    _safe_text(finding.rule_id, _RULE_RE, "invalid_finding")
    if finding.severity not in _SEVERITIES:
        raise ValueError("invalid_finding")
    _safe_text(finding.category, _CATEGORY_RE, "invalid_finding")
    path = finding.file_path
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 512
        or "\\" in path
        or path.startswith("/")
        or ".." in path
    ):
        raise ValueError("invalid_finding")
    if isinstance(finding.line, bool) or not 0 <= finding.line <= 10_000_000:
        raise ValueError("invalid_finding")
    if not isinstance(finding.title, str) or not 1 <= len(finding.title) <= 200:
        raise ValueError("invalid_finding")
    _safe_text(finding.fingerprint, _HASH_RE, "invalid_finding")
    _safe_text(finding.evidence_ref, _EVIDENCE_RE, "invalid_finding")
    if finding.package is not None and not re.fullmatch(
        r"[A-Za-z0-9._@/+:-]{1,128}", finding.package
    ):
        raise ValueError("invalid_finding")
    if finding.ecosystem is not None and not re.fullmatch(
        r"[A-Za-z0-9._-]{1,32}", finding.ecosystem
    ):
        raise ValueError("invalid_finding")
    if finding.advisory_id is not None and not re.fullmatch(
        r"[A-Za-z0-9-]{3,64}", finding.advisory_id
    ):
        raise ValueError("invalid_finding")


class SqliteVerificationStore:
    """Persist verification lifecycle, findings and coverage atomically with audit."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def record_start(
        self, start: VerificationRunStart, *, actor: str = "system"
    ) -> VerificationRunRecord:
        if not isinstance(start, VerificationRunStart):
            raise ValueError("invalid_run")
        _safe_text(start.run_id, _RUN_RE, "invalid_run")
        _safe_text(start.project_id, _PROJECT_RE, "invalid_project")
        if start.scanner_id not in {
            "gitleaks",
            "semgrep",
            "osv-scanner",
            "trivy",
            "pytest",
            "node-test",
            "java-test",
            "flutter-test",
            "container-build",
        }:
            raise ValueError("invalid_scanner")
        _safe_text(start.scanner_sha256, _HASH_RE, "invalid_scanner")
        _safe_text(start.profile_id, _PROFILE_RE, "invalid_profile")
        if not isinstance(start.principal, str) or not 1 <= len(start.principal) <= 96:
            raise ValueError("invalid_principal")
        if (
            not isinstance(start.policy_decision_id, str)
            or not 1 <= len(start.policy_decision_id) <= 128
        ):
            raise ValueError("invalid_policy")
        if not isinstance(start.policy_version, str) or not 1 <= len(start.policy_version) <= 64:
            raise ValueError("invalid_policy")
        _safe_text(start.policy_hash, _HASH_RE, "invalid_policy")
        if not 1024 <= start.max_output_bytes <= 16_777_216:
            raise ValueError("invalid_budget")
        if not 1 <= start.timeout_seconds <= 3_600:
            raise ValueError("invalid_budget")
        if start.started_at_ms < 1:
            raise ValueError("invalid_time")
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM verification_runs WHERE id = ?", (start.run_id,)
            ).fetchone()
            if existing is not None:
                return self._record_from_rows(existing, None)
            connection.execute(
                """
                INSERT INTO verification_runs
                    (id, project_id, scanner_id, scanner_sha256, profile_id, principal,
                     policy_decision_id, policy_version, policy_hash, max_output_bytes,
                     timeout_seconds, started_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    start.run_id,
                    start.project_id,
                    start.scanner_id,
                    start.scanner_sha256,
                    start.profile_id,
                    start.principal,
                    start.policy_decision_id,
                    start.policy_version,
                    start.policy_hash,
                    start.max_output_bytes,
                    start.timeout_seconds,
                    start.started_at_ms,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="verification_started",
                actor=actor,
                subject_type="verification_run",
                subject_id=start.run_id,
                decision="started",
                occurred_at_ms=start.started_at_ms,
                payload={
                    "run_id": start.run_id,
                    "project_id": start.project_id,
                    "scanner_id": start.scanner_id,
                    "scanner_sha256": start.scanner_sha256,
                    "profile_id": start.profile_id,
                    "policy_version": start.policy_version,
                    "policy_hash": start.policy_hash,
                },
            )
            row = connection.execute(
                "SELECT * FROM verification_runs WHERE id = ?", (start.run_id,)
            ).fetchone()
            assert row is not None
            return self._record_from_rows(row, None)

    def record_terminal(
        self, outcome: VerificationOutcome, *, actor: str = "system"
    ) -> VerificationRunRecord:
        if not isinstance(outcome, VerificationOutcome):
            raise ValueError("invalid_outcome")
        _safe_text(outcome.run_id, _RUN_RE, "invalid_run")
        if outcome.status not in _STATUSES:
            raise ValueError("invalid_status")
        _safe_text(outcome.reason_code, _REASON_RE, "invalid_reason")
        coverage = _coverage_json(outcome.coverage)
        if outcome.output_sha256 is not None:
            _safe_text(outcome.output_sha256, _HASH_RE, "invalid_output")
        if outcome.output_bytes is not None and not 0 <= outcome.output_bytes <= 16_777_216:
            raise ValueError("invalid_output")
        if outcome.status == "completed" and (
            outcome.output_sha256 is None or outcome.output_bytes is None
        ):
            raise ValueError("invalid_output")
        if not 0 <= outcome.finding_count <= 10_000:
            raise ValueError("invalid_findings")
        if outcome.finding_count != len(outcome.findings):
            raise ValueError("invalid_findings")
        fingerprints: set[str] = set()
        for finding in outcome.findings:
            _validate_finding(finding)
            if finding.fingerprint in fingerprints:
                raise ValueError("invalid_findings")
            fingerprints.add(finding.fingerprint)
        if outcome.ended_at_ms < 1:
            raise ValueError("invalid_time")
        tests = outcome.test_results
        if tests is not None:
            if not isinstance(tests, NormalizedTestRun):
                raise ValueError("invalid_test_results")
            if tests.total != tests.passed + tests.failed + tests.errors + tests.skipped:
                raise ValueError("invalid_test_results")
            if outcome.report_sha256 is None or not re.fullmatch(
                r"[0-9a-f]{64}", outcome.report_sha256
            ):
                raise ValueError("invalid_test_report")
        elif outcome.report_sha256 is not None:
            raise ValueError("invalid_test_report")
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            start = connection.execute(
                "SELECT * FROM verification_runs WHERE id = ?", (outcome.run_id,)
            ).fetchone()
            if start is None:
                raise ValueError("run_not_found")
            terminal = connection.execute(
                "SELECT * FROM verification_run_outcomes WHERE run_id = ?",
                (outcome.run_id,),
            ).fetchone()
            if terminal is not None:
                return self._record_from_rows(start, terminal)
            if outcome.ended_at_ms < int(start["started_at"]):
                raise ValueError("invalid_time")
            connection.execute(
                """
                INSERT INTO verification_run_outcomes
                    (run_id, status, reason_code, coverage_json, output_sha256,
                     output_bytes, finding_count, ended_at, duration_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    outcome.run_id,
                    outcome.status,
                    outcome.reason_code,
                    coverage,
                    outcome.output_sha256,
                    outcome.output_bytes,
                    outcome.finding_count,
                    outcome.ended_at_ms,
                    outcome.ended_at_ms - int(start["started_at"]),
                ),
            )
            for finding in outcome.findings:
                connection.execute(
                    """
                    INSERT INTO verification_findings
                        (run_id, fingerprint, scanner, rule_id, severity, category,
                         file_path, line, title, evidence_ref, package, ecosystem,
                         advisory_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outcome.run_id,
                        finding.fingerprint,
                        finding.scanner,
                        finding.rule_id,
                        finding.severity,
                        finding.category,
                        finding.file_path,
                        finding.line,
                        finding.title,
                        finding.evidence_ref,
                        finding.package,
                        finding.ecosystem,
                        finding.advisory_id,
                    ),
                )
            if outcome.test_results is not None:
                tests = outcome.test_results
                connection.execute(
                    """
                    INSERT INTO verification_test_results
                        (run_id, total, passed, failed, errors, skipped, duration_ms,
                         report_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outcome.run_id,
                        tests.total,
                        tests.passed,
                        tests.failed,
                        tests.errors,
                        tests.skipped,
                        tests.duration_ms,
                        outcome.report_sha256,
                    ),
                )
            self._chain.append_in(
                connection,
                event_type="verification_terminated",
                actor=actor,
                subject_type="verification_run",
                subject_id=outcome.run_id,
                decision=outcome.status,
                occurred_at_ms=outcome.ended_at_ms,
                payload={
                    "run_id": outcome.run_id,
                    "status": outcome.status,
                    "reason_code": outcome.reason_code,
                    "output_sha256": outcome.output_sha256,
                    "output_bytes": outcome.output_bytes,
                    "finding_count": outcome.finding_count,
                    "scanned_files": outcome.coverage.scanned_files,
                    "skipped_files": outcome.coverage.skipped_files,
                    "coverage_truncated": outcome.coverage.truncated,
                    "test_total": (
                        outcome.test_results.total if outcome.test_results is not None else None
                    ),
                    "test_failed": (
                        outcome.test_results.failed if outcome.test_results is not None else None
                    ),
                    "test_errors": (
                        outcome.test_results.errors if outcome.test_results is not None else None
                    ),
                    "test_report_sha256": outcome.report_sha256,
                },
            )
            terminal = connection.execute(
                "SELECT * FROM verification_run_outcomes WHERE run_id = ?",
                (outcome.run_id,),
            ).fetchone()
            assert terminal is not None
            return self._record_from_rows(start, terminal)

    def get_run(self, run_id: str) -> VerificationRunRecord:
        _safe_text(run_id, _RUN_RE, "run_not_found")
        with self._database.session() as connection:
            start = connection.execute(
                "SELECT * FROM verification_runs WHERE id = ?", (run_id,)
            ).fetchone()
            if start is None:
                raise ValueError("run_not_found")
            terminal = connection.execute(
                "SELECT * FROM verification_run_outcomes WHERE run_id = ?", (run_id,)
            ).fetchone()
        return self._record_from_rows(start, terminal)

    def list_runs(
        self, *, project_id: str | None = None, limit: int = 50
    ) -> tuple[VerificationRunRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        if project_id is not None:
            _safe_text(project_id, _PROJECT_RE, "invalid_project")
        query = (
            "SELECT r.*, o.status AS terminal_status, o.reason_code AS terminal_reason, "
            "o.coverage_json AS terminal_coverage, o.output_sha256 AS terminal_output_sha256, "
            "o.output_bytes AS terminal_output_bytes, o.finding_count AS terminal_finding_count, "
            "o.ended_at AS terminal_ended_at, o.duration_ms AS terminal_duration_ms "
            "FROM verification_runs r LEFT JOIN verification_run_outcomes o ON o.run_id = r.id "
        )
        params: tuple[object, ...] = ()
        if project_id is not None:
            query += "WHERE r.project_id = ? "
            params = (project_id,)
        query += "ORDER BY r.started_at DESC, r.id DESC LIMIT ?"
        params += (limit,)
        with self._database.session() as connection:
            rows = connection.execute(query, params).fetchall()
        return tuple(self._record_from_joined(row) for row in rows)

    def get_test_results(self, run_id: str) -> NormalizedTestRun | None:
        """Return persisted structured test counts for one run, if any."""
        _safe_text(run_id, _RUN_RE, "run_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM verification_test_results WHERE run_id = ?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        from eis.core.verification import NormalizedTestRun

        failed, errors, total = int(row["failed"]), int(row["errors"]), int(row["total"])
        return NormalizedTestRun(
            total=total,
            passed=int(row["passed"]),
            failed=failed,
            errors=errors,
            skipped=int(row["skipped"]),
            duration_ms=int(row["duration_ms"]),
            status="failed" if (failed or errors) else "no_tests" if total == 0 else "passed",
        )

    def list_findings(self, run_id: str, *, limit: int = 100) -> tuple[Finding, ...]:
        _safe_text(run_id, _RUN_RE, "run_not_found")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM verification_findings WHERE run_id = ? "
                "ORDER BY severity, fingerprint LIMIT ?",
                (run_id, limit),
            ).fetchall()
        return tuple(
            Finding(
                scanner=str(row["scanner"]),
                rule_id=str(row["rule_id"]),
                severity=str(row["severity"]),  # type: ignore[arg-type]
                category=str(row["category"]),
                file_path=str(row["file_path"]),
                line=int(row["line"]),
                title=str(row["title"]),
                fingerprint=str(row["fingerprint"]),
                evidence_ref=str(row["evidence_ref"]),
                package=None if row["package"] is None else str(row["package"]),
                ecosystem=None if row["ecosystem"] is None else str(row["ecosystem"]),
                advisory_id=None if row["advisory_id"] is None else str(row["advisory_id"]),
            )
            for row in rows
        )

    def recover_unverified(
        self, run_id: str, *, actor: str = "system", now_ms: int | None = None
    ) -> VerificationRunRecord:
        """Explicitly mark an interrupted run unverified; never reruns the scanner."""
        record = self.get_run(run_id)
        if record.status != "running":
            return record
        now = now_ms if now_ms is not None else _now_ms()
        outcome = VerificationOutcome(
            run_id=run_id,
            status="verification_unverified",
            reason_code="interrupted_unverified",
            coverage=Coverage(),
            output_sha256=None,
            output_bytes=None,
            finding_count=0,
            findings=(),
            ended_at_ms=now,
        )
        return self.record_terminal(outcome, actor=actor)

    @staticmethod
    def _record_from_joined(row: sqlite3.Row) -> VerificationRunRecord:
        return SqliteVerificationStore._record_from_row_data(
            row,
            terminal_status=row["terminal_status"],
            terminal_reason=row["terminal_reason"],
            terminal_coverage=row["terminal_coverage"],
            terminal_output_sha256=row["terminal_output_sha256"],
            terminal_output_bytes=row["terminal_output_bytes"],
            terminal_finding_count=row["terminal_finding_count"],
            terminal_ended_at=row["terminal_ended_at"],
            terminal_duration_ms=row["terminal_duration_ms"],
        )

    @staticmethod
    def _record_from_rows(
        start: sqlite3.Row, terminal: sqlite3.Row | None
    ) -> VerificationRunRecord:
        if terminal is None:
            return SqliteVerificationStore._record_from_row_data(
                start,
                terminal_status=None,
                terminal_reason=None,
                terminal_coverage=None,
                terminal_output_sha256=None,
                terminal_output_bytes=None,
                terminal_finding_count=None,
                terminal_ended_at=None,
                terminal_duration_ms=None,
            )
        return SqliteVerificationStore._record_from_row_data(
            start,
            terminal_status=terminal["status"],
            terminal_reason=terminal["reason_code"],
            terminal_coverage=terminal["coverage_json"],
            terminal_output_sha256=terminal["output_sha256"],
            terminal_output_bytes=terminal["output_bytes"],
            terminal_finding_count=terminal["finding_count"],
            terminal_ended_at=terminal["ended_at"],
            terminal_duration_ms=terminal["duration_ms"],
        )

    @staticmethod
    def _record_from_row_data(
        row: sqlite3.Row,
        *,
        terminal_status: TerminalRunStatus | None,
        terminal_reason: str | None,
        terminal_coverage: str | None,
        terminal_output_sha256: str | None,
        terminal_output_bytes: int | None,
        terminal_finding_count: int | None,
        terminal_ended_at: int | None,
        terminal_duration_ms: int | None,
    ) -> VerificationRunRecord:
        return VerificationRunRecord(
            run_id=str(row["id"]),
            project_id=str(row["project_id"]),
            scanner_id=str(row["scanner_id"]),
            scanner_sha256=str(row["scanner_sha256"]),
            profile_id=str(row["profile_id"]),
            principal=str(row["principal"]),
            status="running" if terminal_status is None else terminal_status,
            reason_code=None if terminal_reason is None else terminal_reason,
            coverage=(
                None if terminal_coverage is None else _coverage_from_json(terminal_coverage)
            ),
            output_sha256=terminal_output_sha256,
            output_bytes=terminal_output_bytes,
            finding_count=0 if terminal_finding_count is None else int(terminal_finding_count),
            started_at_ms=int(row["started_at"]),
            ended_at_ms=terminal_ended_at,
            duration_ms=terminal_duration_ms,
        )
