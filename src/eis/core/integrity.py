# SPDX-License-Identifier: Apache-2.0

"""Bounded local integrity monitor for the database and audit chain (ADR-083).

Checks, in order and read-only: the hash-chained audit log (hashes, sequence
continuity, genesis binding), required cross-record references, optionally the
database's own integrity and foreign-key constraints, and optionally a recorded
external anchor receipt through an explicitly configured backend. It never
repairs, truncates or rewrites evidence. Failures are reported with safe codes
and never expose private database content, paths, credentials or audit
payloads. Protected approval and execution entry points call
`require_integrity` before doing any work.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass

from sqlalchemy.exc import SQLAlchemyError

from eis.core.audit_anchor import (
    AnchorUnavailable,
    AnchorVerificationError,
    AuditAnchorService,
)
from eis.core.audit_chain import AuditIntegrityError
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

INTEGRITY_VERSION = "integrity-v1"
MAX_FINDINGS = 20

# Each query must return a count of rows whose required reference is missing.
_REFERENCE_CHECKS: tuple[tuple[str, str], ...] = (
    (
        "delegation_terminal_without_start",
        """
        SELECT COUNT(*) FROM specialist_delegation_events t
        WHERE t.phase = 'terminated' AND NOT EXISTS (
            SELECT 1 FROM specialist_delegation_events s
            WHERE s.delegation_id = t.delegation_id AND s.phase = 'started'
        )
        """,
    ),
    (
        "delegation_parent_missing",
        """
        SELECT COUNT(*) FROM specialist_delegation_events d
        WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = d.parent_task_id)
        """,
    ),
    (
        "delegation_result_without_terminal",
        """
        SELECT COUNT(*) FROM specialist_delegation_results r
        WHERE NOT EXISTS (
            SELECT 1 FROM specialist_delegation_events t
            WHERE t.delegation_id = r.delegation_id
              AND t.phase = 'terminated'
              AND t.result_sha256 = r.result_sha256
        )
        """,
    ),
    (
        "synthesis_terminal_without_start",
        """
        SELECT COUNT(*) FROM synthesis_events t
        WHERE t.phase = 'terminated' AND NOT EXISTS (
            SELECT 1 FROM synthesis_events s
            WHERE s.synthesis_id = t.synthesis_id AND s.phase = 'started'
        )
        """,
    ),
    (
        "synthesis_parent_missing",
        """
        SELECT COUNT(*) FROM synthesis_events d
        WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = d.parent_task_id)
        """,
    ),
    (
        "task_link_target_missing",
        """
        SELECT COUNT(*) FROM task_specialist_links l
        WHERE (
            l.kind = 'delegation' AND NOT EXISTS (
                SELECT 1 FROM specialist_delegation_events s
                WHERE s.delegation_id = l.record_id
                  AND s.phase = 'started'
                  AND s.parent_task_id = l.task_id
            )
        ) OR (
            l.kind = 'synthesis' AND NOT EXISTS (
                SELECT 1 FROM synthesis_events s
                WHERE s.synthesis_id = l.record_id
                  AND s.phase = 'started'
                  AND s.parent_task_id = l.task_id
            )
        )
        """,
    ),
    (
        "review_record_task_missing",
        """
        SELECT COUNT(*) FROM specialist_review_records r
        WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = r.task_id)
        """,
    ),
    (
        "approval_policy_decision_missing",
        """
        SELECT COUNT(*) FROM approvals a
        WHERE NOT EXISTS (
            SELECT 1 FROM policy_decisions p WHERE p.decision_id = a.policy_decision_id
        )
        """,
    ),
    (
        "grant_package_missing",
        """
        SELECT COUNT(*) FROM skill_grants g
        WHERE NOT EXISTS (SELECT 1 FROM skill_packages p WHERE p.id = g.package_id)
        """,
    ),
)


@dataclass(frozen=True)
class IntegrityFinding:
    code: str
    severity: str


@dataclass(frozen=True)
class IntegrityReport:
    status: str
    checked_at_ms: int
    chain_ok: bool
    chain_event_count: int
    chain_failed_seq: int | None
    database_ok: bool
    reference_errors: int
    anchor_status: str
    findings: tuple[IntegrityFinding, ...]

    @property
    def ok(self) -> bool:
        return self.status == "ok"


class IntegrityError(RuntimeError):
    """Raised when a protected path must stop because integrity failed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _finding(findings: list[IntegrityFinding], code: str, severity: str) -> None:
    if len(findings) < MAX_FINDINGS:
        findings.append(IntegrityFinding(code, severity))


def _chain_status(
    database: SqliteDatabase, findings: list[IntegrityFinding]
) -> tuple[bool, int, int | None]:
    try:
        status = AuditChainStore(database).status()
    except (sqlite3.DatabaseError, SQLAlchemyError, AuditIntegrityError):
        _finding(findings, "audit_chain_unreadable", "error")
        return False, 0, None
    if not status.ok:
        _finding(findings, "audit_chain_invalid", "error")
    return status.ok, status.event_count, status.failed_seq


def _reference_errors(database: SqliteDatabase, findings: list[IntegrityFinding]) -> int:
    try:
        return _count_reference_errors(database, findings)
    except sqlite3.DatabaseError:
        _finding(findings, "reference_check_unreadable", "error")
        return 1


def _count_reference_errors(database: SqliteDatabase, findings: list[IntegrityFinding]) -> int:
    errors = 0
    with database.connect() as connection:
        for code, query in _REFERENCE_CHECKS:
            count = int(connection.execute(query).fetchone()[0])
            if count:
                _finding(findings, code, "error")
                errors += count
    return errors


def _database_checks(database: SqliteDatabase, findings: list[IntegrityFinding]) -> bool:
    try:
        with database.connect() as connection:
            integrity = [
                str(row[0]) for row in connection.execute("PRAGMA integrity_check").fetchall()
            ]
            foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.DatabaseError:
        _finding(findings, "database_unreadable", "error")
        return False
    ok = integrity == ["ok"]
    if not ok:
        _finding(findings, "database_integrity_failed", "error")
    if foreign_keys:
        _finding(findings, "foreign_key_violation", "error")
        ok = False
    return ok


def _anchor_status(
    database: SqliteDatabase,
    service: AuditAnchorService | None,
    *,
    requested: bool,
    findings: list[IntegrityFinding],
) -> str:
    if service is None:
        if requested:
            _finding(findings, "external_anchor_unavailable", "warning")
            return "unavailable"
        _finding(findings, "external_anchor_not_configured", "info")
        return "not_configured"
    try:
        with database.connect() as connection:
            row = connection.execute(
                "SELECT subject_id FROM audit_events "
                "WHERE event_type = 'audit_anchor_submitted' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
    except sqlite3.DatabaseError:
        _finding(findings, "external_anchor_unavailable", "warning")
        return "unavailable"
    if row is None:
        _finding(findings, "external_anchor_unavailable", "warning")
        return "unavailable"
    try:
        service.verify_recorded(str(row[0]))
    except AnchorUnavailable:
        _finding(findings, "external_anchor_unavailable", "warning")
        return "unavailable"
    except AnchorVerificationError:
        _finding(findings, "external_anchor_mismatch", "error")
        return "mismatch"
    except AuditIntegrityError:
        _finding(findings, "anchor_chain_mismatch", "error")
        return "failed"
    return "verified"


def check_integrity(
    database: SqliteDatabase,
    *,
    deep: bool = False,
    anchor_service: AuditAnchorService | None = None,
    anchor_requested: bool = False,
    now_ms: int | None = None,
) -> IntegrityReport:
    """Run the bounded read-only checks and return a safe structured report."""
    if not isinstance(database, SqliteDatabase):
        raise IntegrityError("invalid_database")
    findings: list[IntegrityFinding] = []
    chain_ok, event_count, failed_seq = _chain_status(database, findings)
    reference_errors = 0
    database_ok = True
    if chain_ok:
        reference_errors = _reference_errors(database, findings)
    if deep:
        database_ok = _database_checks(database, findings)
    if chain_ok:
        anchor_status = _anchor_status(
            database, anchor_service, requested=anchor_requested, findings=findings
        )
    else:
        anchor_status = "not_checked"
    if any(item.severity == "error" for item in findings):
        status = "failed"
    elif any(item.severity == "warning" for item in findings):
        status = "degraded"
    else:
        status = "ok"
    return IntegrityReport(
        status=status,
        checked_at_ms=now_ms if now_ms is not None else int(time.time() * 1000),
        chain_ok=chain_ok,
        chain_event_count=event_count,
        chain_failed_seq=failed_seq,
        database_ok=database_ok,
        reference_errors=reference_errors,
        anchor_status=anchor_status,
        findings=tuple(findings),
    )


def require_integrity(
    database: SqliteDatabase,
    *,
    anchor_service: AuditAnchorService | None = None,
) -> IntegrityReport:
    """Gate protected approval/execution paths on the required checks."""
    report = check_integrity(database, anchor_service=anchor_service)
    if (
        not report.chain_ok
        or report.reference_errors
        or report.anchor_status in {"mismatch", "failed"}
    ):
        raise IntegrityError("integrity_check_failed")
    return report


def integrity_summary(report: IntegrityReport) -> str:
    """Safe one-line summary: counts, statuses and codes only."""
    failed_seq = report.chain_failed_seq if report.chain_failed_seq is not None else "none"
    return " ".join(
        (
            f"status={report.status}",
            f"chain_ok={str(report.chain_ok).lower()}",
            f"events={report.chain_event_count}",
            f"failed_seq={failed_seq}",
            f"database_ok={str(report.database_ok).lower()}",
            f"references={report.reference_errors}",
            f"anchor={report.anchor_status}",
            f"findings={len(report.findings)}",
        )
    )
