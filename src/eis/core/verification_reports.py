# SPDX-License-Identifier: Apache-2.0

"""Evidence-linked security/readiness reports, accepted risks and export preview (ADR-098/099)."""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import dataclass
from typing import Literal

from eis.core.policy_service import PolicyService
from eis.core.verification import VerificationRunRecord
from eis.policy import Action, PolicyContext, PolicyError, PolicyRequest, Principal, Resource
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase
from eis.storage.verification import SqliteVerificationStore

READINESS_ITEMS: tuple[str, ...] = (
    "gitleaks",
    "semgrep",
    "osv-scanner",
    "trivy",
    "pytest",
    "node-test",
    "java-test",
    "flutter-test",
    "container-build",
)
ReadinessState = Literal["not_assessed", "in_progress", "passed", "failed", "accepted_risk"]
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_ITEM_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")
_PROJECT_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
MAX_RATIONALE_CHARS = 1000
MAX_APPROVER_CHARS = 96
MAX_RISK_AGE_MS = 365 * 24 * 60 * 60 * 1000


class ReportError(ValueError):
    """Content-free report or accepted-risk validation failure."""


@dataclass(frozen=True)
class AcceptedRisk:
    risk_id: str
    project_id: str
    item_key: str
    rationale: str
    approver: str
    expires_at: int
    created_at: int
    policy_decision_id: str
    audit_seq: int


@dataclass(frozen=True)
class ReadinessItem:
    key: str
    state: ReadinessState
    run_id: str | None = None
    reason_code: str | None = None
    limitations: tuple[str, ...] = ()
    accepted_risk_id: str | None = None


@dataclass(frozen=True)
class VerificationReport:
    project_id: str
    assessed_commit: str
    commit_disclosed: bool
    items: tuple[ReadinessItem, ...]
    coverage: tuple[str, ...]
    limitations: tuple[str, ...]
    untested: tuple[str, ...]
    severity_counts: dict[str, int]
    finding_total: int
    accepted_risk_count: int
    generated_at_ms: int


class AcceptedRiskStore:
    """Append-only, policy-gated accepted risks with explicit expiry."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database

    def accept(
        self,
        project_id: str,
        item_key: str,
        *,
        rationale: str,
        approver: str,
        expires_at: int,
        principal: str = "user",
        policy: PolicyService | None = None,
        now_ms: int | None = None,
    ) -> AcceptedRisk:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not _PROJECT_RE.fullmatch(project_id) or not _ITEM_RE.fullmatch(item_key):
            raise ReportError("invalid_project")
        if item_key not in READINESS_ITEMS:
            raise ReportError("unknown_item")
        if not isinstance(rationale, str) or not 1 <= len(rationale) <= MAX_RATIONALE_CHARS:
            raise ReportError("invalid_rationale")
        if not isinstance(approver, str) or not 1 <= len(approver) <= MAX_APPROVER_CHARS:
            raise ReportError("invalid_approver")
        if "<" in approver or ">" in approver:
            raise ReportError("invalid_approver")
        if (
            isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or not now < expires_at <= now + MAX_RISK_AGE_MS
        ):
            raise ReportError("invalid_expiry")
        try:
            actor = Principal.parse(principal)
        except (PolicyError, ValueError):
            raise ReportError("invalid_principal") from None
        decision = None
        if policy is not None:
            decision = policy.evaluate(
                PolicyRequest(
                    principal=actor,
                    action=Action("project.risk_accept"),
                    resource=Resource("project", identifier=project_id),
                    context=PolicyContext(source="cli"),
                )
            )
            if decision.effect != "allow":
                raise ReportError("policy_denied")
        risk_id = "risk_" + uuid.uuid4().hex
        decision_id = decision.decision_id if decision is not None else "cli-explicit"
        chain = AuditChainStore(self._database)
        event = chain.append(
            event_type="accepted_risk_recorded",
            actor=principal,
            subject_type="project",
            subject_id=project_id,
            payload={
                "risk_id": risk_id,
                "item_key": item_key,
                "expires_at": expires_at,
                "policy_decision_id": decision_id,
            },
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO accepted_risks
                (id, project_id, item_key, rationale, approver, expires_at, created_at,
                 policy_decision_id, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    risk_id,
                    project_id,
                    item_key,
                    rationale,
                    approver,
                    expires_at,
                    now,
                    decision_id,
                    event.seq,
                ),
            )
        return AcceptedRisk(
            risk_id=risk_id,
            project_id=project_id,
            item_key=item_key,
            rationale=rationale,
            approver=approver,
            expires_at=expires_at,
            created_at=now,
            policy_decision_id=decision_id,
            audit_seq=event.seq,
        )

    def list_active(self, project_id: str, *, now_ms: int | None = None) -> dict[str, AcceptedRisk]:
        if not _PROJECT_RE.fullmatch(project_id):
            raise ReportError("invalid_project")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM accepted_risks WHERE project_id = ? AND expires_at > ? "
                "ORDER BY created_at DESC, audit_seq DESC",
                (project_id, now),
            ).fetchall()
        active: dict[str, AcceptedRisk] = {}
        for row in rows:
            key = str(row["item_key"])
            if key not in active:
                active[key] = AcceptedRisk(
                    risk_id=str(row["id"]),
                    project_id=str(row["project_id"]),
                    item_key=key,
                    rationale=str(row["rationale"]),
                    approver=str(row["approver"]),
                    expires_at=int(row["expires_at"]),
                    created_at=int(row["created_at"]),
                    policy_decision_id=str(row["policy_decision_id"]),
                    audit_seq=int(row["audit_seq"]),
                )
        return active

    def list_all(self, project_id: str) -> tuple[AcceptedRisk, ...]:
        if not _PROJECT_RE.fullmatch(project_id):
            raise ReportError("invalid_project")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM accepted_risks WHERE project_id = ? "
                "ORDER BY created_at DESC, audit_seq DESC",
                (project_id,),
            ).fetchall()
        return tuple(
            AcceptedRisk(
                risk_id=str(row["id"]),
                project_id=str(row["project_id"]),
                item_key=str(row["item_key"]),
                rationale=str(row["rationale"]),
                approver=str(row["approver"]),
                expires_at=int(row["expires_at"]),
                created_at=int(row["created_at"]),
                policy_decision_id=str(row["policy_decision_id"]),
                audit_seq=int(row["audit_seq"]),
            )
            for row in rows
        )


def _latest_runs(
    store: SqliteVerificationStore, project_id: str
) -> dict[str, VerificationRunRecord]:
    latest: dict[str, VerificationRunRecord] = {}
    for record in store.list_runs(project_id=project_id, limit=100):
        if record.scanner_id in READINESS_ITEMS and record.scanner_id not in latest:
            latest[record.scanner_id] = record
    return latest


def build_report(
    store: SqliteVerificationStore,
    risks: AcceptedRiskStore,
    project_id: str,
    *,
    assessed_commit: str | None = None,
    include_findings: bool = True,
    now_ms: int | None = None,
) -> VerificationReport:
    """Build a metadata-only report strictly from recorded verification runs."""
    if not _PROJECT_RE.fullmatch(project_id):
        raise ReportError("invalid_project")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    commit = (assessed_commit or "").strip().lower()
    commit_disclosed = bool(_COMMIT_RE.fullmatch(commit))
    if not commit_disclosed:
        commit = "unknown"
    active = risks.list_active(project_id, now_ms=now)
    latest = _latest_runs(store, project_id)
    items: list[ReadinessItem] = []
    limitations: set[str] = set()
    coverage: list[str] = []
    untested: list[str] = []
    severity_counts: dict[str, int] = {name: 0 for name in SEVERITIES}
    finding_total = 0
    for key in READINESS_ITEMS:
        record = latest.get(key)
        risk = active.get(key)
        run_limitations: tuple[str, ...] = ()
        if record is None:
            state: ReadinessState = "not_assessed"
            untested.append(key)
        elif record.status == "running":
            state = "in_progress"
        elif record.status == "completed":
            state = "passed"
            coverage.append(key)
        elif risk is not None:
            state = "accepted_risk"
        else:
            state = "failed"
        if record is not None and record.coverage is not None:
            run_limitations = record.coverage.limitations
            limitations.update(run_limitations)
        items.append(
            ReadinessItem(
                key=key,
                state=state,
                run_id=None if record is None else record.run_id,
                reason_code=None if record is None else record.reason_code,
                limitations=run_limitations,
                accepted_risk_id=None if risk is None else risk.risk_id,
            )
        )
        if include_findings and record is not None and record.status in {"completed", "failed"}:
            for finding in store.list_findings(record.run_id, limit=100):
                severity_counts[finding.severity] += 1
                finding_total += 1
    if not commit_disclosed:
        limitations.add("assessed_commit_unknown")
    if active:
        limitations.add("accepted_risk_active")
    if untested or any(item.state in {"failed", "accepted_risk"} for item in items):
        limitations.add("partial_coverage")
    return VerificationReport(
        project_id=project_id,
        assessed_commit=commit,
        commit_disclosed=commit_disclosed,
        items=tuple(items),
        coverage=tuple(coverage),
        limitations=tuple(sorted(limitations)),
        untested=tuple(untested),
        severity_counts=severity_counts,
        finding_total=finding_total,
        accepted_risk_count=len(active),
        generated_at_ms=now,
    )


def export_preview(report: VerificationReport) -> dict[str, object]:
    """Metadata-only C2 preview; no private text, paths, rationale or findings."""
    return {
        "project_id": report.project_id,
        "assessed_commit": report.assessed_commit,
        "commit_disclosed": report.commit_disclosed,
        "items": [{"key": item.key, "state": item.state} for item in report.items],
        "coverage": list(report.coverage),
        "limitations": list(report.limitations),
        "untested": list(report.untested),
        "severity_counts": dict(report.severity_counts),
        "finding_total": report.finding_total,
        "accepted_risk_count": report.accepted_risk_count,
        "report_hash": hashlib.sha256(
            repr(
                (
                    report.project_id,
                    report.assessed_commit,
                    [(item.key, item.state, item.run_id) for item in report.items],
                    report.coverage,
                    report.limitations,
                    report.untested,
                    sorted(report.severity_counts.items()),
                    report.accepted_risk_count,
                )
            ).encode("utf-8")
        ).hexdigest(),
        "export_performed": False,
        "c2_consent_required": True,
        "redaction": "metadata_only",
    }


__all__ = [
    "AcceptedRisk",
    "AcceptedRiskStore",
    "READINESS_ITEMS",
    "ReportError",
    "VerificationReport",
    "build_report",
    "export_preview",
]
