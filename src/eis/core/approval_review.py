# SPDX-License-Identifier: Apache-2.0

"""Consistent, private-by-default approval review summaries (ADR-087).

One bounded summary for A3, A4 and A5 approvals: action, risk class, expiry and
status, the recorded policy reference, whether a digest-bound confirmation is
required, reversibility and backup status. Exact targets, diffs and content are
never included here; explicit local review commands print them. Required
review material is validated before a decision, and expiry or changed policy
bindings block the decision without mutating the approval.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from eis.core.approvals import ApprovalError, ApprovalRecord

RISK_CLASSES = frozenset({"A3", "A4", "A5"})
DIFF_PREVIEW_BYTES = 65_536


@dataclass(frozen=True)
class ApprovalReview:
    approval_id: str
    action: str
    risk_class: str
    status: str
    expiry_state: str
    expires_at_ms: int
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    requires_confirmation: bool
    reversible: bool
    backup_status: str
    material_complete: bool
    material_issues: tuple[str, ...]
    diff_available: bool
    diff_truncated: bool
    confirmation_digest: str

    def summary_line(self) -> str:
        """Safe one-line summary: no target path, diff, content or policy text."""
        return " ".join(
            (
                f"approval_id={self.approval_id}",
                f"action={self.action}",
                f"risk_class={self.risk_class}",
                f"status={self.status}",
                f"expiry={self.expiry_state}",
                f"expires_at_ms={self.expires_at_ms}",
                f"policy_decision_id={self.policy_decision_id or 'none'}",
                f"policy_version={self.policy_version or 'none'}",
                f"policy_hash={self.policy_hash or 'none'}",
                f"requires_confirmation={str(self.requires_confirmation).lower()}",
                f"reversible={str(self.reversible).lower()}",
                f"backup_status={self.backup_status}",
                f"material_complete={str(self.material_complete).lower()}",
                f"material_issues={','.join(self.material_issues) or 'none'}",
                f"diff_available={str(self.diff_available).lower()}",
                f"diff_truncated={str(self.diff_truncated).lower()}",
                f"digest={self.confirmation_digest}",
            )
        )


def _risk_class(record: ApprovalRecord) -> str:
    value = record.risk_class if isinstance(record.risk_class, str) else ""
    return value if value in RISK_CLASSES else "unknown"


def _material_issues(record: ApprovalRecord, risk: str) -> list[str]:
    issues: list[str] = []
    if risk == "A3":
        if not record.diff_text:
            issues.append("diff_unavailable")
        if not record.new_content:
            issues.append("content_unavailable")
        if not record.expected_sha256:
            issues.append("expected_hash_unavailable")
        if not record.diff_sha256:
            issues.append("diff_hash_unavailable")
    elif risk == "A5":
        for name, value in (
            ("package_id", record.skill_package_id),
            ("package_hash", record.skill_package_hash),
            ("evaluation_id", record.evaluation_id),
            ("image_digest", record.image_digest),
            ("seccomp_profile_hash", record.seccomp_profile_hash),
        ):
            if not value:
                issues.append(f"{name}_unavailable")
    elif risk == "A4":
        if not record.resource:
            issues.append("target_unavailable")
    else:
        issues.append("risk_class_unknown")
    if not record.policy_decision_id:
        issues.append("policy_decision_unavailable")
    if not record.policy_hash:
        issues.append("policy_hash_unavailable")
    return issues


def _expiry_state(record: ApprovalRecord, now: int) -> str:
    if record.status not in {"pending", "approved"}:
        return "not_applicable"
    return "expired" if now >= record.expires_at_ms else "active"


def build_approval_review(
    record: ApprovalRecord,
    *,
    now_ms: int | None = None,
    backup_id: str | None = None,
) -> ApprovalReview:
    """Build one safe review summary for any supported risk class."""
    if not isinstance(record, ApprovalRecord):
        raise ApprovalError("invalid approval record")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    risk = _risk_class(record)
    expiry = _expiry_state(record, now)
    issues = _material_issues(record, risk)
    if expiry == "expired":
        issues.append("approval_expired")
    if risk == "A3":
        backup_status = (
            "not_yet_created"
            if record.status in {"pending", "approved"}
            else "recorded"
            if backup_id
            else "missing"
        )
        reversible = True
    elif risk == "A5":
        backup_status = "not_applicable"
        reversible = True
    else:
        backup_status = "not_applicable"
        reversible = False
    diff_text = record.diff_text or ""
    diff_bytes = len(diff_text.encode("utf-8"))
    return ApprovalReview(
        approval_id=record.approval_id,
        action=record.action,
        risk_class=risk,
        status=record.status,
        expiry_state=expiry,
        expires_at_ms=record.expires_at_ms,
        policy_decision_id=record.policy_decision_id,
        policy_version=record.policy_version,
        policy_hash=record.policy_hash,
        requires_confirmation=True,
        reversible=reversible,
        backup_status=backup_status,
        material_complete=not issues,
        material_issues=tuple(issues),
        diff_available=bool(diff_text),
        diff_truncated=diff_bytes > DIFF_PREVIEW_BYTES,
        confirmation_digest=record.request_digest,
    )


def require_review_ready(
    review: ApprovalReview,
    *,
    current_policy_version: str | None = None,
    current_policy_hash: str | None = None,
) -> None:
    """Block a decision when material is incomplete, stale or expired."""
    if not review.material_complete:
        code = (
            "approval_expired"
            if "approval_expired" in review.material_issues
            else "review_material_incomplete"
        )
        raise ApprovalError(code)
    if (
        current_policy_version is not None
        and review.policy_version
        and review.policy_version != current_policy_version
    ):
        raise ApprovalError("policy_changed")
    if (
        current_policy_hash is not None
        and review.policy_hash
        and review.policy_hash != current_policy_hash
    ):
        raise ApprovalError("policy_changed")


def bounded_diff(record: ApprovalRecord, *, limit: int = DIFF_PREVIEW_BYTES) -> tuple[str, bool]:
    """Return a bounded display diff and whether it was truncated for display."""
    text = record.diff_text or ""
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True
