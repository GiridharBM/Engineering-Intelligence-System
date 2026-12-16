# SPDX-License-Identifier: Apache-2.0

"""Approval value objects and canonical action binding."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

ApprovalStatus = Literal["pending", "approved", "rejected", "consumed", "revoked", "expired"]
TerminalSkillApprovalStatus = Literal["revoked", "expired"]


class ApprovalError(RuntimeError):
    """Raised when a proposal, approval, or approval consumption is invalid."""


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    task_id: str | None
    action: str
    on_behalf_of: str
    resource: str
    project_root_hash: str | None
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    expected_sha256: str | None
    new_sha256: str | None
    diff_sha256: str | None
    diff_text: str | None
    new_content: str | None
    summary: str
    risk_class: str
    request_digest: str
    status: ApprovalStatus
    requested_at_ms: int
    expires_at_ms: int
    decided_at_ms: int | None = None
    consumed_at_ms: int | None = None
    decision_note: str | None = None
    revoked_at_ms: int | None = None
    revoke_reason_code: str | None = None
    skill_package_id: str | None = None
    skill_package_hash: str | None = None
    skill_name: str | None = None
    skill_version: str | None = None
    requested_capabilities: tuple[str, ...] = ()
    effective_capabilities: tuple[str, ...] = ()
    grant_state_sha256: str | None = None
    evaluation_id: str | None = None
    entrypoint_sha256: str | None = None
    harness_version: str | None = None
    validator_version: str | None = None
    image_digest: str | None = None
    seccomp_profile_hash: str | None = None
    sandbox_profile_version: str | None = None


def content_hash(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def approval_digest(
    *,
    on_behalf_of: str,
    resource: str,
    project_root_hash: str,
    expected_sha256: str | None,
    new_sha256: str,
    policy_decision_id: str,
    policy_version: str,
    expires_at_ms: int,
    summary: str,
    diff_text: str,
    task_id: str | None = None,
) -> str:
    """Bind the approval to the exact user action, target, diff and expiry."""
    body = {
        "action": "project.write",
        "actor": "user",
        "expected_sha256": expected_sha256,
        "expires_at_ms": expires_at_ms,
        "new_sha256": new_sha256,
        "diff_sha256": hashlib.sha256(diff_text.encode("utf-8")).hexdigest(),
        "on_behalf_of": on_behalf_of,
        "policy_decision_id": policy_decision_id,
        "policy_version": policy_version,
        "project_root_hash": project_root_hash,
        "resource": resource,
        "risk_class": "A3",
        "summary_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
    }
    if task_id is not None:
        body["task_id"] = task_id
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def skill_activation_digest(
    *,
    on_behalf_of: str,
    resource: str,
    package_id: str,
    package_hash: str,
    skill_name: str,
    version: str,
    requested_capabilities: tuple[str, ...],
    effective_capabilities: tuple[str, ...],
    grant_state_sha256: str,
    evaluation_id: str,
    entrypoint_sha256: str,
    harness_version: str,
    validator_version: str,
    image_digest: str,
    seccomp_profile_hash: str,
    sandbox_profile_version: str,
    policy_decision_id: str,
    policy_version: str,
    policy_hash: str,
    expires_at_ms: int,
    summary: str,
) -> str:
    """Bind an A5 skill activation to the exact package, evaluation and permission set."""
    body = {
        "action": "skill.install",
        "actor": "user",
        "effective_capabilities": sorted(effective_capabilities),
        "entrypoint_sha256": entrypoint_sha256,
        "evaluation_id": evaluation_id,
        "expires_at_ms": expires_at_ms,
        "grant_state_sha256": grant_state_sha256,
        "harness_version": harness_version,
        "image_digest": image_digest,
        "on_behalf_of": on_behalf_of,
        "package_hash": package_hash,
        "package_id": package_id,
        "policy_decision_id": policy_decision_id,
        "policy_hash": policy_hash,
        "policy_version": policy_version,
        "requested_capabilities": sorted(requested_capabilities),
        "resource": resource,
        "risk_class": "A5",
        "sandbox_profile_version": sandbox_profile_version,
        "seccomp_profile_hash": seccomp_profile_hash,
        "skill_name": skill_name,
        "summary_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
        "validator_version": validator_version,
        "version": version,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def skill_activation_digest_from_record(record: ApprovalRecord) -> str:
    """Recompute the A5 binding digest from one stored approval row."""
    required = (
        record.skill_package_id,
        record.skill_package_hash,
        record.skill_name,
        record.skill_version,
        record.grant_state_sha256,
        record.evaluation_id,
        record.entrypoint_sha256,
        record.harness_version,
        record.validator_version,
        record.image_digest,
        record.seccomp_profile_hash,
        record.sandbox_profile_version,
    )
    if (
        record.action != "skill.install"
        or record.risk_class != "A5"
        or any(value is None for value in required)
    ):
        raise ApprovalError("stored approval binding is invalid")
    return skill_activation_digest(
        on_behalf_of=record.on_behalf_of,
        resource=record.resource,
        package_id=record.skill_package_id or "",
        package_hash=record.skill_package_hash or "",
        skill_name=record.skill_name or "",
        version=record.skill_version or "",
        requested_capabilities=record.requested_capabilities,
        effective_capabilities=record.effective_capabilities,
        grant_state_sha256=record.grant_state_sha256 or "",
        evaluation_id=record.evaluation_id or "",
        entrypoint_sha256=record.entrypoint_sha256 or "",
        harness_version=record.harness_version or "",
        validator_version=record.validator_version or "",
        image_digest=record.image_digest or "",
        seccomp_profile_hash=record.seccomp_profile_hash or "",
        sandbox_profile_version=record.sandbox_profile_version or "",
        policy_decision_id=record.policy_decision_id,
        policy_version=record.policy_version,
        policy_hash=record.policy_hash,
        expires_at_ms=record.expires_at_ms,
        summary=record.summary,
    )
