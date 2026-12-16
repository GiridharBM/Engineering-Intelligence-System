# SPDX-License-Identifier: Apache-2.0

"""Digest-bound A5 approval gate for executable-trust skill activation (ADR-073).

The gate reuses the existing approval lifecycle, digest and audit machinery.
It binds an approval to one executable package/version, its current passed T2
evaluation/profile, requested and effective capability sets, bound grant state,
requesting agent principal, policy decision/version/hash and expiry. Approval
never executes package code, grants capabilities or enables invocation; the
activation pointer only records the approved package version and remains
subject to the existing grant/policy/invocation boundaries.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Protocol

from eis.core.approvals import (
    ApprovalError,
    ApprovalRecord,
    skill_activation_digest_from_record,
)
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.skill_evaluation import (
    EVALUATION_HARNESS_VERSION,
    SANDBOX_PROFILE_VERSION,
    EvaluationProfile,
    EvaluationRecord,
    SkillEvaluationError,
    evaluation_profile_from_config,
    load_t2_evaluation_config,
)
from eis.core.skill_grants import (
    intersect_capabilities,
    policy_ceiling,
    validate_capability_tokens,
)
from eis.core.skill_packages import (
    VALIDATOR_VERSION,
    ActiveVersionRecord,
    SkillPackageError,
    SkillPackageRecord,
    resolve_package_record,
)
from eis.policy import (
    Action,
    PolicyContext,
    PolicyDecision,
    PolicyEngine,
    PolicyInputError,
    PolicyRequest,
    Principal,
    RequestSource,
    Resource,
)

SKILL_ACTIVATION_ACTION = "skill.install"
SKILL_ACTIVATION_RISK_CLASS = "A5"
SKILL_ACTIVATION_TTL_MAX_SECONDS = 600
DEFAULT_SKILL_ACTIVATION_TTL_SECONDS = 600
_GRANT_STATE_FIELDS = (
    "id",
    "skill_name",
    "package_id",
    "package_hash",
    "version",
    "principal",
    "capabilities_json",
    "status",
    "expires_at",
    "policy_version",
    "policy_hash",
    "created_at",
    "updated_at",
    "revoked_at",
)


class SkillActivationError(RuntimeError):
    """Content-free A5 skill activation denial; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SkillActivationStore(Protocol):
    def get_package(self, package_id: str) -> SkillPackageRecord: ...

    def get_package_by_hash(self, package_hash: str) -> SkillPackageRecord: ...

    def get_evaluation(self, evaluation_id: str) -> EvaluationRecord: ...

    def get_evaluation_for_binding(
        self,
        *,
        package_id: str,
        package_hash: str,
        harness_version: str,
        validator_version: str,
        image_digest: str,
        seccomp_profile_hash: str,
        sandbox_profile_version: str,
    ) -> EvaluationRecord | None: ...

    def grant_state_sha256(self, *, skill_name: str, package_hash: str) -> str: ...

    def activate_executable_with_approval(
        self,
        *,
        approval_id: str,
        confirmed_digest: str,
        package_id: str,
        package_hash: str,
        skill_name: str,
        version: str,
        evaluation_id: str,
        actor: str = "user",
    ) -> ActiveVersionRecord: ...


class ActivationApprovalStore(Protocol):
    def get(self, approval_id: str) -> ApprovalRecord | None: ...

    def request_skill_activation(
        self,
        *,
        decision: PolicyDecision,
        on_behalf_of: str,
        resource: str,
        package_id: str,
        package_hash: str,
        skill_name: str,
        version: str,
        requested_capabilities: tuple[str, ...],
        effective_capabilities: tuple[str, ...],
        evaluation_id: str,
        entrypoint_sha256: str,
        harness_version: str,
        validator_version: str,
        image_digest: str,
        seccomp_profile_hash: str,
        sandbox_profile_version: str,
        ttl_seconds: int = DEFAULT_SKILL_ACTIVATION_TTL_SECONDS,
    ) -> ApprovalRecord: ...

    def decide(
        self,
        approval_id: str,
        *,
        grant: bool,
        confirmed_digest: str,
        reason: str = "",
        skill_activation_verified: bool = False,
    ) -> ApprovalRecord: ...

    def expire_skill_activation_if_due(self, approval_id: str) -> ApprovalRecord | None: ...

    def invalidate_skill_activation_approval(
        self, approval_id: str, *, reason_code: str, actor: str = "system"
    ) -> ApprovalRecord: ...

    def revoke_skill_activation_approval(
        self, approval_id: str, *, actor: str = "user", reason_code: str = "operator_revoked"
    ) -> ApprovalRecord: ...


class _ContextMismatch(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def grant_state_sha256(rows: Iterable[Mapping[str, object]]) -> str:
    """Canonical content-free hash of all grant rows bound to one package."""
    normalized = [[row.get(field) for field in _GRANT_STATE_FIELDS] for row in rows]
    normalized.sort(key=lambda item: str(item[0]))
    payload = json.dumps(
        {"grants": normalized},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _current_t2_profile() -> EvaluationProfile:
    config = load_t2_evaluation_config()
    if config is None:
        raise SkillActivationError("t2_unavailable")
    try:
        return evaluation_profile_from_config(config.image, config.seccomp_profile)
    except SkillEvaluationError:
        raise SkillActivationError("t2_unavailable") from None


def _requested_principal(value: str) -> Principal:
    if not isinstance(value, str):
        raise SkillActivationError("invalid_requester")
    try:
        principal = Principal.parse(value)
    except PolicyInputError:
        raise SkillActivationError("invalid_requester") from None
    if principal.kind != "agent":
        raise SkillActivationError("invalid_requester")
    return principal


def _require_executable_package(store: SkillActivationStore, identifier: str) -> SkillPackageRecord:
    try:
        package = resolve_package_record(store, identifier)  # type: ignore[arg-type]
    except SkillPackageError as exc:
        raise SkillActivationError(exc.code) from None
    if package.trust_class == "quarantined-declarative":
        raise SkillActivationError("activation_approval_denied_not_executable")
    if package.trust_class != "quarantined-executable" or package.status != "quarantined":
        raise SkillActivationError("activation_approval_denied_invalid")
    if not package.name or not package.version:
        raise SkillActivationError("activation_approval_denied_invalid")
    return package


def _passed_evaluation(
    store: SkillActivationStore, package: SkillPackageRecord, profile: EvaluationProfile
) -> EvaluationRecord:
    if not package.name or not package.version:
        raise SkillActivationError("activation_approval_denied_invalid")
    try:
        evaluation = store.get_evaluation_for_binding(
            package_id=package.package_id,
            package_hash=package.package_hash,
            harness_version=EVALUATION_HARNESS_VERSION,
            validator_version=VALIDATOR_VERSION,
            image_digest=profile.image_digest,
            seccomp_profile_hash=profile.seccomp_profile_hash,
            sandbox_profile_version=profile.sandbox_profile_version,
        )
    except IncidentError:
        raise SkillActivationError("evaluation_required") from None
    if evaluation is None:
        raise SkillActivationError("evaluation_required")
    if (
        evaluation.result != "passed"
        or evaluation.reason_code is not None
        or evaluation.timed_out
        or evaluation.truncated
        or evaluation.package_id != package.package_id
        or evaluation.package_hash != package.package_hash
        or evaluation.skill_name != package.name
        or evaluation.version != package.version
        or evaluation.harness_version != EVALUATION_HARNESS_VERSION
        or evaluation.validator_version != VALIDATOR_VERSION
        or evaluation.sandbox_profile_version != SANDBOX_PROFILE_VERSION
        or not evaluation.entrypoint_sha256
    ):
        raise SkillActivationError("evaluation_not_passed")
    return evaluation


def _effective_capabilities(
    engine: PolicyEngine,
    package: SkillPackageRecord,
    approved_capabilities: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not package.name or not package.version:
        raise SkillActivationError("activation_approval_denied_invalid")
    requested = tuple(sorted(package.capabilities))
    raw_approved = tuple(approved_capabilities)
    if raw_approved:
        try:
            approved = validate_capability_tokens(raw_approved)
        except IncidentError as exc:
            raise SkillActivationError(exc.code) from None
    else:
        approved = ()
    if not set(approved) <= set(requested):
        raise SkillActivationError("capability_not_requested")
    if not requested:
        if approved:
            raise SkillActivationError("capability_not_requested")
        return requested, ()
    candidates = tuple(sorted(set(requested) & set(approved)))
    if not candidates:
        raise SkillActivationError("empty_intersection")
    ceiling = policy_ceiling(
        engine,
        skill_name=package.name,
        version=package.version,
        candidates=candidates,
    )
    try:
        effective = intersect_capabilities(
            requested=requested,
            approved=approved,
            ceiling=ceiling,
        )
    except IncidentError as exc:
        raise SkillActivationError(exc.code) from None
    return requested, effective


def _policy_allow(
    policy: PolicyService,
    *,
    skill_name: str,
    version: str,
    source: RequestSource,
) -> PolicyDecision:
    try:
        resource = Resource("skill", identifier=f"{skill_name}@{version}")
        decision = policy.evaluate(
            PolicyRequest(
                principal=Principal("user"),
                action=Action(SKILL_ACTIVATION_ACTION),
                resource=resource,
                context=PolicyContext(source=source),
            )
        )
    except PolicyInputError:
        raise SkillActivationError("activation_approval_denied_policy") from None
    if decision.effect != "allow":
        raise SkillActivationError("activation_approval_denied_policy")
    return decision


def request_executable_activation_approval(
    store: SkillActivationStore,
    approvals: ActivationApprovalStore,
    policy: PolicyService,
    engine: PolicyEngine,
    identifier: str,
    *,
    approved_capabilities: Sequence[str],
    requester: str = "agent:operator",
    ttl_seconds: int = DEFAULT_SKILL_ACTIVATION_TTL_SECONDS,
    actor: str = "user",
) -> ApprovalRecord:
    """Propose one A5 approval for an executable package with current T2 evidence."""
    del actor
    principal = _requested_principal(requester)
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not 1 <= ttl_seconds <= SKILL_ACTIVATION_TTL_MAX_SECONDS
    ):
        raise SkillActivationError("invalid_expiry")
    package = _require_executable_package(store, identifier)
    profile = _current_t2_profile()
    evaluation = _passed_evaluation(store, package, profile)
    requested, effective = _effective_capabilities(engine, package, approved_capabilities)
    if not package.name or not package.version:
        raise SkillActivationError("activation_approval_denied_invalid")
    decision = _policy_allow(policy, skill_name=package.name, version=package.version, source="cli")
    try:
        return approvals.request_skill_activation(
            decision=decision,
            on_behalf_of=principal.canonical,
            resource=f"skill:{package.name}@{package.version}",
            package_id=package.package_id,
            package_hash=package.package_hash,
            skill_name=package.name,
            version=package.version,
            requested_capabilities=requested,
            effective_capabilities=effective,
            evaluation_id=evaluation.evaluation_id,
            entrypoint_sha256=evaluation.entrypoint_sha256,
            harness_version=evaluation.harness_version,
            validator_version=evaluation.validator_version,
            image_digest=evaluation.image_digest,
            seccomp_profile_hash=evaluation.seccomp_profile_hash,
            sandbox_profile_version=evaluation.sandbox_profile_version,
            ttl_seconds=ttl_seconds,
        )
    except ApprovalError as exc:
        code = str(exc)
        if code == "approval_write_failed":
            raise SkillActivationError("approval_write_failed") from None
        raise


def _stored_approval(approvals: ActivationApprovalStore, approval_id: str) -> ApprovalRecord:
    record = approvals.get(approval_id)
    if record is None:
        raise SkillActivationError("approval_not_found")
    if record.action != SKILL_ACTIVATION_ACTION or record.risk_class != SKILL_ACTIVATION_RISK_CLASS:
        raise SkillActivationError("approval_action_invalid")
    return record


def _validate_binding(record: ApprovalRecord, confirmed_digest: str) -> None:
    try:
        expected = skill_activation_digest_from_record(record)
    except ApprovalError:
        raise SkillActivationError("stored_approval_binding_invalid") from None
    if not hmac.compare_digest(record.request_digest, expected) or not hmac.compare_digest(
        record.request_digest, confirmed_digest
    ):
        raise SkillActivationError("approval_digest_mismatch")


def _status_error(status: str) -> SkillActivationError:
    code = {
        "pending": "approval_not_approved",
        "rejected": "approval_rejected",
        "revoked": "approval_revoked",
        "expired": "approval_expired",
        "consumed": "approval_already_consumed",
    }.get(status, "approval_not_approved")
    return SkillActivationError(code)


def _verify_skill_activation_context(
    store: SkillActivationStore,
    policy: PolicyService,
    engine: PolicyEngine,
    record: ApprovalRecord,
) -> None:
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
    if any(value is None for value in required):
        raise _ContextMismatch("stored_approval_binding_invalid")
    package_id = record.skill_package_id or ""
    package_hash = record.skill_package_hash or ""
    skill_name = record.skill_name or ""
    version = record.skill_version or ""
    try:
        package = store.get_package(package_id)
    except IncidentError:
        raise _ContextMismatch("approval_package_changed") from None
    if (
        package.package_id != package_id
        or package.package_hash != package_hash
        or package.name != skill_name
        or package.version != version
        or package.trust_class != "quarantined-executable"
        or package.status != "quarantined"
        or tuple(sorted(package.capabilities)) != tuple(sorted(record.requested_capabilities))
    ):
        raise _ContextMismatch("approval_package_changed")
    if not set(record.effective_capabilities) <= set(record.requested_capabilities):
        raise _ContextMismatch("approval_capabilities_changed")
    if (
        policy.policy_version != record.policy_version
        or policy.policy_hash != record.policy_hash
        or engine.policy_version != record.policy_version
        or engine.policy_hash != record.policy_hash
    ):
        raise _ContextMismatch("approval_policy_changed")
    decision = _policy_allow(policy, skill_name=skill_name, version=version, source="cli")
    if getattr(decision, "policy_hash", None) != record.policy_hash:
        raise _ContextMismatch("approval_policy_changed")
    if record.effective_capabilities:
        ceiling = policy_ceiling(
            engine,
            skill_name=skill_name,
            version=version,
            candidates=record.effective_capabilities,
        )
        if not set(record.effective_capabilities) <= set(ceiling):
            raise _ContextMismatch("approval_capabilities_changed")
    try:
        current_grants = store.grant_state_sha256(skill_name=skill_name, package_hash=package_hash)
    except IncidentError:
        raise _ContextMismatch("approval_grant_changed") from None
    if not hmac.compare_digest(current_grants, record.grant_state_sha256 or ""):
        raise _ContextMismatch("approval_grant_changed")
    try:
        evaluation = store.get_evaluation(record.evaluation_id or "")
    except IncidentError:
        raise _ContextMismatch("approval_evaluation_changed") from None
    if (
        evaluation.evaluation_id != record.evaluation_id
        or evaluation.package_id != package_id
        or evaluation.package_hash != package_hash
        or evaluation.skill_name != skill_name
        or evaluation.version != version
        or evaluation.entrypoint_sha256 != record.entrypoint_sha256
        or evaluation.harness_version != record.harness_version
        or evaluation.validator_version != record.validator_version
        or evaluation.image_digest != record.image_digest
        or evaluation.seccomp_profile_hash != record.seccomp_profile_hash
        or evaluation.sandbox_profile_version != record.sandbox_profile_version
        or evaluation.result != "passed"
        or evaluation.reason_code is not None
        or evaluation.timed_out
        or evaluation.truncated
    ):
        raise _ContextMismatch("approval_evaluation_changed")
    current_eval = store.get_evaluation_for_binding(
        package_id=package_id,
        package_hash=package_hash,
        harness_version=record.harness_version or "",
        validator_version=record.validator_version or "",
        image_digest=record.image_digest or "",
        seccomp_profile_hash=record.seccomp_profile_hash or "",
        sandbox_profile_version=record.sandbox_profile_version or "",
    )
    if current_eval is None or current_eval.evaluation_id != record.evaluation_id:
        raise _ContextMismatch("approval_evaluation_changed")
    profile = _current_t2_profile()
    if (
        profile.image_digest != record.image_digest
        or profile.seccomp_profile_hash != record.seccomp_profile_hash
        or profile.sandbox_profile_version != record.sandbox_profile_version
        or record.harness_version != EVALUATION_HARNESS_VERSION
        or record.validator_version != VALIDATOR_VERSION
    ):
        raise _ContextMismatch("approval_t2_profile_changed")


def _recheck_or_invalidate(
    store: SkillActivationStore,
    approvals: ActivationApprovalStore,
    policy: PolicyService,
    engine: PolicyEngine,
    record: ApprovalRecord,
) -> None:
    try:
        _verify_skill_activation_context(store, policy, engine, record)
    except _ContextMismatch as exc:
        if record.status in {"pending", "approved"}:
            approvals.invalidate_skill_activation_approval(
                record.approval_id,
                reason_code=exc.code,
                actor="system",
            )
        raise SkillActivationError(exc.code) from None


def approve_skill_activation_approval(
    store: SkillActivationStore,
    approvals: ActivationApprovalStore,
    policy: PolicyService,
    engine: PolicyEngine,
    approval_id: str,
    confirmed_digest: str,
    *,
    reason: str = "",
) -> ApprovalRecord:
    """Explicitly grant one pending A5 activation approval after rechecking context."""
    record = _stored_approval(approvals, approval_id)
    if record.status != "pending":
        raise _status_error(record.status)
    expired = approvals.expire_skill_activation_if_due(approval_id)
    if expired is not None:
        raise SkillActivationError("approval_expired")
    record = _stored_approval(approvals, approval_id)
    if record.status != "pending":
        raise _status_error(record.status)
    _validate_binding(record, confirmed_digest)
    _recheck_or_invalidate(store, approvals, policy, engine, record)
    return approvals.decide(
        approval_id,
        grant=True,
        confirmed_digest=confirmed_digest,
        reason=reason,
        skill_activation_verified=True,
    )


def activate_executable_skill_approval(
    store: SkillActivationStore,
    approvals: ActivationApprovalStore,
    policy: PolicyService,
    engine: PolicyEngine,
    approval_id: str,
    confirmed_digest: str,
    *,
    requester: str = "agent:operator",
    actor: str = "user",
) -> ActiveVersionRecord:
    """Consume an approved A5 gate and activate the exact executable package."""
    record = _stored_approval(approvals, approval_id)
    if record.on_behalf_of != requester:
        raise SkillActivationError("approval_principal_mismatch")
    if record.status != "approved":
        raise _status_error(record.status)
    expired = approvals.expire_skill_activation_if_due(approval_id)
    if expired is not None:
        raise SkillActivationError("approval_expired")
    record = _stored_approval(approvals, approval_id)
    if record.status != "approved":
        raise _status_error(record.status)
    _validate_binding(record, confirmed_digest)
    _recheck_or_invalidate(store, approvals, policy, engine, record)
    return store.activate_executable_with_approval(
        approval_id=approval_id,
        confirmed_digest=confirmed_digest,
        package_id=record.skill_package_id or "",
        package_hash=record.skill_package_hash or "",
        skill_name=record.skill_name or "",
        version=record.skill_version or "",
        evaluation_id=record.evaluation_id or "",
        actor=actor,
    )


def revoke_executable_activation_approval(
    approvals: ActivationApprovalStore,
    approval_id: str,
    *,
    reason_code: str = "operator_revoked",
    actor: str = "user",
) -> ApprovalRecord:
    """Explicitly revoke a pending/approved A5 activation approval."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason_code):
        raise SkillActivationError("invalid_revocation_reason")
    try:
        return approvals.revoke_skill_activation_approval(
            approval_id, actor=actor, reason_code=reason_code
        )
    except ApprovalError as exc:
        message = str(exc)
        code = {
            "approval not found": "approval_not_found",
            "approval action is not skill.install": "approval_action_invalid",
            "approval is not revocable": "approval_not_revocable",
            "stored approval binding is invalid": "stored_approval_binding_invalid",
            "invalid revocation reason": "invalid_revocation_reason",
        }.get(message, "approval_revoke_failed")
        raise SkillActivationError(code) from None
