# SPDX-License-Identifier: Apache-2.0

"""Least-privilege, version-bound skill capability grants (ADR-070).

A grant binds an explicit principal to the intersection of three sets for
one activated package version: capabilities the package requested,
capabilities the operator explicitly approved, and the policy ceiling
(capabilities the policy engine allows for the skill principal on that skill
version); active executable-trust versions additionally require the current
consumed digest-bound A5 activation approval and are capped by its approved
effective envelope. Empty intersections are rejected. Grant and revoke
changes pass the existing PolicyService gate for the reserved
`skill.grant_capability` action (default-deny); a skill can never grant or
expand its own capabilities. `effective_capabilities` is a pure re-check on
every use: it re-resolves the active pointer, the package record, grant
status/expiry/revocation, the A5 envelope for executable packages and the
policy ceiling, returning an empty set on any inconsistency. Grants activate
nothing new and execute nothing.
"""

from __future__ import annotations

import hmac
import re
import time
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.approvals import (
    ApprovalError,
    ApprovalRecord,
    skill_activation_digest_from_record,
)
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.skill_packages import (
    REQUESTABLE_CAPABILITIES,
    RESERVED_CAPABILITIES,
    ActiveVersionRecord,
    SkillPackageRecord,
    resolve_package_record,
)
from eis.policy import (
    Action,
    PolicyContext,
    PolicyEngine,
    PolicyInputError,
    PolicyRequest,
    Principal,
    Resource,
)

GRANT_ACTION = "skill.grant_capability"
GRANTOR_PRINCIPAL = "agent:operator"
MAX_GRANT_CAPABILITIES = 20
MAX_TTL_MS = 3650 * 86_400_000

_PRINCIPAL_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}(:[A-Za-z0-9][A-Za-z0-9_.\-]{0,63})?$"
)
_GRANT_ID_RE = re.compile(r"^grt_[0-9a-f]{32}$")
_CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,2}$")


@dataclass(frozen=True)
class GrantDraft:
    skill_name: str
    package_id: str
    package_hash: str
    version: str
    principal: str
    capabilities: tuple[str, ...]
    expires_at_ms: int
    policy_version: str
    policy_hash: str


@dataclass(frozen=True)
class GrantRecord:
    grant_id: str
    skill_name: str
    package_id: str
    package_hash: str
    version: str
    principal: str
    capabilities: tuple[str, ...]
    status: Literal["active", "revoked"]
    expires_at_ms: int
    policy_version: str
    policy_hash: str
    created_at_ms: int
    updated_at_ms: int
    revoked_at_ms: int | None


class GrantStore(Protocol):
    def get_package(self, package_id: str) -> SkillPackageRecord: ...

    def get_package_by_hash(self, package_hash: str) -> SkillPackageRecord: ...

    def get_active_pointer(self, skill_name: str) -> ActiveVersionRecord | None: ...

    def record_grant(self, draft: GrantDraft, *, actor: str = "user") -> GrantRecord: ...

    def get_grant(self, grant_id: str) -> GrantRecord: ...

    def revoke_grant_record(self, grant_id: str, *, actor: str = "user") -> GrantRecord: ...

    def get_consumed_skill_activation_approval(
        self,
        *,
        skill_name: str,
        package_id: str,
        package_hash: str,
        version: str,
    ) -> ApprovalRecord | None: ...

    def get_active_grant(self, skill_name: str, principal: str) -> GrantRecord | None: ...

    def list_grants(
        self, *, skill_name: str | None = None, limit: int = 100
    ) -> tuple[GrantRecord, ...]: ...


def validate_principal(principal: str) -> str:
    if not isinstance(principal, str) or not _PRINCIPAL_RE.fullmatch(principal):
        raise IncidentError("invalid_principal")
    if "*" in principal:
        raise IncidentError("invalid_principal")
    return principal


def validate_capability_tokens(values: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    cleaned: list[str] = []
    for value in values:
        if not isinstance(value, str) or "*" in value or not _CAPABILITY_RE.fullmatch(value):
            raise IncidentError("invalid_capability")
        if value in RESERVED_CAPABILITIES or value.startswith("net.egress"):
            raise IncidentError("reserved_capability")
        if value not in REQUESTABLE_CAPABILITIES:
            raise IncidentError("unsupported_capability")
        cleaned.append(value)
    if not cleaned:
        raise IncidentError("empty_capability_set")
    if len(set(cleaned)) != len(cleaned):
        raise IncidentError("duplicate_capability")
    if len(cleaned) > MAX_GRANT_CAPABILITIES:
        raise IncidentError("too_many_capabilities")
    return tuple(sorted(cleaned))


def _skill_resource(skill_name: str, version: str) -> Resource:
    try:
        return Resource("skill", identifier=f"{skill_name}@{version}")
    except PolicyInputError:
        raise IncidentError("invalid_skill_resource") from None


def _authorize_grant_change(
    policy: PolicyService,
    *,
    skill_name: str,
    version: str,
    principals: tuple[str, ...] = (GRANTOR_PRINCIPAL,),
) -> None:
    """Recorded policy gate: a human grantor must be allowed to change grants."""
    resource = _skill_resource(skill_name, version)
    invalid = False
    for value in dict.fromkeys(principals):
        try:
            principal = Principal.parse(value)
            request = PolicyRequest(
                principal=principal,
                action=Action(GRANT_ACTION),
                resource=resource,
                context=PolicyContext(source="cli"),
            )
        except PolicyInputError:
            invalid = True
            continue
        decision = policy.evaluate(request)
        if decision.effect == "allow":
            return
    if invalid:
        raise IncidentError("invalid_grant_request")
    raise IncidentError("grant_denied_policy")


def policy_ceiling(
    engine: PolicyEngine, *, skill_name: str, version: str, candidates: tuple[str, ...]
) -> frozenset[str]:
    """Capabilities the policy explicitly allows for this skill version."""
    try:
        principal = Principal.parse(f"skill:{skill_name}@{version}")
    except PolicyInputError:
        return frozenset()
    resource = _skill_resource(skill_name, version)
    allowed: set[str] = set()
    for capability in candidates:
        decision = engine.evaluate(
            PolicyRequest(
                principal=principal,
                action=Action(capability),
                resource=resource,
                context=PolicyContext(source="cli"),
            )
        )
        if decision.effect == "allow":
            allowed.add(capability)
    return frozenset(allowed)


def intersect_capabilities(
    *,
    requested: tuple[str, ...],
    approved: tuple[str, ...],
    ceiling: frozenset[str],
) -> tuple[str, ...]:
    effective = tuple(sorted(set(requested) & set(approved) & set(ceiling)))
    if not effective:
        raise IncidentError("empty_intersection")
    return effective


def _executable_activation_approval(
    store: GrantStore,
    engine: PolicyEngine,
    package: SkillPackageRecord,
    pointer: ActiveVersionRecord,
) -> ApprovalRecord:
    if not package.name or not package.version:
        raise IncidentError("grant_denied_invalid")
    try:
        approval = store.get_consumed_skill_activation_approval(
            skill_name=package.name,
            package_id=package.package_id,
            package_hash=package.package_hash,
            version=package.version,
        )
    except IncidentError:
        raise IncidentError("activation_approval_required") from None
    if approval is None:
        raise IncidentError("activation_approval_required")
    if (
        approval.action != "skill.install"
        or approval.risk_class != "A5"
        or approval.status != "consumed"
        or approval.resource != f"skill:{package.name}@{package.version}"
        or approval.skill_package_id != package.package_id
        or approval.skill_package_hash != package.package_hash
        or approval.skill_name != package.name
        or approval.skill_version != package.version
        or pointer.package_id != package.package_id
        or pointer.package_hash != package.package_hash
    ):
        raise IncidentError("activation_approval_changed")
    try:
        expected = skill_activation_digest_from_record(approval)
    except ApprovalError:
        raise IncidentError("stored_approval_binding_invalid") from None
    if not hmac.compare_digest(approval.request_digest, expected):
        raise IncidentError("stored_approval_binding_invalid")
    if not set(approval.effective_capabilities) <= set(approval.requested_capabilities):
        raise IncidentError("stored_approval_binding_invalid")
    if (
        engine.policy_version != approval.policy_version
        or engine.policy_hash != approval.policy_hash
    ):
        raise IncidentError("approval_policy_changed")
    return approval


def grant_skill_capabilities(
    store: GrantStore,
    policy: PolicyService,
    engine: PolicyEngine,
    identifier: str,
    *,
    principal: str,
    approved: list[str] | tuple[str, ...],
    ttl_ms: int,
    actor: str = "user",
    now_ms: int | None = None,
    grantor: str | None = None,
) -> GrantRecord:
    """Grant the intersection for the currently active declarative version."""
    principal = validate_principal(principal)
    approved_set = validate_capability_tokens(approved)
    if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int) or not (1 <= ttl_ms <= MAX_TTL_MS):
        raise IncidentError("invalid_expiry")
    package = resolve_package_record(store, identifier)  # type: ignore[arg-type]
    if package.status != "quarantined" or package.trust_class not in {
        "quarantined-declarative",
        "quarantined-executable",
    }:
        raise IncidentError("grant_denied_invalid")
    if not package.name or not package.version:
        raise IncidentError("grant_denied_invalid")
    pointer = store.get_active_pointer(package.name)
    executable_approval: ApprovalRecord | None = None
    if package.trust_class == "quarantined-executable":
        if (
            pointer is None
            or pointer.status != "active"
            or pointer.package_id != package.package_id
            or pointer.package_hash != package.package_hash
            or pointer.version != package.version
        ):
            raise IncidentError("activation_denied_executable")
        executable_approval = _executable_activation_approval(store, engine, package, pointer)
    elif (
        pointer is None
        or pointer.status != "active"
        or pointer.package_id != package.package_id
        or pointer.package_hash != package.package_hash
        or pointer.version != package.version
    ):
        raise IncidentError("skill_not_active")
    _authorize_grant_change(
        policy,
        skill_name=package.name,
        version=package.version,
        principals=(grantor or GRANTOR_PRINCIPAL, GRANTOR_PRINCIPAL),
    )
    ceiling = policy_ceiling(
        engine,
        skill_name=package.name,
        version=package.version,
        candidates=tuple(sorted(set(package.capabilities) & set(approved_set))),
    )
    if executable_approval is not None:
        ceiling = frozenset(set(ceiling) & set(executable_approval.effective_capabilities))
    effective = intersect_capabilities(
        requested=package.capabilities, approved=approved_set, ceiling=ceiling
    )
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    draft = GrantDraft(
        skill_name=package.name,
        package_id=package.package_id,
        package_hash=package.package_hash,
        version=package.version,
        principal=principal,
        capabilities=effective,
        expires_at_ms=now + ttl_ms,
        policy_version=engine.policy_version,
        policy_hash=engine.policy_hash,
    )
    return store.record_grant(draft, actor=actor)


def revoke_skill_grant(
    store: GrantStore,
    policy: PolicyService,
    grant_id: str,
    *,
    actor: str = "user",
    grantor: str | None = None,
) -> GrantRecord:
    """Revoke one grant through the same recorded policy gate."""
    if not _GRANT_ID_RE.fullmatch(grant_id):
        raise IncidentError("grant_not_found")
    grant = store.get_grant(grant_id)
    _authorize_grant_change(
        policy,
        skill_name=grant.skill_name,
        version=grant.version,
        principals=(grantor or GRANTOR_PRINCIPAL, GRANTOR_PRINCIPAL),
    )
    return store.revoke_grant_record(grant_id, actor=actor)


def effective_capabilities(
    store: GrantStore,
    engine: PolicyEngine,
    skill_name: str,
    principal: str,
    *,
    now_ms: int | None = None,
) -> frozenset[str]:
    """Re-resolve activation, package, grant, expiry and ceiling on every call."""
    try:
        principal = validate_principal(principal)
    except IncidentError:
        return frozenset()
    pointer = store.get_active_pointer(skill_name)
    if pointer is None:
        return frozenset()
    try:
        package = store.get_package(pointer.package_id)
    except IncidentError:
        return frozenset()
    if (
        package.package_hash != pointer.package_hash
        or package.trust_class not in {"quarantined-declarative", "quarantined-executable"}
        or package.status != "quarantined"
        or package.version != pointer.version
        or package.name != skill_name
    ):
        return frozenset()
    approval: ApprovalRecord | None = None
    if package.trust_class == "quarantined-executable":
        try:
            approval = _executable_activation_approval(store, engine, package, pointer)
        except IncidentError:
            return frozenset()
    grant = store.get_active_grant(skill_name, principal)
    if grant is None or grant.status != "active" or grant.package_hash != pointer.package_hash:
        return frozenset()
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    if now >= grant.expires_at_ms:
        return frozenset()
    ceiling = policy_ceiling(
        engine, skill_name=skill_name, version=package.version, candidates=grant.capabilities
    )
    effective = set(grant.capabilities) & set(package.capabilities) & set(ceiling)
    if approval is not None:
        effective &= set(approval.effective_capabilities)
    return frozenset(effective)
