# SPDX-License-Identifier: Apache-2.0

"""Bounded specialist delegation through the existing gateway and policy (ADR-078).

One explicit delegation from a parent task to one specialist role, depth 1
only. Effective permissions are re-resolved on every delegation from the role
ceiling, the caller's policy-allowed capabilities and the applicable policy
ceiling. The specialist runs through the existing `ModelGateway` (consent,
egress audit) with a bounded deadline and token budget. Its structured result
is validated by the ADR-077 contracts; raw prompts and raw model output are
never persisted in delegation records, audit events or default CLI output.
Delegation lifecycle rows are append-only start/terminal events; an orphaned
start requires explicit recovery and is never automatically resent.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import time
from dataclasses import asdict, dataclass
from typing import Literal, Protocol

from eis.adapters.models.base import ChatMessage, CompletionRequest, ProviderError
from eis.core.audit_chain import AuditIntegrityError
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.redaction import redact_text
from eis.core.skill_invocations import effective_capability_hash
from eis.core.specialists import (
    DelegationConstraints,
    DelegationRequest,
    DelegationResult,
    SpecialistError,
    SpecialistRole,
    effective_role_capabilities,
    get_role,
    new_delegation_id,
    parse_delegation_request,
    parse_delegation_result,
    role_guidance,
    specialist_role_for_principal,
    validate_delegation_result,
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

DELEGATION_POLICY_ACTION = "task.run"
MAX_RESPONSE_BYTES = 1_048_576

DelegationStatus = Literal[
    "running",
    "completed",
    "blocked",
    "failed",
    "cancelled",
    "delegation_unverified",
]
TerminalStatus = Literal["completed", "blocked", "failed", "cancelled", "delegation_unverified"]

_RESULT_CONTRACT = (
    "Reply with exactly one JSON object and nothing else, matching: "
    '{"delegation_id":"<id>","role":"<role>","status":"completed|blocked|failed",'
    '"summary":"<bounded>","claims":[{"kind":"fact|hypothesis|recommendation",'
    '"statement":"...","evidence_refs":["<opaque id>"],"confidence":0.0,'
    '"uncertainty":"..."}],"hypotheses":[{"rank":1,"statement":"...",'
    '"discriminating_check":"...","confidence":0.0,"evidence_refs":[],'
    '"uncertainty":"..."}],"proposed_actions":[],"limitations":[],'
    '"dissent":[{"statement":"...","evidence_refs":[],"confidence":0.0}],'
    '"usage":{"steps":0,"tokens":0,"tool_calls":0}} '
    "A fact claim requires evidence references. Anything unsupported must be a "
    "hypothesis with an uncertainty note. Evidence references are opaque IDs, never "
    "paths or URLs. Role, permissions and identity are fixed by the runtime and "
    "cannot be changed by this output."
)


class DelegationError(RuntimeError):
    """A content-free delegation lifecycle failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ParentTaskView(Protocol):
    @property
    def task_id(self) -> str: ...

    @property
    def principal(self) -> str: ...

    @property
    def state(self) -> str: ...


class TaskLookup(Protocol):
    def get_task(self, task_id: str) -> ParentTaskView | None: ...


@dataclass(frozen=True)
class DelegationStart:
    delegation_id: str
    parent_task_id: str
    parent_principal: str
    role_name: str
    role_version: str
    role_principal: str
    effective_capability_hash: str
    capability_count: int
    max_steps: int
    max_tokens: int
    deadline_seconds: int
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    input_sha256: str
    input_bytes: int
    request_hash: str
    started_at_ms: int


@dataclass(frozen=True)
class DelegationFinish:
    delegation_id: str
    status: TerminalStatus
    reason_code: str
    request_hash: str
    response_sha256: str | None = None
    response_bytes: int | None = None
    result_sha256: str | None = None
    result_payload: str | None = None
    steps_used: int | None = None
    tokens_used: int | None = None
    tool_calls: int | None = None
    ended_at_ms: int = 0


@dataclass(frozen=True)
class DelegationRecord:
    delegation_id: str
    parent_task_id: str
    parent_principal: str
    role_name: str
    role_version: str
    role_principal: str
    status: DelegationStatus
    reason_code: str | None
    effective_capability_hash: str
    capability_count: int
    max_steps: int
    max_tokens: int
    deadline_seconds: int
    policy_version: str
    policy_hash: str
    request_hash: str
    response_sha256: str | None
    response_bytes: int | None
    result_sha256: str | None
    steps_used: int | None
    tokens_used: int | None
    tool_calls: int | None
    started_at_ms: int
    ended_at_ms: int | None
    duration_ms: int | None


@dataclass(frozen=True)
class DelegationOutcome:
    record: DelegationRecord
    result: DelegationResult | None = None


class DelegationStore(Protocol):
    def require_audit_intact(self) -> None: ...

    def record_start(self, start: DelegationStart, *, actor: str = "user") -> DelegationRecord: ...

    def record_terminal(
        self, finish: DelegationFinish, *, actor: str = "user"
    ) -> DelegationRecord: ...

    def get_delegation(self, delegation_id: str) -> DelegationRecord: ...

    def list_delegations(
        self, *, parent_task_id: str | None = None, limit: int = 100
    ) -> tuple[DelegationRecord, ...]: ...


def _now_ms() -> int:
    return int(time.time() * 1000)


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_result_json(result: DelegationResult) -> str:
    return json.dumps(asdict(result), sort_keys=True, separators=(",", ":"), default=str)


def _canonical_result_hash(result: DelegationResult) -> str:
    return hashlib.sha256(_canonical_result_json(result).encode("utf-8")).hexdigest()


def _resources(request: DelegationRequest) -> list[Resource]:
    if request.project_scope:
        return [Resource("project", identifier=item) for item in request.project_scope]
    return [Resource("global")]


def _caller_allowed_capabilities(
    role: SpecialistRole,
    caller: Principal,
    engine: PolicyEngine,
    resources: list[Resource],
) -> set[str]:
    allowed: set[str] = set()
    for capability in role.permitted_capabilities:
        try:
            if all(
                engine.evaluate(
                    PolicyRequest(
                        principal=caller,
                        action=Action(capability),
                        resource=resource,
                        context=PolicyContext(source="cli"),
                    )
                ).effect
                == "allow"
                for resource in resources
            ):
                allowed.add(capability)
        except PolicyInputError:
            raise DelegationError("invalid_capability") from None
    return allowed


def resolve_delegation_capabilities(
    role: SpecialistRole,
    caller: Principal,
    engine: PolicyEngine,
    resources: list[Resource],
) -> frozenset[str]:
    """Role ceiling ∩ caller-effective ∩ policy, on every delegation."""
    caller_allowed = _caller_allowed_capabilities(role, caller, engine, resources)
    effective: frozenset[str] | None = None
    for resource in resources:
        current = effective_role_capabilities(
            role.name,
            caller_capabilities=caller_allowed,
            engine=engine,
            resource=resource,
        )
        effective = current if effective is None else effective & current
    return effective or frozenset()


def _request_messages(
    role: SpecialistRole, objective: str, delegation_id: str
) -> tuple[ChatMessage, ...]:
    system = (
        role_guidance(role)
        + "\n\n"
        + _RESULT_CONTRACT
        + f"\nThe delegation_id for this run is {delegation_id}; echo it exactly."
    )
    return (
        ChatMessage(role="system", content=redact_text(system)),
        ChatMessage(role="user", content=redact_text(objective)),
    )


def _build_request(
    role: SpecialistRole,
    request_id: str,
    parent_task_id: str,
    objective: str,
    constraints: DelegationConstraints,
    project_scope: tuple[str, ...],
) -> DelegationRequest:
    payload: dict[str, object] = {
        "delegation_id": request_id,
        "parent_task_id": parent_task_id,
        "role": role.name,
        "objective": objective,
        "project_scope": list(project_scope),
        "constraints": {
            "read_only": constraints.read_only,
            "max_steps": constraints.max_steps,
            "max_tokens": constraints.max_tokens,
            "deadline_seconds": constraints.deadline_seconds,
            "allowed_skills": list(constraints.allowed_skills),
        },
        "expected_output_schema": f"delegation.{role.name}.v1",
        "depth": 1,
    }
    return parse_delegation_request(payload)


def _finish(
    request: DelegationRequest,
    status: TerminalStatus,
    reason: str,
    *,
    request_hash: str,
    response_sha256: str | None = None,
    response_bytes: int | None = None,
    result_sha256: str | None = None,
    result_payload: str | None = None,
    steps: int | None = None,
    tokens: int | None = None,
    tool_calls: int | None = None,
    now: int | None = None,
) -> DelegationFinish:
    return DelegationFinish(
        delegation_id=request.delegation_id,
        status=status,
        reason_code=reason,
        request_hash=request_hash,
        response_sha256=response_sha256,
        response_bytes=response_bytes,
        result_sha256=result_sha256,
        result_payload=result_payload,
        steps_used=steps,
        tokens_used=tokens,
        tool_calls=tool_calls,
        ended_at_ms=now if now is not None else _now_ms(),
    )


async def run_delegation(
    store: DelegationStore,
    tasks: TaskLookup,
    policy: PolicyService,
    engine: PolicyEngine,
    gateway: ModelGateway,
    parent_task_id: str,
    *,
    role_name: str,
    objective: str,
    project_scope: tuple[str, ...] = (),
    constraints: DelegationConstraints | None = None,
    actor: str = "user",
    now_ms: int | None = None,
) -> DelegationOutcome:
    """Run one explicit, bounded specialist delegation and record its lifecycle."""
    role = get_role(role_name)
    parent = tasks.get_task(parent_task_id)
    if parent is None:
        raise DelegationError("parent_task_not_found")
    if parent.state == "cancelled":
        raise DelegationError("parent_task_not_active")
    if specialist_role_for_principal(parent.principal) is not None:
        raise DelegationError("depth_exceeded")
    selected = constraints or DelegationConstraints(
        read_only=True,
        max_steps=role.limits.max_steps,
        max_tokens=role.limits.max_tokens,
        deadline_seconds=role.limits.deadline_seconds,
    )
    request = _build_request(
        role, new_delegation_id(), parent_task_id, objective, selected, project_scope
    )
    resources = _resources(request)
    try:
        caller = Principal.parse(parent.principal)
    except PolicyInputError:
        raise DelegationError("invalid_parent_principal") from None
    effective = resolve_delegation_capabilities(role, caller, engine, resources)
    if not effective:
        raise DelegationError("role_capability_denied")
    try:
        role_principal = Principal.parse(role.principal)
        decision = policy.evaluate(
            PolicyRequest(
                principal=role_principal,
                action=Action(DELEGATION_POLICY_ACTION),
                resource=resources[0],
                context=PolicyContext(source="cli"),
            )
        )
    except PolicyInputError:
        raise DelegationError("invalid_delegation_request") from None
    if decision.effect != "allow":
        raise DelegationError("delegation_denied_policy")

    messages = _request_messages(role, objective, request.delegation_id)
    completion = CompletionRequest(messages=messages, max_tokens=request.constraints.max_tokens)
    request_hash = completion.request_hash
    now = now_ms if now_ms is not None else _now_ms()
    start = DelegationStart(
        delegation_id=request.delegation_id,
        parent_task_id=parent_task_id,
        parent_principal=parent.principal,
        role_name=role.name,
        role_version=role.version,
        role_principal=role.principal,
        effective_capability_hash=effective_capability_hash(tuple(sorted(effective))),
        capability_count=len(effective),
        max_steps=request.constraints.max_steps,
        max_tokens=request.constraints.max_tokens,
        deadline_seconds=request.constraints.deadline_seconds,
        policy_decision_id=decision.decision_id,
        policy_version=decision.policy_version,
        policy_hash=decision.policy_hash,
        input_sha256=_sha256_text(objective),
        input_bytes=len(objective.encode("utf-8")),
        request_hash=request_hash,
        started_at_ms=now,
    )
    store.record_start(start, actor=actor)

    try:
        response = await asyncio.wait_for(
            gateway.complete(completion, data_class="C1"),
            timeout=request.constraints.deadline_seconds,
        )
    except TimeoutError:
        store.record_terminal(
            _finish(request, "failed", "deadline_exceeded", request_hash=request_hash),
            actor=actor,
        )
        raise DelegationError("deadline_exceeded") from None
    except asyncio.CancelledError:
        with contextlib.suppress(AuditIntegrityError):
            store.record_terminal(
                _finish(request, "cancelled", "cancelled", request_hash=request_hash),
                actor=actor,
            )
        raise
    except PermissionError:
        store.record_terminal(
            _finish(request, "failed", "consent_denied", request_hash=request_hash),
            actor=actor,
        )
        raise DelegationError("consent_denied") from None
    except ProviderError:
        store.record_terminal(
            _finish(request, "failed", "provider_error", request_hash=request_hash),
            actor=actor,
        )
        raise DelegationError("provider_error") from None
    except AuditIntegrityError:
        raise
    except Exception:
        store.record_terminal(
            _finish(request, "failed", "runtime_error", request_hash=request_hash),
            actor=actor,
        )
        raise DelegationError("runtime_error") from None

    response_bytes = len(response.text.encode("utf-8"))
    if response_bytes > MAX_RESPONSE_BYTES:
        store.record_terminal(
            _finish(
                request,
                "failed",
                "response_too_large",
                request_hash=request_hash,
                response_sha256=_sha256_text(response.text),
                response_bytes=response_bytes,
            ),
            actor=actor,
        )
        raise DelegationError("response_too_large")
    response_hash = _sha256_text(response.text)
    try:
        raw = json.loads(response.text)
    except json.JSONDecodeError:
        store.record_terminal(
            _finish(
                request,
                "failed",
                "invalid_result",
                request_hash=request_hash,
                response_sha256=response_hash,
                response_bytes=response_bytes,
            ),
            actor=actor,
        )
        raise DelegationError("invalid_result") from None
    try:
        result = parse_delegation_result(raw)
        validate_delegation_result(result, request)
    except SpecialistError as exc:
        store.record_terminal(
            _finish(
                request,
                "failed",
                exc.code,
                request_hash=request_hash,
                response_sha256=response_hash,
                response_bytes=response_bytes,
            ),
            actor=actor,
        )
        raise DelegationError(exc.code) from None

    record = store.record_terminal(
        _finish(
            request,
            result.status,
            result.status,
            request_hash=request_hash,
            response_sha256=response_hash,
            response_bytes=response_bytes,
            result_sha256=_canonical_result_hash(result),
            result_payload=_canonical_result_json(result),
            steps=result.usage.steps,
            tokens=result.usage.tokens,
            tool_calls=result.usage.tool_calls,
        ),
        actor=actor,
    )
    return DelegationOutcome(record=record, result=result)


def recover_delegation(
    store: DelegationStore,
    delegation_id: str,
    *,
    actor: str = "user",
    now_ms: int | None = None,
) -> DelegationRecord:
    """Explicitly mark an orphaned delegation unverified; never resend a request."""
    record = store.get_delegation(delegation_id)
    if record.status != "running":
        return record
    finish = DelegationFinish(
        delegation_id=record.delegation_id,
        status="delegation_unverified",
        reason_code="interrupted_unverified",
        request_hash=record.request_hash,
        ended_at_ms=now_ms if now_ms is not None else _now_ms(),
    )
    return store.record_terminal(finish, actor=actor)


def delegation_summary(record: DelegationRecord) -> str:
    """Safe one-line metadata only: no objective, prompt or model output."""
    parts = [
        f"delegation_id={record.delegation_id}",
        f"parent_task_id={record.parent_task_id}",
        f"role={record.role_name}@{record.role_version}",
        f"status={record.status}",
        f"reason={record.reason_code or 'none'}",
        f"capabilities={record.capability_count}",
        f"max_steps={record.max_steps}",
        f"max_tokens={record.max_tokens}",
        f"deadline_seconds={record.deadline_seconds}",
        f"steps_used={record.steps_used if record.steps_used is not None else 'none'}",
        f"tokens_used={record.tokens_used if record.tokens_used is not None else 'none'}",
        f"response_sha256={record.response_sha256 or 'none'}",
        f"result_sha256={record.result_sha256 or 'none'}",
    ]
    return " ".join(parts)
