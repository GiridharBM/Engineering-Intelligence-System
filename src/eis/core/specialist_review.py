# SPDX-License-Identifier: Apache-2.0

"""Automatic specialist review inside the durable task lifecycle (ADR-080).

Opt-in only. Deterministic, documented role selection maps the task goal to
registered roles; the review then reuses the ADR-078 delegation service and
the ADR-079 synthesis service with a real evidence resolver. Every specialist
call rechecks policy and effective capabilities and passes the gateway's
consent gate. Existing delegation records are reused, never duplicated: a
running (orphaned) delegation requires explicit recovery, and a terminal
delegation for a role is never reissued automatically.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from eis.core.delegation import (
    DelegationError,
    DelegationStore,
    TaskLookup,
    run_delegation,
)
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.specialists import DelegationConstraints, SpecialistError, get_role
from eis.core.synthesis import (
    DelegationResultSource,
    EvidenceResolver,
    SynthesisOutcome,
    SynthesisStore,
    synthesize_delegations,
)
from eis.policy import PolicyEngine

REVIEW_VERSION = "specialist-review-v1"
# Deterministic selection: the debugging role is chosen when the goal names a
# failure-investigation signal. No match selects no role (no delegation).
_DEBUGGING_SIGNAL = re.compile(
    r"\b(?:bug|crash|debug|error|exception|fail|failed|failure|regression|"
    r"root cause|traceback)\b",
    re.IGNORECASE,
)


class ReviewDelegationStore(DelegationStore, DelegationResultSource, Protocol):
    """Delegation lifecycle plus validated-result access."""


EvidenceFactory = Callable[..., EvidenceResolver]


@dataclass(frozen=True)
class SpecialistReviewConfig:
    delegations: ReviewDelegationStore
    syntheses: SynthesisStore
    evidence_for_task: EvidenceFactory


@dataclass(frozen=True)
class SpecialistReviewOutcome:
    roles: tuple[str, ...]
    synthesis: SynthesisOutcome | None


def select_review_roles(goal: str) -> tuple[str, ...]:
    """Deterministic role selection for automatic review (documented rule set)."""
    if not isinstance(goal, str):
        raise SpecialistError("invalid_objective")
    return ("debugging",) if _DEBUGGING_SIGNAL.search(goal) else ()


async def review_task(
    config: SpecialistReviewConfig,
    *,
    tasks: TaskLookup,
    policy: PolicyService,
    engine: PolicyEngine,
    gateway: ModelGateway,
    parent_task_id: str,
    goal: str,
    session_id: str,
    project_id: str | None,
    roles: tuple[str, ...] | None = None,
) -> SpecialistReviewOutcome:
    """Run opt-in specialist review for one parent task without duplicating calls."""
    if roles is None:
        selected = select_review_roles(goal)
    else:
        if not roles or len(roles) > 6:
            raise SpecialistError("invalid_role")
        ordered: list[str] = []
        for value in roles:
            name = get_role(value).name
            if name not in ordered:
                ordered.append(name)
        selected = tuple(ordered)
    if not selected:
        return SpecialistReviewOutcome(roles=(), synthesis=None)

    existing = config.delegations.list_delegations(parent_task_id=parent_task_id, limit=100)
    if any(record.status == "running" for record in existing):
        raise DelegationError("delegation_unverified")
    seen_roles = {record.role_name for record in existing}
    for role_name in selected:
        if role_name in seen_roles:
            continue
        role = get_role(role_name)
        await run_delegation(
            config.delegations,
            tasks,
            policy,
            engine,
            gateway,
            parent_task_id,
            role_name=role_name,
            objective=goal,
            project_scope=(project_id,) if project_id is not None else (),
            constraints=DelegationConstraints(
                read_only=True,
                max_steps=role.limits.max_steps,
                max_tokens=role.limits.max_tokens,
                deadline_seconds=role.limits.deadline_seconds,
            ),
        )
    synthesis = await synthesize_delegations(
        config.syntheses,
        config.delegations,
        tasks,
        policy,
        parent_task_id,
        roles=selected,
        resolver=config.evidence_for_task(
            session_id=session_id,
            project_id=project_id,
            parent_task_id=parent_task_id,
        ),
        gateway=gateway,
        summarize=False,
    )
    return SpecialistReviewOutcome(roles=selected, synthesis=synthesis)
