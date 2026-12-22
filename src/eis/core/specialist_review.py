# SPDX-License-Identifier: Apache-2.0

"""Automatic specialist review inside the durable task lifecycle (ADR-081).

Opt-in only. Deterministic, documented role selection maps the task goal to
registered roles with fixed precedence and a hard per-review budget; the
review then reuses the ADR-078 delegation service and the ADR-079 synthesis
service with a real evidence resolver. Every specialist call rechecks policy
and effective capabilities and passes the gateway's consent gate. Existing
delegation records are reused, never duplicated: a running (orphaned)
delegation requires explicit recovery, and a terminal delegation for a role is
never reissued automatically. Durable task links to delegation and synthesis
records are written atomically with content-free audit events.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from eis.core.audit_chain import AuditIntegrityError
from eis.core.delegation import (
    DelegationError,
    DelegationStore,
    TaskLookup,
    run_delegation,
)
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.review_records import ReviewRecordStore, ReviewRoleDecision
from eis.core.specialists import (
    DelegationConstraints,
    SpecialistError,
    SpecialistRole,
    get_role,
)
from eis.core.synthesis import (
    DelegationResultSource,
    EvidenceResolver,
    SynthesisOutcome,
    SynthesisStore,
    synthesize_delegations,
)
from eis.core.task_links import TaskLinkStore
from eis.policy import PolicyEngine

REVIEW_VERSION = "specialist-review-v1"

# Deterministic selection: fixed precedence, whole-word, case-insensitive, over
# the task goal only. Every matching role is kept in this order, then capped by
# the review budget (three roles). No match means no review. Ambiguous goals
# review every matching role; nothing is averaged or dropped silently below the
# cap, and the cap is documented as a hard limit.
_ROLE_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "debugging",
        re.compile(
            r"\b(?:bug|crash|debug|error|exception|fail|failed|failure|regression|"
            r"root cause|traceback)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "security",
        re.compile(
            r"\b(?:cve|credential|exploit|owasp|scanner|secret|security|"
            r"vulnerability|vulnerable)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "testing",
        re.compile(r"\b(?:coverage|flaky|pytest|test|tests|testing)\b", re.IGNORECASE),
    ),
    (
        "architecture",
        re.compile(
            r"\b(?:architecture|coupling|dependencies|dependency|design|impact|"
            r"module|refactor|structure)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "release",
        re.compile(
            r"\b(?:changelog|deploy|deployment|packaging|publish|readiness|release|version)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "knowledge",
        re.compile(
            r"\b(?:incident|knowledge|learnings|pattern|post-?mortem|postmortem)\b",
            re.IGNORECASE,
        ),
    ),
)


class ReviewDelegationStore(DelegationStore, DelegationResultSource, Protocol):
    """Delegation lifecycle plus validated-result access."""


EvidenceFactory = Callable[..., EvidenceResolver]


@dataclass(frozen=True)
class ReviewBudget:
    max_roles: int = 3
    max_tokens: int = 180_000
    max_seconds: int = 900
    max_child_tasks: int = 3


REVIEW_BUDGET = ReviewBudget()


@dataclass(frozen=True)
class SpecialistReviewConfig:
    delegations: ReviewDelegationStore
    syntheses: SynthesisStore
    links: TaskLinkStore
    reviews: ReviewRecordStore
    evidence_for_task: EvidenceFactory


@dataclass(frozen=True)
class SpecialistReviewOutcome:
    roles: tuple[str, ...]
    completed_roles: tuple[str, ...]
    failed_roles: tuple[tuple[str, str], ...]
    skipped_roles: tuple[str, ...]
    synthesis: SynthesisOutcome | None


def match_review_roles(goal: str) -> tuple[str, ...]:
    """Every matching role in fixed precedence order (no cap)."""
    if not isinstance(goal, str):
        raise SpecialistError("invalid_objective")
    return tuple(name for name, pattern in _ROLE_SIGNALS if pattern.search(goal))


def select_review_roles(goal: str) -> tuple[str, ...]:
    """Deterministic selection capped by the documented review budget."""
    return match_review_roles(goal)[: REVIEW_BUDGET.max_roles]


def validate_review_budget(
    roles: Sequence[SpecialistRole], budget: ReviewBudget = REVIEW_BUDGET
) -> None:
    """Enforce total time, token and child-task budgets across selected roles."""
    selected = tuple(roles)
    if not selected:
        return
    if len(selected) > budget.max_roles or len(selected) > budget.max_child_tasks:
        raise SpecialistError("review_budget_exceeded")
    if sum(role.limits.max_tokens for role in selected) > budget.max_tokens:
        raise SpecialistError("review_budget_exceeded")
    if sum(role.limits.deadline_seconds for role in selected) > budget.max_seconds:
        raise SpecialistError("review_budget_exceeded")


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
    actor: str = "user",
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
        return SpecialistReviewOutcome((), (), (), (), None)
    selected_roles = tuple(get_role(name) for name in selected)
    validate_review_budget(selected_roles)

    existing = config.delegations.list_delegations(parent_task_id=parent_task_id, limit=100)
    if any(record.status == "running" for record in existing):
        raise DelegationError("delegation_unverified")

    review_id = f"rev_{uuid.uuid4().hex}"
    completed: list[str] = []
    failed: list[tuple[str, str]] = []
    skipped: list[str] = []
    consumed_tokens = 0
    consumed_seconds = 0
    stopped = False
    for role in selected_roles:
        role_records = [record for record in existing if record.role_name == role.name]
        if role_records:
            # Backfill links idempotently after restart; never resend a request.
            for record in role_records:
                config.links.record_link(
                    parent_task_id, "delegation", record.delegation_id, actor=actor
                )
            if any(record.status in {"completed", "blocked"} for record in role_records):
                completed.append(role.name)
            else:
                failed.append((role.name, role_records[0].status))
            continue
        if (
            consumed_tokens + role.limits.max_tokens > REVIEW_BUDGET.max_tokens
            or consumed_seconds + role.limits.deadline_seconds > REVIEW_BUDGET.max_seconds
        ):
            skipped.append(role.name)
            continue
        try:
            delegation = await run_delegation(
                config.delegations,
                tasks,
                policy,
                engine,
                gateway,
                parent_task_id,
                role_name=role.name,
                objective=goal,
                project_scope=(project_id,) if project_id is not None else (),
                constraints=DelegationConstraints(
                    read_only=True,
                    max_steps=role.limits.max_steps,
                    max_tokens=role.limits.max_tokens,
                    deadline_seconds=role.limits.deadline_seconds,
                ),
                actor=actor,
            )
        except AuditIntegrityError:
            raise
        except DelegationError as exc:
            failed.append((role.name, exc.code))
            if exc.code == "delegation_unverified":
                stopped = True
                break
            continue
        config.links.record_link(
            parent_task_id, "delegation", delegation.record.delegation_id, actor=actor
        )
        completed.append(role.name)
        consumed_tokens += role.limits.max_tokens
        consumed_seconds += role.limits.deadline_seconds

    if stopped:
        decided = set(completed) | {name for name, _ in failed} | set(skipped)
        skipped.extend(role.name for role in selected_roles if role.name not in decided)
    decisions = (
        tuple(ReviewRoleDecision(name, "completed") for name in completed)
        + tuple(ReviewRoleDecision(name, "failed", code) for name, code in failed)
        + tuple(ReviewRoleDecision(name, "skipped", "review_budget") for name in skipped)
    )
    config.reviews.record_review(parent_task_id, review_id, decisions, actor=actor)
    if not completed:
        return SpecialistReviewOutcome(selected, (), tuple(failed), tuple(skipped), None)
    synthesis = await synthesize_delegations(
        config.syntheses,
        config.delegations,
        tasks,
        policy,
        parent_task_id,
        roles=tuple(completed),
        resolver=config.evidence_for_task(
            session_id=session_id,
            project_id=project_id,
            parent_task_id=parent_task_id,
        ),
        gateway=gateway,
        summarize=False,
        actor=actor,
    )
    config.links.record_link(
        parent_task_id, "synthesis", synthesis.record.synthesis_id, actor=actor
    )
    return SpecialistReviewOutcome(
        selected, tuple(completed), tuple(failed), tuple(skipped), synthesis
    )
