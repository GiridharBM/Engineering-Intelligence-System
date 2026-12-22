# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only task review timeline from durable records (ADR-082).

The timeline is a projection over existing records only: specialist review
decisions, task-specialist links, delegation lifecycle events and synthesis
lifecycle events. It never starts a delegation or synthesis, never recovers an
orphan, never calls a provider and never appends an audit event. Conflicting
claims and explicit dissent stay visible with status `unresolved`; nothing is
marked resolved without recorded evidence. Evidence references are shown only
when the supplied resolver authorizes them for the task.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.delegation import DelegationRecord, TaskLookup
from eis.core.review_records import ReviewRecordStore
from eis.core.specialists import (
    DelegationResult,
    SpecialistError,
    parse_delegation_result,
)
from eis.core.synthesis import (
    DelegationResultSource,
    EvidenceResolver,
    SynthesisAggregate,
    SynthesisError,
    SynthesisStore,
    rebuild_synthesis_aggregate,
)
from eis.core.task_links import TaskLinkStore

TIMELINE_VERSION = "review-timeline-v1"
MAX_TIMELINE_LIMIT = 50
DEFAULT_TIMELINE_LIMIT = 20

_TASK_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_AFTER_RE = re.compile(r"^(?P<at>[0-9]{13})\|(?P<kind>[a-z_]+)\|(?P<id>[A-Za-z0-9:_-]{1,160})$")

_KIND_ORDER = {
    "review": 0,
    "delegation_started": 1,
    "delegation_terminated": 2,
    "synthesis_started": 3,
    "synthesis_terminated": 4,
}


class TimelineError(RuntimeError):
    """A content-free timeline read failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class TimelineDelegationSource(DelegationResultSource, Protocol):
    def list_delegations(
        self, *, parent_task_id: str | None = None, limit: int = 100
    ) -> tuple[DelegationRecord, ...]: ...


@dataclass(frozen=True)
class TimelineHypothesis:
    rank: int
    statement: str
    discriminating_check: str
    confidence: float
    uncertainties: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    sources: tuple[str, ...]


@dataclass(frozen=True)
class TimelineConflict:
    kind: str
    statements: tuple[str, ...]
    sources: tuple[str, ...]
    confidences: tuple[float, ...]
    evidence_refs: tuple[str, ...]
    note: str
    status: Literal["unresolved"] = "unresolved"


@dataclass(frozen=True)
class TimelineEntry:
    entry_id: str
    kind: str
    at_ms: int
    task_id: str
    role: str | None
    status: str
    reason_code: str | None
    delegation_id: str | None
    synthesis_id: str | None
    linked: bool
    evidence_refs: tuple[str, ...]
    unauthorized_evidence: int
    hypotheses: tuple[TimelineHypothesis, ...]
    conflicts: tuple[TimelineConflict, ...]
    dissent: tuple[TimelineConflict, ...]
    aggregate_status: str | None
    result_available: bool | None

    @property
    def sort_key(self) -> tuple[int, int, str]:
        return (self.at_ms, _KIND_ORDER[self.kind], self.entry_id)

    @property
    def cursor_key(self) -> str:
        return f"{self.at_ms:013d}|{self.kind}|{self.entry_id}"


@dataclass(frozen=True)
class TimelinePage:
    task_id: str
    entries: tuple[TimelineEntry, ...]
    next_cursor: str | None


def _authorized(
    references: tuple[str, ...], resolver: EvidenceResolver
) -> tuple[tuple[str, ...], int]:
    allowed = sorted({ref for ref in references if resolver.is_known(ref)})
    return tuple(allowed), len(set(references)) - len(allowed)


def _parse_result(payload: str) -> DelegationResult | None:
    try:
        return parse_delegation_result(json.loads(payload))
    except (json.JSONDecodeError, SpecialistError):
        return None


def _result_evidence(result: DelegationResult) -> tuple[str, ...]:
    references: set[str] = set()
    for claim in result.claims:
        references.update(claim.evidence_refs)
    for hypothesis in result.hypotheses:
        references.update(hypothesis.evidence_refs)
    for dissent in result.dissent:
        references.update(dissent.evidence_refs)
    return tuple(sorted(references))


def _delegation_hypotheses(
    result: DelegationResult, resolver: EvidenceResolver, role: str
) -> tuple[TimelineHypothesis, ...]:
    return tuple(
        TimelineHypothesis(
            rank=item.rank,
            statement=item.statement,
            discriminating_check=item.discriminating_check,
            confidence=item.confidence,
            uncertainties=() if item.uncertainty is None else (item.uncertainty,),
            evidence_refs=_authorized(item.evidence_refs, resolver)[0],
            sources=(role,),
        )
        for item in result.hypotheses
    )


def _delegation_dissent(
    result: DelegationResult, resolver: EvidenceResolver, role: str
) -> tuple[TimelineConflict, ...]:
    return tuple(
        TimelineConflict(
            kind="dissent",
            statements=(item.statement,),
            sources=(role,),
            confidences=(item.confidence,),
            evidence_refs=_authorized(item.evidence_refs, resolver)[0],
            note="explicit_specialist_dissent",
        )
        for item in result.dissent
    )


def _aggregate_entries(
    aggregate: SynthesisAggregate, resolver: EvidenceResolver
) -> tuple[
    tuple[str, ...],
    int,
    tuple[TimelineHypothesis, ...],
    tuple[TimelineConflict, ...],
    tuple[TimelineConflict, ...],
]:
    references = tuple(item.reference for item in aggregate.evidence)
    allowed, unauthorized = _authorized(references, resolver)
    hypotheses = tuple(
        TimelineHypothesis(
            rank=item.rank,
            statement=item.statement,
            discriminating_check=item.discriminating_check,
            confidence=item.confidence,
            uncertainties=item.uncertainties,
            evidence_refs=_authorized(item.evidence_refs, resolver)[0],
            sources=item.sources,
        )
        for item in aggregate.hypotheses
    )
    conflicts = tuple(
        TimelineConflict(
            kind=item.kind,
            statements=item.statements,
            sources=item.sources,
            confidences=item.confidences,
            evidence_refs=_authorized(item.evidence_refs, resolver)[0],
            note=item.note,
        )
        for item in aggregate.conflicts
    )
    dissent = tuple(
        TimelineConflict(
            kind=item.kind,
            statements=item.statements,
            sources=item.sources,
            confidences=item.confidences,
            evidence_refs=_authorized(item.evidence_refs, resolver)[0],
            note=item.note,
        )
        for item in aggregate.dissent
    )
    return allowed, unauthorized, hypotheses, conflicts, dissent


def _parse_after(value: str | None) -> tuple[int, str, str] | None:
    if value is None:
        return None
    match = _AFTER_RE.fullmatch(value)
    if match is None or match.group("kind") not in _KIND_ORDER:
        raise TimelineError("invalid_cursor")
    return (
        int(match.group("at")),
        match.group("kind"),
        match.group("id"),
    )


def build_timeline(
    task_id: str,
    *,
    tasks: TaskLookup,
    links: TaskLinkStore,
    delegations: TimelineDelegationSource,
    syntheses: SynthesisStore,
    reviews: ReviewRecordStore,
    resolver: EvidenceResolver,
    limit: int = DEFAULT_TIMELINE_LIMIT,
    after: str | None = None,
) -> TimelinePage:
    """Project a bounded page of the task's review timeline; performs no writes."""
    if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
        raise TimelineError("invalid_task")
    if tasks.get_task(task_id) is None:
        raise TimelineError("task_not_found")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_TIMELINE_LIMIT
    ):
        raise TimelineError("invalid_limit")
    cursor = _parse_after(after)
    try:
        link_rows = links.list_links(task_id, limit=100)
        delegation_rows = delegations.list_delegations(parent_task_id=task_id, limit=100)
        synthesis_rows = syntheses.list_syntheses(parent_task_id=task_id, limit=100)
        review_rows = reviews.list_reviews(task_id, limit=100)
    except ValueError as exc:
        raise TimelineError(str(exc)) from None
    linked = {(row.kind, row.record_id) for row in link_rows}
    entries: list[TimelineEntry] = []

    for review in review_rows:
        entries.append(
            TimelineEntry(
                entry_id=f"review:{review.review_id}:{review.role_name}",
                kind="review",
                at_ms=review.created_at_ms,
                task_id=task_id,
                role=review.role_name,
                status=review.status,
                reason_code=review.reason_code,
                delegation_id=None,
                synthesis_id=None,
                linked=False,
                evidence_refs=(),
                unauthorized_evidence=0,
                hypotheses=(),
                conflicts=(),
                dissent=(),
                aggregate_status=None,
                result_available=None,
            )
        )

    for delegation in delegation_rows:
        entries.append(
            TimelineEntry(
                entry_id=f"delegation:{delegation.delegation_id}:started",
                kind="delegation_started",
                at_ms=delegation.started_at_ms,
                task_id=task_id,
                role=delegation.role_name,
                status="interrupted" if delegation.status == "running" else "started",
                reason_code="awaiting_recovery" if delegation.status == "running" else None,
                delegation_id=delegation.delegation_id,
                synthesis_id=None,
                linked=("delegation", delegation.delegation_id) in linked,
                evidence_refs=(),
                unauthorized_evidence=0,
                hypotheses=(),
                conflicts=(),
                dissent=(),
                aggregate_status=None,
                result_available=None,
            )
        )
        if delegation.status == "running":
            continue
        result_available: bool
        evidence: tuple[str, ...] = ()
        unauthorized = 0
        hypotheses: tuple[TimelineHypothesis, ...] = ()
        dissent: tuple[TimelineConflict, ...] = ()
        try:
            payload = delegations.get_result_payload(delegation.delegation_id)
        except ValueError:
            result_available = False
        else:
            result_available = True
            parsed = _parse_result(payload)
            if parsed is None:
                evidence, unauthorized = (), 0
            else:
                evidence, unauthorized = _authorized(_result_evidence(parsed), resolver)
                hypotheses = _delegation_hypotheses(parsed, resolver, delegation.role_name)
                dissent = _delegation_dissent(parsed, resolver, delegation.role_name)
        status = "unverified" if delegation.status == "delegation_unverified" else delegation.status
        entries.append(
            TimelineEntry(
                entry_id=f"delegation:{delegation.delegation_id}:terminated",
                kind="delegation_terminated",
                at_ms=delegation.ended_at_ms or delegation.started_at_ms,
                task_id=task_id,
                role=delegation.role_name,
                status=status,
                reason_code=delegation.reason_code,
                delegation_id=delegation.delegation_id,
                synthesis_id=None,
                linked=("delegation", delegation.delegation_id) in linked,
                evidence_refs=evidence,
                unauthorized_evidence=unauthorized,
                hypotheses=hypotheses,
                conflicts=(),
                dissent=dissent,
                aggregate_status=None,
                result_available=result_available,
            )
        )

    for synthesis in synthesis_rows:
        entries.append(
            TimelineEntry(
                entry_id=f"synthesis:{synthesis.synthesis_id}:started",
                kind="synthesis_started",
                at_ms=synthesis.started_at_ms,
                task_id=task_id,
                role=None,
                status="interrupted" if synthesis.status == "running" else "started",
                reason_code="awaiting_recovery" if synthesis.status == "running" else None,
                delegation_id=None,
                synthesis_id=synthesis.synthesis_id,
                linked=("synthesis", synthesis.synthesis_id) in linked,
                evidence_refs=(),
                unauthorized_evidence=0,
                hypotheses=(),
                conflicts=(),
                dissent=(),
                aggregate_status=None,
                result_available=None,
            )
        )
        if synthesis.status == "running":
            continue
        synthesis_evidence: tuple[str, ...] = ()
        synthesis_unauthorized = 0
        synthesis_hypotheses: tuple[TimelineHypothesis, ...] = ()
        conflicts: tuple[TimelineConflict, ...] = ()
        synthesis_dissent: tuple[TimelineConflict, ...] = ()
        aggregate_status: str | None = None
        if synthesis.status == "completed":
            try:
                aggregate = rebuild_synthesis_aggregate(delegations, task_id, resolver=resolver)
            except SynthesisError as exc:
                aggregate_status = exc.code
            else:
                if aggregate.output_sha256 != synthesis.output_sha256:
                    # The reconstruction no longer matches the recorded decision:
                    # never present it as what the synthesis concluded.
                    aggregate_status = "mismatch"
                else:
                    aggregate_status = "available"
                    (
                        synthesis_evidence,
                        synthesis_unauthorized,
                        synthesis_hypotheses,
                        conflicts,
                        synthesis_dissent,
                    ) = _aggregate_entries(aggregate, resolver)
        synthesis_status = (
            "unverified" if synthesis.status == "synthesis_unverified" else synthesis.status
        )
        entries.append(
            TimelineEntry(
                entry_id=f"synthesis:{synthesis.synthesis_id}:terminated",
                kind="synthesis_terminated",
                at_ms=synthesis.ended_at_ms or synthesis.started_at_ms,
                task_id=task_id,
                role=None,
                status=synthesis_status,
                reason_code=synthesis.reason_code,
                delegation_id=None,
                synthesis_id=synthesis.synthesis_id,
                linked=("synthesis", synthesis.synthesis_id) in linked,
                evidence_refs=synthesis_evidence,
                unauthorized_evidence=synthesis_unauthorized,
                hypotheses=synthesis_hypotheses,
                conflicts=conflicts,
                dissent=synthesis_dissent,
                aggregate_status=aggregate_status,
                result_available=None,
            )
        )

    entries.sort(key=lambda item: item.sort_key)
    if cursor is not None:
        at, kind, entry_id = cursor
        threshold = (at, _KIND_ORDER[kind], entry_id)
        entries = [item for item in entries if item.sort_key > threshold]
    page = entries[:limit]
    next_cursor = page[-1].cursor_key if len(entries) > limit and page else None
    return TimelinePage(task_id=task_id, entries=tuple(page), next_cursor=next_cursor)
