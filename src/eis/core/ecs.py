# SPDX-License-Identifier: Apache-2.0

"""Deterministic Evidence Confidence Score (ECS) for M3 incidents.

ECS = 100 * (0.45*V + 0.25*E + 0.20*A + 0.10*R), documented in
EIS_MEMORY_ARCHITECTURE.md section 4. It is a transparent heuristic, not a
probability and not model-generated.

Persisted-fact mapping (v1, conservative): verification facts come only from
recorded `incident_verifications` rows. A run-based verification *with* an
evidence hash maps to V=1.0; manual review maps to V=0.9; a captured error
text with no verification maps to observed-only 0.5; otherwise hypothesised
0.2; superseded (not producible by the current schema) maps to 0.0. A
`verified` state with V<1.0 is rejected as inconsistent. Evidence quality E
is `user_statement` (0.6) for every record capturable today: no persisted
artifact/tool-output provenance exists yet, and an evidence hash alone never
implies artifact or tool-output evidence. Applicability A comes only from
explicit caller-supplied target context (default unknown 0.2); stack/version
relationship is asserted by the caller and bound by a context hash, never
inferred from incident text. Recency R = exp(-age_days/365) with future
timestamps clamped to age 0. Score records carry no incident text.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.incidents import IncidentError, IncidentRecord, VerificationRecord
from eis.core.project_scans import canonical_json_bytes

ECS_FORMULA_VERSION = "ecs-v1"
ECS_WEIGHTS = (0.45, 0.25, 0.20, 0.10)

ApplicabilityLevel = Literal["exact", "same_stack_different_version", "analogous", "unknown"]
EvidenceKind = Literal[
    "artifact_tool_output", "tool_output", "user_statement", "model_reasoning", "none"
]
VerificationBasis = Literal["run", "manual", "observed", "hypothesised", "superseded"]

_V_BY_BASIS: dict[str, float] = {
    "run": 1.0,
    "manual": 0.9,
    "observed": 0.5,
    "hypothesised": 0.2,
    "superseded": 0.0,
}
_E_BY_KIND: dict[str, float] = {
    "artifact_tool_output": 1.0,
    "tool_output": 0.8,
    "user_statement": 0.6,
    "model_reasoning": 0.3,
    "none": 0.0,
}
_A_BY_LEVEL: dict[str, float] = {
    "exact": 1.0,
    "same_stack_different_version": 0.7,
    "analogous": 0.4,
    "unknown": 0.2,
}
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TargetApplicability:
    """Explicit caller-asserted target context for the A component."""

    level: ApplicabilityLevel = "unknown"
    stack: str | None = None
    version: str | None = None

    def __post_init__(self) -> None:
        if self.level not in _A_BY_LEVEL:
            raise IncidentError("invalid_applicability")
        for token in (self.stack, self.version):
            if token is not None and (not token.strip() or not _TOKEN_RE.fullmatch(token.strip())):
                raise IncidentError("invalid_applicability")
        if self.level == "exact" and not (self.stack and self.version):
            raise IncidentError("invalid_applicability")
        if self.level in {"same_stack_different_version", "analogous"} and not self.stack:
            raise IncidentError("invalid_applicability")


def target_context_hash(applicability: TargetApplicability) -> str:
    document: dict[str, object] = {
        "applicability": applicability.level,
        "formula_version": ECS_FORMULA_VERSION,
        "stack": (applicability.stack or "").strip(),
        "version": (applicability.version or "").strip(),
    }
    return hashlib.sha256(canonical_json_bytes(document)).hexdigest()


@dataclass(frozen=True)
class EcsFacts:
    state: str
    has_run_evidence: bool
    has_manual_review: bool
    observed_error: bool
    evidence_kind: EvidenceKind
    applicability: TargetApplicability
    created_at_ms: int


@dataclass(frozen=True)
class EcsResult:
    ecs: float
    v: float
    e: float
    a: float
    r: float
    verification_basis: VerificationBasis
    age_days: float
    formula_version: str = ECS_FORMULA_VERSION


@dataclass(frozen=True)
class IncidentScoreDraft:
    incident_id: str
    ecs: float
    v: float
    e: float
    a: float
    r: float
    formula_version: str
    applicability: ApplicabilityLevel
    evidence_kind: EvidenceKind
    verification_basis: VerificationBasis
    state_at_scoring: str
    age_days: float
    target_context_hash: str
    facts_hash: str
    has_run_evidence: bool
    has_manual_review: bool
    observed_error: bool
    verification_count: int
    calculated_at_ms: int


@dataclass(frozen=True)
class IncidentScoreRecord:
    score_id: str
    incident_id: str
    ecs: float
    v: float
    e: float
    a: float
    r: float
    formula_version: str
    applicability: ApplicabilityLevel
    evidence_kind: EvidenceKind
    verification_basis: VerificationBasis
    state_at_scoring: str
    age_days: float
    target_context_hash: str
    facts_hash: str
    source_facts: dict[str, object]
    calculated_at_ms: int
    created_at_ms: int


class EcsScoreStore(Protocol):
    def get_incident(self, incident_id: str) -> IncidentRecord: ...

    def list_verifications(self, incident_id: str) -> tuple[VerificationRecord, ...]: ...

    def record_score(
        self, draft: IncidentScoreDraft, *, actor: str = "user"
    ) -> IncidentScoreRecord: ...

    def list_scores(
        self, incident_id: str, *, limit: int = 20
    ) -> tuple[IncidentScoreRecord, ...]: ...


def verification_basis(facts: EcsFacts) -> VerificationBasis:
    if facts.state == "superseded":
        return "superseded"
    if facts.has_run_evidence:
        return "run"
    if facts.has_manual_review:
        return "manual"
    if facts.observed_error:
        return "observed"
    return "hypothesised"


def component_values(facts: EcsFacts) -> tuple[float, float, float, VerificationBasis]:
    """Return raw (V, E, A, basis); rejects verified-without-matching-run."""
    basis = verification_basis(facts)
    v = _V_BY_BASIS[basis]
    if facts.state == "verified" and v < 1.0:
        raise IncidentError("ecs_inconsistent_verification")
    if facts.state not in {"hypothesised", "verified", "superseded"}:
        raise IncidentError("ecs_invalid_state")
    if facts.evidence_kind not in _E_BY_KIND:
        raise IncidentError("ecs_invalid_evidence_kind")
    return v, _E_BY_KIND[facts.evidence_kind], _A_BY_LEVEL[facts.applicability.level], basis


def recency_component(created_at_ms: int, calculated_at_ms: int) -> tuple[float, float]:
    """Return (R, age_days); future timestamps clamp to age 0."""
    if (
        isinstance(created_at_ms, bool)
        or isinstance(calculated_at_ms, bool)
        or not isinstance(created_at_ms, int)
        or not isinstance(calculated_at_ms, int)
        or created_at_ms < 1
        or calculated_at_ms < 1
    ):
        raise IncidentError("ecs_invalid_timestamp")
    age_days = max(0.0, (calculated_at_ms - created_at_ms) / 86_400_000)
    return math.exp(-age_days / 365.0), age_days


def compute_ecs(facts: EcsFacts, *, calculated_at_ms: int) -> EcsResult:
    """Pure deterministic ECS computation with stable rounding.

    Components are rounded half-even to 6 decimal places (Python ``round``);
    ECS is computed from raw components and rounded half-even to 2 places.
    """
    v, e, a, basis = component_values(facts)
    r, age_days = recency_component(facts.created_at_ms, calculated_at_ms)
    ecs_raw = 100.0 * (0.45 * v + 0.25 * e + 0.20 * a + 0.10 * r)
    return EcsResult(
        ecs=round(ecs_raw, 2),
        v=round(v, 6),
        e=round(e, 6),
        a=round(a, 6),
        r=round(r, 6),
        verification_basis=basis,
        age_days=round(age_days, 6),
    )


def ecs_facts_for_incident(
    record: IncidentRecord,
    verifications: tuple[VerificationRecord, ...],
    *,
    applicability: TargetApplicability | None = None,
) -> EcsFacts:
    """Map persisted incident/verification facts conservatively to ECS inputs."""
    return EcsFacts(
        state=record.state,
        has_run_evidence=any(
            item.method in {"test_run", "execution"} and bool(item.evidence_hash)
            for item in verifications
        ),
        has_manual_review=any(item.method == "manual_review" for item in verifications),
        observed_error=record.error_norm is not None,
        # Hashes alone never imply artifact/tool-output evidence; the only
        # evidence kind persisted today is the creator's statement.
        evidence_kind="user_statement",
        applicability=applicability or TargetApplicability(),
        created_at_ms=record.created_at_ms,
    )


def _facts_hash(
    *,
    facts: EcsFacts,
    result: EcsResult,
    incident_updated_at_ms: int,
    verification_ids: tuple[str, ...],
    context_hash: str,
) -> str:
    document: dict[str, object] = {
        "age_days": result.age_days,
        "applicability": facts.applicability.level,
        "created_at_ms": facts.created_at_ms,
        "evidence_kind": facts.evidence_kind,
        "formula_version": ECS_FORMULA_VERSION,
        "has_manual_review": facts.has_manual_review,
        "has_run_evidence": facts.has_run_evidence,
        "incident_updated_at_ms": incident_updated_at_ms,
        "observed_error": facts.observed_error,
        "r": result.r,
        "state": facts.state,
        "target_context_hash": context_hash,
        "verification_ids": sorted(verification_ids),
    }
    return hashlib.sha256(canonical_json_bytes(document)).hexdigest()


def score_incident(
    store: EcsScoreStore,
    incident_id: str,
    *,
    applicability: TargetApplicability | None = None,
    calculated_at_ms: int | None = None,
    actor: str = "user",
) -> IncidentScoreRecord:
    """Compute ECS from persisted facts and append it to score history."""
    record = store.get_incident(incident_id)
    verifications = store.list_verifications(incident_id)
    facts = ecs_facts_for_incident(record, verifications, applicability=applicability)
    calculated = calculated_at_ms if calculated_at_ms is not None else int(time.time() * 1000)
    result = compute_ecs(facts, calculated_at_ms=calculated)
    context_hash = target_context_hash(facts.applicability)
    draft = IncidentScoreDraft(
        incident_id=record.incident_id,
        ecs=result.ecs,
        v=result.v,
        e=result.e,
        a=result.a,
        r=result.r,
        formula_version=ECS_FORMULA_VERSION,
        applicability=facts.applicability.level,
        evidence_kind=facts.evidence_kind,
        verification_basis=result.verification_basis,
        state_at_scoring=facts.state,
        age_days=result.age_days,
        target_context_hash=context_hash,
        facts_hash=_facts_hash(
            facts=facts,
            result=result,
            incident_updated_at_ms=record.updated_at_ms,
            verification_ids=tuple(item.verification_id for item in verifications),
            context_hash=context_hash,
        ),
        has_run_evidence=facts.has_run_evidence,
        has_manual_review=facts.has_manual_review,
        observed_error=facts.observed_error,
        verification_count=len(verifications),
        calculated_at_ms=calculated,
    )
    return store.record_score(draft, actor=actor)


def validate_score_draft(draft: IncidentScoreDraft) -> None:
    """Fail closed on inconsistent or malformed score drafts (store-side guard)."""
    if draft.formula_version != ECS_FORMULA_VERSION:
        raise IncidentError("ecs_unsupported_formula")
    for value in (draft.ecs, draft.v, draft.e, draft.a, draft.r, draft.age_days):
        if isinstance(value, bool) or not math.isfinite(value):
            raise IncidentError("ecs_invalid_score")
    if not (0.0 <= draft.v <= 1.0 and 0.0 <= draft.e <= 1.0 and 0.0 <= draft.a <= 1.0):
        raise IncidentError("ecs_invalid_score")
    if not (0.0 <= draft.r <= 1.0 and 0.0 <= draft.ecs <= 100.0 and draft.age_days >= 0):
        raise IncidentError("ecs_invalid_score")
    if not _HASH_RE.fullmatch(draft.target_context_hash) or not _HASH_RE.fullmatch(
        draft.facts_hash
    ):
        raise IncidentError("ecs_invalid_score")
    if draft.state_at_scoring == "verified" and draft.v < 1.0:
        raise IncidentError("ecs_inconsistent_verification")
    expected_r = round(math.exp(-draft.age_days / 365.0), 6) if draft.age_days > 0 else 1.0
    if abs(draft.r - expected_r) > 1e-6:
        raise IncidentError("ecs_inconsistent_recency")
