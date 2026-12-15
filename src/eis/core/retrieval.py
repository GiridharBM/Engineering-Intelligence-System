# SPDX-License-Identifier: Apache-2.0

"""Local lexical/structured incident retrieval with RRF and ECS reranking.

Pipeline (EIS_MEMORY_ARCHITECTURE.md section 5, implemented slice):
query -> candidates from bounded FTS5 (`fts`), exact signature/error-code
(`signature`) and structured recent/filtered (`structured`) sources ->
Reciprocal Rank Fusion (k=60) -> deduplicate by incident ID -> rerank
0.6*text_score + 0.4*(ECS/100) -> hard applicability filter (excluded
candidates are counted with codes, never silently dropped) -> top-k.

Retrieval is read-only: it never persists scores (a missing or
context-mismatched ECS is computed ephemerally from recorded facts), never
writes audit events, and never returns incident text. Applicability is never
inferred from incident prose: it comes from explicit target context or a
target project's current profile (language/framework tokens), and hard
filtering compares it with the applicability level asserted in a persisted
score computed for that exact target context.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Literal, Protocol, cast

from eis.core.ecs import (
    EcsFacts,
    IncidentScoreRecord,
    TargetApplicability,
    compute_ecs,
    ecs_facts_for_incident,
    target_context_hash,
)
from eis.core.incidents import (
    IncidentError,
    IncidentRecord,
    VerificationRecord,
    build_fts_query,
)
from eis.core.pam import PamAdapter
from eis.core.project_scans import (
    ProjectScanError,
    ScanProfile,
    canonical_json_bytes,
    validate_project_id,
)

RRF_K = 60
DEFAULT_POOL_SIZE = 50
MAX_POOL_SIZE = 200
DEFAULT_TOP_K = 10
MAX_TOP_K = 50

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAJOR_RE = re.compile(r"^(\d+)")

CandidateSource = Literal["fts", "signature", "structured", "pam"]


@dataclass(frozen=True)
class PamRemoteHit:
    """Unmapped remote candidate: untrusted, labelled, metadata only."""

    document_id: str
    kind: str
    score: float
    source: Literal["pam_semantic_only"] = "pam_semantic_only"
    trust: Literal["untrusted"] = "untrusted"


ExclusionCode = Literal["applicability_unknown", "applicability_mismatch"]


@dataclass(frozen=True)
class RetrievalTarget:
    """Explicit/profile-derived target context for applicability checks."""

    ecs: TargetApplicability = field(default_factory=TargetApplicability)
    framework: str | None = None
    framework_major: int | None = None
    source: Literal["explicit", "profile", "profile_unavailable", "none"] = "none"

    def __post_init__(self) -> None:
        for token in (self.framework,):
            if token is not None and not _TOKEN_RE.fullmatch(token.strip()):
                raise IncidentError("invalid_target_context")
        if self.framework_major is not None and (
            isinstance(self.framework_major, bool)
            or not isinstance(self.framework_major, int)
            or not 0 <= self.framework_major <= 999
        ):
            raise IncidentError("invalid_target_context")

    @property
    def has_context(self) -> bool:
        return (
            self.ecs.level != "unknown"
            or self.ecs.stack is not None
            or self.framework is not None
            or self.framework_major is not None
        )

    @property
    def context_hash(self) -> str:
        return target_context_hash(self.ecs)


@dataclass(frozen=True)
class EcsBreakdown:
    ecs: float
    v: float
    e: float
    a: float
    r: float
    basis: str
    source: Literal["matched", "computed", "fallback"]


@dataclass(frozen=True)
class RetrievalHit:
    incident_id: str
    state: str
    project_id: str | None
    signature_hash: str
    created_at_ms: int
    sources: tuple[tuple[CandidateSource, int], ...]
    rrf_score: float
    text_score: float
    ecs: EcsBreakdown


@dataclass(frozen=True)
class RetrievalResult:
    hits: tuple[RetrievalHit, ...]
    excluded_counts: dict[str, int]
    candidate_counts: dict[str, int]
    target_source: str
    target_context_hash: str
    pool_size: int
    pam_only: tuple[PamRemoteHit, ...] = ()
    pam_notice: str | None = None
    pam_scope_excluded: int = 0


class RetrievalStore(Protocol):
    def get_incident(self, incident_id: str) -> IncidentRecord: ...

    def search_incidents(
        self, fts_query: str, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[object, ...]: ...

    def list_incidents(
        self, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[IncidentRecord, ...]: ...

    def find_by_signature(
        self, signature_hash: str, *, limit: int = 20
    ) -> tuple[IncidentRecord, ...]: ...

    def find_by_error_code(
        self, error_code: str, *, limit: int = 20
    ) -> tuple[IncidentRecord, ...]: ...

    def list_verifications(self, incident_id: str) -> tuple[VerificationRecord, ...]: ...

    def list_scores(
        self, incident_id: str, *, limit: int = 20
    ) -> tuple[IncidentScoreRecord, ...]: ...


def derive_target_from_profile(
    profile: ScanProfile,
    *,
    ecs: TargetApplicability | None = None,
    framework: str | None = None,
    framework_major: int | None = None,
) -> RetrievalTarget:
    """Derive stack/framework tokens from a current profile (never from prose)."""
    derived_stack: str | None = None
    languages = profile.profile.get("languages")
    if isinstance(languages, list) and languages:
        first = languages[0]
        if isinstance(first, dict) and isinstance(first.get("name"), str):
            candidate = first["name"].strip()
            if _TOKEN_RE.fullmatch(candidate):
                derived_stack = candidate
    derived_framework: str | None = None
    frameworks = profile.profile.get("frameworks")
    if isinstance(frameworks, list) and frameworks:
        first = frameworks[0]
        if isinstance(first, dict) and isinstance(first.get("name"), str):
            candidate = first["name"].strip()
            if _TOKEN_RE.fullmatch(candidate):
                derived_framework = candidate
    derived_major: int | None = None
    if derived_framework is not None:
        dependencies = profile.profile.get("dependencies")
        if isinstance(dependencies, list):
            for dependency in dependencies:
                if not isinstance(dependency, dict):
                    continue
                name = dependency.get("name")
                version = dependency.get("version")
                if (
                    isinstance(name, str)
                    and name.casefold() == derived_framework.casefold()
                    and isinstance(version, str)
                ):
                    match = _MAJOR_RE.match(version.strip())
                    if match:
                        derived_major = int(match.group(1))
                    break
    explicit = ecs or TargetApplicability()
    merged_ecs = TargetApplicability(
        level=explicit.level,
        stack=explicit.stack or derived_stack,
        version=explicit.version,
    )
    return RetrievalTarget(
        ecs=merged_ecs,
        framework=framework or derived_framework,
        framework_major=framework_major if framework_major is not None else derived_major,
        source="profile",
    )


def _validate_pool(pool_size: int) -> int:
    if isinstance(pool_size, bool) or not 1 <= pool_size <= MAX_POOL_SIZE:
        raise IncidentError("invalid_pool_size")
    return pool_size


def _validate_top_k(top_k: int) -> int:
    if isinstance(top_k, bool) or not 1 <= top_k <= MAX_TOP_K:
        raise IncidentError("invalid_limit")
    return top_k


def _scope(project_id: str | None) -> str | None:
    if project_id is None:
        return None
    try:
        return validate_project_id(project_id)
    except ProjectScanError:
        raise IncidentError("invalid_project_id") from None


def _ecs_breakdown(
    store: RetrievalStore,
    record: IncidentRecord,
    *,
    target: RetrievalTarget,
    context_hash: str,
    calculated_at_ms: int,
) -> EcsBreakdown:
    scores = store.list_scores(record.incident_id, limit=20)
    for score in scores:  # newest first
        if score.target_context_hash == context_hash:
            return EcsBreakdown(
                ecs=score.ecs,
                v=score.v,
                e=score.e,
                a=score.a,
                r=score.r,
                basis=score.verification_basis,
                source="matched",
            )
    verifications = store.list_verifications(record.incident_id)
    facts = ecs_facts_for_incident(record, verifications, applicability=target.ecs)
    try:
        result = compute_ecs(facts, calculated_at_ms=calculated_at_ms)
        source: Literal["matched", "computed", "fallback"] = "computed"
    except IncidentError:
        # Conservative fallback: recompute without the verified-state claim so
        # a manual/observed basis is reported instead of dropping the hit.
        fallback_facts = EcsFacts(
            state="hypothesised",
            has_run_evidence=facts.has_run_evidence,
            has_manual_review=facts.has_manual_review,
            observed_error=facts.observed_error,
            evidence_kind=facts.evidence_kind,
            applicability=facts.applicability,
            created_at_ms=facts.created_at_ms,
        )
        result = compute_ecs(fallback_facts, calculated_at_ms=calculated_at_ms)
        source = "fallback"
    return EcsBreakdown(
        ecs=result.ecs,
        v=result.v,
        e=result.e,
        a=result.a,
        r=result.r,
        basis=result.verification_basis,
        source=source,
    )


def retrieve_incidents(
    store: RetrievalStore,
    query: str,
    *,
    scope_project_id: str | None = None,
    target: RetrievalTarget | None = None,
    signature_hash: str | None = None,
    error_code: str | None = None,
    state_filter: str | None = None,
    since_ms: int | None = None,
    top_k: int = DEFAULT_TOP_K,
    pool_size: int = DEFAULT_POOL_SIZE,
    allow_analogous: bool = False,
    require_exact: bool = False,
    calculated_at_ms: int | None = None,
    pam_adapter: PamAdapter | None = None,
    pam_data_class: str = "C2",
) -> RetrievalResult:
    """Run the bounded local retrieval pipeline; performs no writes."""
    _validate_pool(pool_size)
    _validate_top_k(top_k)
    scope = _scope(scope_project_id)
    if state_filter is not None and state_filter not in {"hypothesised", "verified"}:
        raise IncidentError("invalid_state_filter")
    if since_ms is not None and (isinstance(since_ms, bool) or since_ms < 1):
        raise IncidentError("invalid_since")
    if signature_hash is not None and not _HASH_RE.fullmatch(signature_hash):
        raise IncidentError("invalid_signature_hash")
    cleaned_error_code: str | None = None
    if error_code is not None:
        cleaned = error_code.strip()
        if not cleaned or not _TOKEN_RE.fullmatch(cleaned):
            raise IncidentError("invalid_error_code")
        cleaned_error_code = cleaned

    target = target or RetrievalTarget()
    context_hash = target.context_hash
    calculated = calculated_at_ms if calculated_at_ms is not None else int(time.time() * 1000)

    # Candidate generation (each source capped at pool_size).
    fts_query = build_fts_query(query)
    fts_hits = store.search_incidents(fts_query, project_id=scope, limit=pool_size)
    fts_records: list[IncidentRecord] = [hit.record for hit in fts_hits]  # type: ignore[attr-defined]

    signature_records: list[IncidentRecord] = []
    if signature_hash is not None:
        signature_records.extend(store.find_by_signature(signature_hash, limit=pool_size))
    if cleaned_error_code is not None:
        signature_records.extend(store.find_by_error_code(cleaned_error_code, limit=pool_size))
    if scope is not None:
        signature_records = [r for r in signature_records if r.project_id == scope]

    structured_records = [
        record
        for record in store.list_incidents(project_id=scope, limit=min(100, pool_size))
        if (state_filter is None or record.state == state_filter)
        and (since_ms is None or record.created_at_ms >= since_ms)
    ][:pool_size]

    # Optional PAM candidates (untrusted; mapped only to local incidents).
    pam_records: list[IncidentRecord] = []
    pam_only: list[PamRemoteHit] = []
    pam_notice: str | None = None
    pam_scope_excluded = 0
    if pam_adapter is not None:
        outcome = pam_adapter.search(
            query,
            project_ids=(scope,) if scope is not None else (),
            top_k=pool_size,
            data_class=pam_data_class,
        )
        if outcome.status != "ok":
            pam_notice = outcome.notice or "service_error"
        else:
            for candidate in outcome.candidates:
                if candidate.incident_id is None:
                    pam_only.append(
                        PamRemoteHit(
                            document_id=candidate.document_id,
                            kind=candidate.kind,
                            score=candidate.score,
                        )
                    )
                    continue
                try:
                    record = store.get_incident(candidate.incident_id)
                except IncidentError:
                    pam_only.append(
                        PamRemoteHit(
                            document_id=candidate.document_id,
                            kind=candidate.kind,
                            score=candidate.score,
                        )
                    )
                    continue
                if scope is not None and record.project_id != scope:
                    pam_scope_excluded += 1
                    continue
                pam_records.append(record)

    # Reciprocal Rank Fusion with deduplication by incident ID.
    merged: dict[str, tuple[IncidentRecord, dict[CandidateSource, int]]] = {}
    for source, records in (
        ("fts", fts_records),
        ("signature", signature_records),
        ("structured", structured_records),
        ("pam", pam_records),
    ):
        seen_in_source: set[str] = set()
        rank = 0
        for record in records:
            if record.incident_id in seen_in_source:
                continue
            seen_in_source.add(record.incident_id)
            rank += 1
            entry = merged.setdefault(record.incident_id, (record, {}))
            entry[1][cast(CandidateSource, source)] = rank

    ranked: list[tuple[float, float, RetrievalHit]] = []
    for record, source_ranks in merged.values():
        rrf = sum(1.0 / (RRF_K + rank) for rank in source_ranks.values())
        text_score = min(1.0, rrf * (RRF_K + 1))
        breakdown = _ecs_breakdown(
            store, record, target=target, context_hash=context_hash, calculated_at_ms=calculated
        )
        final = 0.6 * text_score + 0.4 * (breakdown.ecs / 100.0)
        hit = RetrievalHit(
            incident_id=record.incident_id,
            state=record.state,
            project_id=record.project_id,
            signature_hash=record.signature_hash,
            created_at_ms=record.created_at_ms,
            sources=tuple(sorted(source_ranks.items())),
            rrf_score=round(rrf, 6),
            text_score=round(text_score, 6),
            ecs=breakdown,
        )
        ranked.append((final, rrf, hit))

    ranked.sort(key=lambda item: (-item[0], -item[1], -item[2].created_at_ms, item[2].incident_id))

    # Hard applicability filter (after ranking; exclusions are counted).
    excluded: dict[str, int] = {}
    kept: list[RetrievalHit] = []
    for _final, _rrf, hit in ranked:
        code = _applicability_exclusion(
            store,
            hit.incident_id,
            target=target,
            context_hash=context_hash,
            allow_analogous=allow_analogous,
            require_exact=require_exact,
        )
        if code is None:
            kept.append(hit)
        else:
            excluded[code] = excluded.get(code, 0) + 1

    return RetrievalResult(
        hits=tuple(kept[:top_k]),
        excluded_counts=excluded,
        candidate_counts={
            "fts": len(fts_records),
            "pam": len({r.incident_id for r in pam_records}),
            "signature": len({r.incident_id for r in signature_records}),
            "structured": len(structured_records),
            "merged": len(merged),
        },
        target_source=target.source,
        target_context_hash=context_hash,
        pool_size=pool_size,
        pam_only=tuple(pam_only),
        pam_notice=pam_notice,
        pam_scope_excluded=pam_scope_excluded,
    )


def _applicability_exclusion(
    store: RetrievalStore,
    incident_id: str,
    *,
    target: RetrievalTarget,
    context_hash: str,
    allow_analogous: bool,
    require_exact: bool,
) -> ExclusionCode | None:
    if not target.has_context:
        return None
    scores = store.list_scores(incident_id, limit=20)
    matched = next((score for score in scores if score.target_context_hash == context_hash), None)
    if matched is None or matched.applicability == "unknown":
        return "applicability_unknown"
    if require_exact or target.framework_major is not None:
        return None if matched.applicability == "exact" else "applicability_mismatch"
    if matched.applicability in {"exact", "same_stack_different_version"}:
        return None
    if matched.applicability == "analogous" and allow_analogous:
        return None
    return "applicability_mismatch"


def retrieval_context_fingerprint(target: RetrievalTarget) -> str:
    """Stable fingerprint of a retrieval target (never contains raw context)."""
    document: dict[str, object] = {
        "applicability": target.ecs.level,
        "framework": target.framework or "",
        "framework_major": target.framework_major,
        "stack": target.ecs.stack or "",
        "version": target.ecs.version or "",
    }
    return hashlib.sha256(canonical_json_bytes(document)).hexdigest()
