# SPDX-License-Identifier: Apache-2.0

"""Evidence-based M3 reuse assessment for a retrieved incident.

An assessment compares only dimensions backed by persisted profile evidence
on both sides (primary language, primary framework, framework major derived
from a matching dependency version, primary build system, and dependency
sets). Anything without evidence on either side is `unknown`, never
invented. Fewer than three comparable dimensions yields
`insufficient_evidence`. The source solution is always labelled a hypothesis
requiring new verification: it is hashed, never executed, never marked
verified, and never printed. Assessments persist append-only; identical
inputs are idempotent via a facts hash, changed inputs create a new row.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.incidents import IncidentError, IncidentRecord
from eis.core.project_scans import ProjectScanError, ScanProfile, canonical_json_bytes

REUSE_ASSESSMENT_VERSION = "reuse-assess-v1"
MIN_COMPARABLE_DIMENSIONS = 3
MAX_DIMENSIONS = 5
MAX_DEPENDENCY_NAMES = 5

Verdict = Literal["applicable", "partially_applicable", "not_applicable", "insufficient_evidence"]
DimensionOutcome = Literal["match", "differ", "unknown"]

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAJOR_RE = re.compile(r"^(\d+)")


@dataclass(frozen=True)
class SideContext:
    """One side's evidence-backed context (from a profile or explicit tokens)."""

    language: str | None
    framework: str | None
    framework_major: int | None
    build_system: str | None
    dependencies: tuple[tuple[str, str | None], ...]
    profile_id: str | None
    profile_hash: str | None
    project_id: str | None
    kind: Literal["profile", "explicit"]


@dataclass(frozen=True)
class DimensionResult:
    dimension: str
    outcome: DimensionOutcome
    source_value: str | None
    target_value: str | None


@dataclass(frozen=True)
class ReuseAssessmentDraft:
    incident_id: str
    source_project_id: str | None
    target_project_id: str | None
    source_profile_id: str | None
    target_profile_id: str | None
    source_context_hash: str
    target_context_hash: str
    verdict: Verdict
    comparable_count: int
    difference_count: int
    dimensions: tuple[DimensionResult, ...]
    differences: tuple[dict[str, object], ...]
    solution_hash: str | None
    source_incident_state: str
    assessment_version: str
    facts_hash: str


@dataclass(frozen=True)
class ReuseAssessmentRecord:
    assessment_id: str
    incident_id: str
    source_project_id: str | None
    target_project_id: str | None
    source_profile_id: str | None
    target_profile_id: str | None
    source_context_hash: str
    target_context_hash: str
    verdict: Verdict
    comparable_count: int
    difference_count: int
    dimensions: tuple[DimensionResult, ...]
    differences: tuple[dict[str, object], ...]
    solution_hash: str | None
    source_incident_state: str
    assessment_version: str
    facts_hash: str
    created_at_ms: int


class ProfileReader(Protocol):
    def get_current_profile(self, project_id: str, *, actor: str = "user") -> ScanProfile: ...

    def get_profile(self, profile_id: str, *, actor: str = "user") -> ScanProfile: ...


class AssessmentStore(Protocol):
    def get_incident(self, incident_id: str) -> IncidentRecord: ...

    def record_assessment(
        self, draft: ReuseAssessmentDraft, *, actor: str = "user"
    ) -> ReuseAssessmentRecord: ...

    def list_assessments(
        self, incident_id: str, *, limit: int = 20
    ) -> tuple[ReuseAssessmentRecord, ...]: ...


def _clean_token(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or not _TOKEN_RE.fullmatch(cleaned):
        return None
    return cleaned


def _primary_name(entries: object) -> tuple[str | None, str | None]:
    if not isinstance(entries, list):
        return None, None
    for entry in entries:
        if isinstance(entry, dict):
            name = _clean_token(entry.get("name"))
            rule = entry.get("rule_id")
            return name, rule if isinstance(rule, str) and rule else None
    return None, None


def side_from_profile(profile: ScanProfile) -> SideContext:
    """Extract comparable evidence from one stored profile (no inference)."""
    language, _rule = _primary_name(profile.profile.get("languages"))
    framework, _fr = _primary_name(profile.profile.get("frameworks"))
    build_system, _br = _primary_name(profile.profile.get("build_systems"))
    dependencies: list[tuple[str, str | None]] = []
    raw_dependencies = profile.profile.get("dependencies")
    if isinstance(raw_dependencies, list):
        for dependency in raw_dependencies:
            if not isinstance(dependency, dict):
                continue
            name = _clean_token(dependency.get("name"))
            if name is None:
                continue
            version = dependency.get("version")
            cleaned_version = (
                version.strip()
                if isinstance(version, str) and 0 < len(version.strip()) <= 64
                else None
            )
            dependencies.append((name, cleaned_version))
    framework_major: int | None = None
    if framework is not None:
        for name, version in dependencies:
            if name.casefold() == framework.casefold() and version:
                match = _MAJOR_RE.match(version)
                if match:
                    framework_major = int(match.group(1))
                break
    return SideContext(
        language=language,
        framework=framework,
        framework_major=framework_major,
        build_system=build_system,
        dependencies=tuple(sorted(set(dependencies))),
        profile_id=profile.profile_id,
        profile_hash=profile.profile_hash,
        project_id=profile.project_id,
        kind="profile",
    )


def side_from_explicit(
    *,
    language: str | None = None,
    framework: str | None = None,
    framework_major: int | None = None,
    build_system: str | None = None,
    dependencies: tuple[tuple[str, str | None], ...] = (),
) -> SideContext:
    """Build a context from strictly validated explicit tokens only."""
    cleaned_deps: list[tuple[str, str | None]] = []
    for name, version in dependencies:
        cleaned_name = _clean_token(name)
        if cleaned_name is None:
            raise IncidentError("invalid_target_context")
        cleaned_version = (
            version.strip()
            if isinstance(version, str) and version.strip() and len(version.strip()) <= 64
            else None
        )
        cleaned_deps.append((cleaned_name, cleaned_version))
    if framework_major is not None and (
        isinstance(framework_major, bool)
        or not isinstance(framework_major, int)
        or not 0 <= framework_major <= 999
    ):
        raise IncidentError("invalid_target_context")
    return SideContext(
        language=_explicit_token(language),
        framework=_explicit_token(framework),
        framework_major=framework_major,
        build_system=_explicit_token(build_system),
        dependencies=tuple(sorted(set(cleaned_deps))),
        profile_id=None,
        profile_hash=None,
        project_id=None,
        kind="explicit",
    )


def _explicit_token(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = _clean_token(value)
    if cleaned is None:
        raise IncidentError("invalid_target_context")
    return cleaned


def context_hash(side: SideContext) -> str:
    document: dict[str, object] = {
        "build_system": side.build_system or "",
        "dependencies": [list(item) for item in side.dependencies],
        "framework": side.framework or "",
        "framework_major": side.framework_major,
        "language": side.language or "",
        "profile_hash": side.profile_hash or "",
        "profile_id": side.profile_id or "",
    }
    return hashlib.sha256(canonical_json_bytes(document)).hexdigest()


def _compare_token_dimension(name: str, source: str | None, target: str | None) -> DimensionResult:
    if source is None or target is None:
        return DimensionResult(name, "unknown", source, target)
    outcome: DimensionOutcome = "match" if source.casefold() == target.casefold() else "differ"
    return DimensionResult(name, outcome, source, target)


def compare_contexts(
    source: SideContext, target: SideContext
) -> tuple[tuple[DimensionResult, ...], tuple[dict[str, object], ...]]:
    """Compare two contexts dimension-by-dimension (fixed order, bounded)."""
    dimensions: list[DimensionResult] = [
        _compare_token_dimension("language", source.language, target.language),
        _compare_token_dimension("framework", source.framework, target.framework),
        _compare_token_dimension("build_system", source.build_system, target.build_system),
    ]
    if source.framework_major is None or target.framework_major is None:
        dimensions.append(
            DimensionResult(
                "framework_major",
                "unknown",
                str(source.framework_major) if source.framework_major is not None else None,
                str(target.framework_major) if target.framework_major is not None else None,
            )
        )
    else:
        dimensions.append(
            DimensionResult(
                "framework_major",
                "match" if source.framework_major == target.framework_major else "differ",
                str(source.framework_major),
                str(target.framework_major),
            )
        )
    source_deps = {name.casefold(): (name, version) for name, version in source.dependencies}
    target_deps = {name.casefold(): (name, version) for name, version in target.dependencies}
    if not source_deps or not target_deps:
        dimensions.append(
            DimensionResult(
                "dependencies",
                "unknown",
                f"count:{len(source_deps)}",
                f"count:{len(target_deps)}",
            )
        )
    else:
        only_source = sorted(
            (source_deps[key][0] for key in source_deps.keys() - target_deps.keys()),
            key=lambda value: (value.casefold(), value),
        )
        only_target = sorted(
            (target_deps[key][0] for key in target_deps.keys() - source_deps.keys()),
            key=lambda value: (value.casefold(), value),
        )
        outcome: DimensionOutcome = "match" if not only_source and not only_target else "differ"
        dimensions.append(
            DimensionResult(
                "dependencies",
                outcome,
                "missing_in_target:" + ",".join(only_source[:MAX_DEPENDENCY_NAMES]),
                "missing_in_source:" + ",".join(only_target[:MAX_DEPENDENCY_NAMES]),
            )
        )

    differences: list[dict[str, object]] = []
    for dimension in dimensions:
        if dimension.outcome != "differ":
            continue
        differences.append(
            {
                "dimension": dimension.dimension,
                "evidence": {
                    "source_profile_id": source.profile_id,
                    "target_profile_id": target.profile_id,
                },
                "source_value": dimension.source_value,
                "target_value": dimension.target_value,
            }
        )
    return tuple(dimensions), tuple(differences)


def verdict_for(comparable: int, differences: int) -> Verdict:
    if comparable < MIN_COMPARABLE_DIMENSIONS:
        return "insufficient_evidence"
    if differences == 0:
        return "applicable"
    if differences >= MIN_COMPARABLE_DIMENSIONS:
        return "not_applicable"
    return "partially_applicable"


def _require_usable_profile(profile: ScanProfile) -> None:
    if profile.status != "current":
        raise IncidentError("profile_stale")
    if profile.completeness == "partial" or profile.truncated:
        raise IncidentError("profile_partial")


def assess_reuse(
    incident_store: AssessmentStore,
    profile_store: ProfileReader,
    incident_id: str,
    *,
    source: SideContext,
    target: SideContext,
    actor: str = "user",
) -> ReuseAssessmentRecord:
    """Assess reuse of one incident's solution in a target context (hypothesis)."""
    record = incident_store.get_incident(incident_id)
    dimensions, differences = compare_contexts(source, target)
    comparable = sum(1 for item in dimensions if item.outcome != "unknown")
    difference_count = len(differences)
    solution_hash = (
        hashlib.sha256(record.solution_norm.encode("utf-8")).hexdigest()
        if record.solution_norm
        else None
    )
    source_hash = context_hash(source)
    target_hash = context_hash(target)
    facts_document: dict[str, object] = {
        "assessment_version": REUSE_ASSESSMENT_VERSION,
        "incident_id": record.incident_id,
        "incident_updated_at_ms": record.updated_at_ms,
        "signature_hash": record.signature_hash,
        "solution_hash": solution_hash,
        "source_context_hash": source_hash,
        "target_context_hash": target_hash,
    }
    facts_hash = hashlib.sha256(canonical_json_bytes(facts_document)).hexdigest()
    draft = ReuseAssessmentDraft(
        incident_id=record.incident_id,
        source_project_id=source.project_id,
        target_project_id=target.project_id,
        source_profile_id=source.profile_id,
        target_profile_id=target.profile_id,
        source_context_hash=source_hash,
        target_context_hash=target_hash,
        verdict=verdict_for(comparable, difference_count),
        comparable_count=comparable,
        difference_count=difference_count,
        dimensions=dimensions,
        differences=differences,
        solution_hash=solution_hash,
        source_incident_state=record.state,
        assessment_version=REUSE_ASSESSMENT_VERSION,
        facts_hash=facts_hash,
    )
    return incident_store.record_assessment(draft, actor=actor)


def resolve_profile_side(
    profile_store: ProfileReader,
    *,
    project_id: str | None = None,
    profile_id: str | None = None,
    actor: str = "user",
) -> SideContext:
    """Resolve one side from a current, complete profile or fail closed."""
    if profile_id is not None:
        profile = profile_store.get_profile(profile_id, actor=actor)
    elif project_id is not None:
        profile = profile_store.get_current_profile(project_id, actor=actor)
    else:
        raise IncidentError("context_required")
    _require_usable_profile(profile)
    return side_from_profile(profile)


def resolve_side(
    profile_store: ProfileReader,
    *,
    project_id: str | None = None,
    profile_id: str | None = None,
    explicit: SideContext | None = None,
    actor: str = "user",
) -> SideContext:
    """Resolve one side: explicit tokens win, else a current complete profile."""
    if explicit is not None and (
        explicit.language is not None
        or explicit.framework is not None
        or explicit.framework_major is not None
        or explicit.build_system is not None
        or explicit.dependencies
    ):
        return explicit
    try:
        return resolve_profile_side(
            profile_store, project_id=project_id, profile_id=profile_id, actor=actor
        )
    except ProjectScanError:
        raise IncidentError("profile_not_found") from None


def validate_assessment_draft(draft: ReuseAssessmentDraft) -> None:
    if draft.assessment_version != REUSE_ASSESSMENT_VERSION:
        raise IncidentError("assessment_unsupported_version")
    if not _HASH_RE.fullmatch(draft.source_context_hash):
        raise IncidentError("invalid_assessment")
    if not _HASH_RE.fullmatch(draft.target_context_hash):
        raise IncidentError("invalid_assessment")
    if not _HASH_RE.fullmatch(draft.facts_hash):
        raise IncidentError("invalid_assessment")
    if draft.solution_hash is not None and not _HASH_RE.fullmatch(draft.solution_hash):
        raise IncidentError("invalid_assessment")
    if not (0 <= draft.comparable_count <= MAX_DIMENSIONS):
        raise IncidentError("invalid_assessment")
    if not (0 <= draft.difference_count <= MAX_DIMENSIONS):
        raise IncidentError("invalid_assessment")
    if len(draft.dimensions) != MAX_DIMENSIONS or len(draft.differences) != draft.difference_count:
        raise IncidentError("invalid_assessment")
    if draft.verdict != verdict_for(draft.comparable_count, draft.difference_count):
        raise IncidentError("invalid_assessment_verdict")
