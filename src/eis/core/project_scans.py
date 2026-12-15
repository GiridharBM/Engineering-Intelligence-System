# SPDX-License-Identifier: Apache-2.0

"""Persisted M2 project settings and scan-snapshot contracts.

Settings and snapshots are scoped to a registered project ID. Snapshot
creation reuses one bounded walker result for detection and manifest parsing,
then hands a bounded, content-free summary to the scan store. Labels and
exclusion patterns are validated here and are never echoed in errors.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.project_roots import ProjectRootRecord, ProjectRootRepository
from eis.core.repo_detector import (
    DETECTOR_VERSION,
    DetectionConfig,
    DetectionResult,
    detect_from_walk_result,
)
from eis.core.repo_manifests import (
    PARSER_VERSION,
    ManifestDependency,
    ManifestFormat,
    ManifestIssue,
    ManifestParserConfig,
    ManifestParseResult,
    ParsedManifest,
    parse_walk_manifests,
    supported_manifest_format,
)
from eis.core.repo_walker import (
    WALKER_VERSION,
    WalkConfig,
    WalkError,
    WalkFile,
    WalkResult,
    walk_project,
)
from eis.core.safe_access import SafeAccessError, read_file
from eis.policy import PolicyInputError, Resource

MAX_LABELS = 20
MAX_LABEL_CHARS = 64
MAX_EXCLUSIONS = 100
MAX_EXCLUSION_CHARS = 256
MAX_SNAPSHOT_SUMMARY_BYTES = 262_144
PROFILE_VERSION = "project-profile-v1"
MAX_PROFILE_BYTES = 262_144
MAX_PROFILE_DEPENDENCIES = 500
MAX_PROFILE_EVIDENCE_PER_DETECTION = 10

SnapshotStatus = Literal["current", "superseded", "stale"]
StaleReason = Literal[
    "root_removed",
    "root_unavailable",
    "root_replaced",
    "configuration_changed",
]
ProfileStaleReason = Literal[
    "root_removed",
    "root_unavailable",
    "root_replaced",
    "configuration_changed",
    "snapshot_superseded",
    "snapshot_stale",
]
ProfileCompleteness = Literal["complete", "partial"]
ProfileConfidence = Literal["low", "medium", "high"]

_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class ProjectScanError(RuntimeError):
    """Raised with a stable, content-free error code; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ProjectScanSettings:
    project_id: str
    labels: tuple[str, ...] = ()
    exclusions: tuple[str, ...] = ()
    version: int = 0
    created_at_ms: int = 0
    updated_at_ms: int = 0


@dataclass(frozen=True)
class ScanSnapshot:
    scan_id: str
    project_id: str
    root_sha256: str
    root_identity: str
    status: SnapshotStatus
    is_current: bool
    created_at_ms: int
    completed_at_ms: int
    walker_version: str
    detector_version: str
    parser_version: str
    config_hash: str
    summary: dict[str, object]
    summary_hash: str
    truncated: bool
    limit_reason: str | None
    stale_reason: StaleReason | None
    superseded_by: str | None


@dataclass(frozen=True)
class SnapshotDraft:
    project_id: str
    root_sha256: str
    root_identity: str
    created_at_ms: int
    completed_at_ms: int
    walker_version: str
    detector_version: str
    parser_version: str
    config_hash: str
    summary: dict[str, object]
    truncated: bool
    limit_reason: str | None


@dataclass(frozen=True)
class IncrementalScanInfo:
    mode: Literal["incremental", "full_fallback"]
    baseline_scan_id: str | None
    baseline_summary_hash: str | None
    fallback_reason: str | None
    reused_manifests: int
    reparsed_manifests: int


@dataclass(frozen=True)
class CreatedProjectScan:
    snapshot: ScanSnapshot
    walk_result: WalkResult
    detection_result: DetectionResult
    manifest_result: ManifestParseResult
    incremental: IncrementalScanInfo | None = None


@dataclass(frozen=True)
class ScanProfile:
    profile_id: str
    project_id: str
    snapshot_id: str
    root_sha256: str
    root_identity: str
    config_hash: str
    summary_hash: str
    walker_version: str
    detector_version: str
    parser_version: str
    profile_hash: str
    profile: dict[str, object]
    status: SnapshotStatus
    is_current: bool
    completeness: ProfileCompleteness
    confidence: ProfileConfidence
    truncated: bool
    limit_reason: str | None
    stale_reason: ProfileStaleReason | None
    superseded_by: str | None
    created_at_ms: int


@dataclass(frozen=True)
class ProfileDraft:
    profile_id: str
    profile_hash: str
    project_id: str
    snapshot_id: str
    root_sha256: str
    root_identity: str
    config_hash: str
    summary_hash: str
    walker_version: str
    detector_version: str
    parser_version: str
    profile: dict[str, object]
    completeness: ProfileCompleteness
    confidence: ProfileConfidence
    truncated: bool
    limit_reason: str | None
    created_at_ms: int


@dataclass(frozen=True)
class RetentionPreview:
    project_id: str
    cutoff_ms: int
    eligible_snapshots: int
    eligible_profiles: int
    protected_snapshots: int
    protected_profiles: int
    oldest_snapshot_completed_ms: int | None
    newest_snapshot_completed_ms: int | None
    oldest_profile_created_ms: int | None
    newest_profile_created_ms: int | None


@dataclass(frozen=True)
class RetentionPurgeResult:
    project_id: str
    cutoff_ms: int
    purged_at_ms: int
    batch_id: str
    purged_snapshots: int
    purged_profiles: int


class ProjectScanSnapshotStore(Protocol):
    def get_settings(self, project_id: str) -> ProjectScanSettings: ...

    def record_snapshot(
        self,
        draft: SnapshotDraft,
        *,
        actor: str = "user",
    ) -> ScanSnapshot: ...

    def get_snapshot(self, scan_id: str, *, actor: str = "user") -> ScanSnapshot: ...

    def get_current_snapshot(self, project_id: str, *, actor: str = "user") -> ScanSnapshot: ...

    def record_profile(
        self,
        draft: ProfileDraft,
        *,
        actor: str = "user",
    ) -> ScanProfile: ...

    def preview_retention(self, project_id: str, cutoff_ms: int) -> RetentionPreview: ...

    def purge_retention(
        self,
        project_id: str,
        cutoff_ms: int,
        *,
        actor: str = "user",
    ) -> RetentionPurgeResult: ...


def validate_project_id(project_id: str) -> str:
    try:
        return Resource("project", identifier=project_id).identifier
    except (PolicyInputError, ValueError):
        raise ProjectScanError("invalid_project_id") from None


def validate_labels(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    items = tuple(values)
    if len(items) > MAX_LABELS:
        raise ProjectScanError("invalid_label")
    normalized: dict[str, str] = {}
    for raw in items:
        value = raw.strip()
        if (
            not isinstance(raw, str)
            or len(value) > MAX_LABEL_CHARS
            or not _LABEL_RE.fullmatch(value)
        ):
            raise ProjectScanError("invalid_label")
        normalized.setdefault(value.casefold(), value)
    return tuple(sorted(normalized.values(), key=lambda item: (item.casefold(), item)))


def validate_exclusions(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    items = tuple(values)
    if len(items) > MAX_EXCLUSIONS:
        raise ProjectScanError("invalid_exclusion")
    normalized: dict[str, str] = {}
    for raw in items:
        if not isinstance(raw, str):
            raise ProjectScanError("invalid_exclusion")
        value = raw.strip()
        if (
            not value
            or value != raw
            or len(value) > MAX_EXCLUSION_CHARS
            or "\\" in value
            or "\x00" in value
            or any(character in value for character in "\r\n")
            or value.startswith("/")
            or re.match(r"^[A-Za-z]:", value)
            or any(part in {"", ".", ".."} for part in value.split("/"))
        ):
            raise ProjectScanError("invalid_exclusion")
        normalized.setdefault(value.casefold(), value)
    if len(normalized) > MAX_EXCLUSIONS:
        raise ProjectScanError("invalid_exclusion")
    return tuple(sorted(normalized.values(), key=lambda item: (item.casefold(), item)))


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def is_hash(value: object) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.fullmatch(value))


def _resolve_scan_config(
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    walk_config: WalkConfig | None,
    detection_config: DetectionConfig | None,
    parser_config: ManifestParserConfig | None,
) -> tuple[WalkConfig, DetectionConfig, ManifestParserConfig, str]:
    settings = scan_store.get_settings(project_id)
    requested = walk_config or WalkConfig()
    effective_patterns = validate_exclusions((*settings.exclusions, *requested.exclude_patterns))
    effective_walk = WalkConfig(
        max_files=requested.max_files,
        max_depth=requested.max_depth,
        max_total_bytes=requested.max_total_bytes,
        exclude_patterns=effective_patterns,
    )
    detection = detection_config or DetectionConfig()
    parser = parser_config or ManifestParserConfig()
    config_value: dict[str, object] = {
        "detector": {
            "max_detections": detection.max_detections,
            "max_evidence_per_detection": detection.max_evidence_per_detection,
            "max_evidence_total": detection.max_evidence_total,
        },
        "exclusions": list(effective_patterns),
        "labels": list(settings.labels),
        "parser": {
            "max_bytes_per_file": parser.max_bytes_per_file,
            "max_dependencies_per_file": parser.max_dependencies_per_file,
            "max_files": parser.max_files,
            "max_total_bytes": parser.max_total_bytes,
            "timeout_seconds": parser.timeout_seconds,
        },
        "settings_version": settings.version,
        "walker": {
            "max_depth": effective_walk.max_depth,
            "max_files": effective_walk.max_files,
            "max_total_bytes": effective_walk.max_total_bytes,
        },
    }
    config_hash = hashlib.sha256(canonical_json_bytes(config_value)).hexdigest()
    return effective_walk, detection, parser, config_hash


def _build_snapshot_summary(
    walk_result: WalkResult,
    detection_result: DetectionResult,
    manifest_result: ManifestParseResult,
    incremental_block: dict[str, object] | None = None,
) -> dict[str, object]:
    summary: dict[str, object] = {
        "case_collision_groups": len(walk_result.case_collisions),
        "detections": [
            {
                "confidence": item.confidence,
                "evidence_count": item.evidence_count,
                "evidence_paths": list(item.evidence_paths[:10]),
                "kind": item.kind,
                "name": item.name,
                "returned_evidence_paths": len(item.evidence_paths),
                "rule_id": item.rule_id,
                "truncated": item.truncated,
            }
            for item in detection_result.detections
        ],
        "invalid_files": detection_result.invalid_files,
        "manifest_issues": [
            {"code": issue.code, "path": issue.path} for issue in manifest_result.issues
        ],
        "manifests": [
            {
                "content_sha256": item.content_sha256,
                "declared_version": item.declared_version,
                "dependencies": [
                    {
                        "kind": dependency.kind,
                        "name": dependency.name,
                        "version": dependency.version,
                    }
                    for dependency in item.dependencies
                ],
                "dependency_count": item.dependency_count,
                "dependencies_truncated": item.dependencies_truncated,
                "fields": list(item.fields),
                "format": item.format,
                "path": item.path,
            }
            for item in manifest_result.manifests
        ],
        "parser_limit_reason": manifest_result.limit_reason,
        "parser_truncated": manifest_result.truncated,
        "scan": {
            "directories": walk_result.directories,
            "excluded": walk_result.excluded,
            "file_count": walk_result.file_count,
            "limit_reason": walk_result.limit_reason,
            "total_bytes": walk_result.total_bytes,
            "truncated": walk_result.truncated,
        },
        "unknown_files": detection_result.unknown_files,
    }
    if incremental_block is not None:
        summary["incremental"] = incremental_block
    return summary


def _persist_scan(
    scan_store: ProjectScanSnapshotStore,
    *,
    project_id: str,
    record: ProjectRootRecord,
    started_at_ms: int,
    completed_at_ms: int,
    config_hash: str,
    summary: dict[str, object],
    walk_result: WalkResult,
    detection_result: DetectionResult,
    manifest_result: ManifestParseResult,
    actor: str,
    incremental: IncrementalScanInfo | None = None,
) -> CreatedProjectScan:
    if len(canonical_json_bytes(summary)) > MAX_SNAPSHOT_SUMMARY_BYTES:
        raise ProjectScanError("snapshot_summary_too_large")
    draft = SnapshotDraft(
        project_id=project_id,
        root_sha256=sha256_hex(record.root_path),
        root_identity=record.root_identity,
        created_at_ms=started_at_ms,
        completed_at_ms=completed_at_ms,
        walker_version=WALKER_VERSION,
        detector_version=DETECTOR_VERSION,
        parser_version=PARSER_VERSION,
        config_hash=config_hash,
        summary=summary,
        truncated=bool(
            walk_result.truncated or detection_result.truncated or manifest_result.truncated
        ),
        limit_reason=(
            manifest_result.limit_reason
            or detection_result.limit_reason
            or walk_result.limit_reason
        ),
    )
    snapshot = scan_store.record_snapshot(draft, actor=actor)
    return CreatedProjectScan(
        snapshot=snapshot,
        walk_result=walk_result,
        detection_result=detection_result,
        manifest_result=manifest_result,
        incremental=incremental,
    )


def create_project_scan_snapshot(
    repository: ProjectRootRepository,
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    *,
    walk_config: WalkConfig | None = None,
    detection_config: DetectionConfig | None = None,
    parser_config: ManifestParserConfig | None = None,
    actor: str = "user",
) -> CreatedProjectScan:
    """Run one explicit scan and persist its content-free snapshot."""
    project_id = validate_project_id(project_id)
    effective_walk, detection, parser, config_hash = _resolve_scan_config(
        scan_store, project_id, walk_config, detection_config, parser_config
    )
    started_at_ms = _now_ms()
    walk_result = walk_project(repository, project_id, effective_walk)
    record = repository.get(project_id)
    if record is None:
        raise WalkError("project_unavailable")
    detection_result = detect_from_walk_result(walk_result, detection)
    manifest_result = parse_walk_manifests(record, walk_result, parser)
    summary = _build_snapshot_summary(walk_result, detection_result, manifest_result)
    return _persist_scan(
        scan_store,
        project_id=project_id,
        record=record,
        started_at_ms=started_at_ms,
        completed_at_ms=max(started_at_ms, _now_ms()),
        config_hash=config_hash,
        summary=summary,
        walk_result=walk_result,
        detection_result=detection_result,
        manifest_result=manifest_result,
        actor=actor,
    )


def create_project_incremental_scan_snapshot(
    repository: ProjectRootRepository,
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    *,
    walk_config: WalkConfig | None = None,
    detection_config: DetectionConfig | None = None,
    parser_config: ManifestParserConfig | None = None,
    baseline_scan_id: str | None = None,
    actor: str = "user",
) -> CreatedProjectScan:
    """Explicit incremental rescan bound to a verified baseline snapshot.

    A fresh bounded walk always runs (no timestamps are trusted), so additions,
    removals, renames, size changes and case collisions are ground truth from
    the walker. Every admitted allowlisted manifest candidate is read through
    ``safe_access`` and hashed; its baseline parse is reused only on an exact
    content-hash match with identical configuration and component versions,
    and everything else is reparsed. Any uncertainty falls back to the exact
    full-scan path, so the resulting summary (excluding the ``incremental``
    block) equals a clean full rescan for the same root and configuration.
    """
    project_id = validate_project_id(project_id)
    effective_walk, detection, parser, config_hash = _resolve_scan_config(
        scan_store, project_id, walk_config, detection_config, parser_config
    )
    started_at_ms = _now_ms()
    walk_result = walk_project(repository, project_id, effective_walk)
    record = repository.get(project_id)
    if record is None:
        raise WalkError("project_unavailable")
    detection_result = detect_from_walk_result(walk_result, detection)

    baseline, fallback_reason, baseline_manifests = _resolve_baseline(
        scan_store,
        project_id,
        baseline_scan_id,
        record=record,
        config_hash=config_hash,
        actor=actor,
    )
    candidates = [
        (item.path, item.size, fmt)
        for item in walk_result.files
        if (fmt := supported_manifest_format(item.path)) is not None
    ]
    candidates.sort(key=lambda item: (item[0].casefold(), item[0]))

    manifest_result: ManifestParseResult | None = None
    info: IncrementalScanInfo | None = None
    if fallback_reason is None and baseline is not None and baseline_manifests is not None:
        total_candidate_bytes = sum(size for _path, size, _fmt in candidates)
        if len(candidates) > parser.max_files or total_candidate_bytes > parser.max_total_bytes:
            fallback_reason = "parser_limits"
        else:
            manifest_result, info = _merge_incremental_manifests(
                record=record,
                walk_result=walk_result,
                candidates=candidates,
                baseline=baseline,
                baseline_manifests=baseline_manifests,
                parser=parser,
            )
            if manifest_result is None:  # file changed during hash reads
                fallback_reason = "scan_changed_during_read"
                info = None
    if manifest_result is None:
        manifest_result = parse_walk_manifests(record, walk_result, parser)
        info = IncrementalScanInfo(
            mode="full_fallback",
            baseline_scan_id=baseline.scan_id if baseline is not None else None,
            baseline_summary_hash=baseline.summary_hash if baseline is not None else None,
            fallback_reason=fallback_reason or "baseline_invalid",
            reused_manifests=0,
            reparsed_manifests=len(candidates),
        )
    assert info is not None
    incremental_block: dict[str, object] = {
        "baseline_file_count": _baseline_file_count(baseline.summary) if baseline else None,
        "baseline_scan_id": info.baseline_scan_id,
        "baseline_summary_hash": info.baseline_summary_hash,
        "fallback_reason": info.fallback_reason,
        "file_count": walk_result.file_count,
        "mode": info.mode,
        "reparsed_manifests": info.reparsed_manifests,
        "reused_manifests": info.reused_manifests,
    }
    summary = _build_snapshot_summary(
        walk_result, detection_result, manifest_result, incremental_block
    )
    return _persist_scan(
        scan_store,
        project_id=project_id,
        record=record,
        started_at_ms=started_at_ms,
        completed_at_ms=max(started_at_ms, _now_ms()),
        config_hash=config_hash,
        summary=summary,
        walk_result=walk_result,
        detection_result=detection_result,
        manifest_result=manifest_result,
        actor=actor,
        incremental=info,
    )


def _resolve_baseline(
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    baseline_scan_id: str | None,
    *,
    record: ProjectRootRecord,
    config_hash: str,
    actor: str,
) -> tuple[ScanSnapshot | None, str | None, dict[str, ParsedManifest] | None]:
    baseline: ScanSnapshot
    try:
        baseline = (
            scan_store.get_snapshot(baseline_scan_id, actor=actor)
            if baseline_scan_id is not None
            else scan_store.get_current_snapshot(project_id, actor=actor)
        )
    except ProjectScanError:
        reason = "baseline_unavailable" if baseline_scan_id else "no_current_baseline"
        return None, reason, None
    if baseline.project_id != project_id:
        return baseline, "baseline_invalid", None
    if baseline.status == "stale":
        return baseline, "baseline_stale", None
    if baseline.status != "current":
        return baseline, "baseline_not_current", None
    if (
        baseline.walker_version != WALKER_VERSION
        or baseline.detector_version != DETECTOR_VERSION
        or baseline.parser_version != PARSER_VERSION
    ):
        return baseline, "version_changed", None
    if (
        baseline.root_sha256 != sha256_hex(record.root_path)
        or baseline.root_identity != record.root_identity
    ):
        return baseline, "root_changed", None
    if baseline.config_hash != config_hash:
        return baseline, "configuration_changed", None
    if hashlib.sha256(canonical_json_bytes(baseline.summary)).hexdigest() != baseline.summary_hash:
        return baseline, "baseline_invalid", None
    if baseline.truncated or _summary_truncated(baseline.summary):
        return baseline, "baseline_truncated", None
    manifests = _baseline_manifests(baseline.summary)
    if manifests is None:
        return baseline, "baseline_invalid", None
    return baseline, None, manifests


def _summary_truncated(summary: dict[str, object]) -> bool:
    scan = summary.get("scan")
    if isinstance(scan, dict) and scan.get("truncated") is True:
        return True
    if summary.get("parser_truncated") is True:
        return True
    detections = summary.get("detections")
    return bool(
        isinstance(detections, list)
        and any(isinstance(item, dict) and item.get("truncated") is True for item in detections)
    )


def _baseline_file_count(summary: dict[str, object]) -> int | None:
    scan = summary.get("scan")
    if isinstance(scan, dict):
        value = scan.get("file_count")
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None


def _baseline_manifests(summary: dict[str, object]) -> dict[str, ParsedManifest] | None:
    raw = summary.get("manifests")
    if not isinstance(raw, list):
        return None
    result: dict[str, ParsedManifest] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            return None
        path = entry.get("path")
        fmt = entry.get("format")
        content_hash = entry.get("content_sha256")
        declared = entry.get("declared_version")
        fields = entry.get("fields")
        dependencies = entry.get("dependencies")
        dependency_count = entry.get("dependency_count")
        dep_truncated = entry.get("dependencies_truncated")
        if (
            not isinstance(path, str)
            or not _safe_relative_path(path)
            or path in result
            or supported_manifest_format(path) is None
            or fmt != supported_manifest_format(path)
            or not is_hash(content_hash)
            or (declared is not None and (not isinstance(declared, str) or len(declared) > 64))
            or not isinstance(fields, list)
            or any(not isinstance(field, str) or len(field) > 64 for field in fields)
            or not isinstance(dependencies, list)
            or not isinstance(dependency_count, int)
            or isinstance(dependency_count, bool)
            or dependency_count < len(dependencies)
            or not isinstance(dep_truncated, bool)
        ):
            return None
        parsed_deps: list[ManifestDependency] = []
        for dependency in dependencies:
            if not isinstance(dependency, dict):
                return None
            name = dependency.get("name")
            version = dependency.get("version")
            kind = dependency.get("kind")
            if (
                not isinstance(name, str)
                or not name
                or len(name) > 128
                or any(character in name for character in "\x00\r\n")
                or (version is not None and (not isinstance(version, str) or len(version) > 64))
                or kind not in {"runtime", "development", "build", "optional", "lock"}
            ):
                return None
            parsed_deps.append(
                ManifestDependency(
                    name=name,
                    version=version,
                    kind=kind,
                )
            )
        result[path] = ParsedManifest(
            format=fmt,  # type: ignore[arg-type]
            parser_version=PARSER_VERSION,
            path=path,
            content_sha256=content_hash,  # type: ignore[arg-type]
            declared_version=declared,
            fields=tuple(fields),
            dependencies=tuple(parsed_deps),
            dependency_count=dependency_count,
            dependencies_truncated=dep_truncated,
        )
    return result


def _merge_incremental_manifests(
    *,
    record: ProjectRootRecord,
    walk_result: WalkResult,
    candidates: list[tuple[str, int, ManifestFormat]],
    baseline: ScanSnapshot,
    baseline_manifests: dict[str, ParsedManifest],
    parser: ManifestParserConfig,
) -> tuple[ManifestParseResult | None, IncrementalScanInfo | None]:
    """Hash-verify candidates; reuse exact matches, reparse the rest.

    Returns ``(None, None)`` if a file changed size during the hash reads, in
    which case the caller falls back to a full parse.
    """
    reused: list[ParsedManifest] = []
    reparse_files: list[WalkFile] = []
    issues: list[ManifestIssue] = []
    for path, size, fmt in candidates:
        if size > parser.max_bytes_per_file:
            issues.append(ManifestIssue(path, "manifest_too_large"))
            continue
        try:
            data = read_file(record, path, parser.max_bytes_per_file)
        except SafeAccessError as exc:
            if exc.code in {"project_unavailable", "project_root_replaced"}:
                raise WalkError(exc.code) from None
            issues.append(ManifestIssue(path, "manifest_read_failed"))
            continue
        if len(data) != size:
            return None, None
        baseline_entry = baseline_manifests.get(path)
        if (
            baseline_entry is not None
            and baseline_entry.format == fmt
            and baseline_entry.content_sha256 == hashlib.sha256(data).hexdigest()
        ):
            reused.append(baseline_entry)
        else:
            reparse_files.append(WalkFile(path=path, size=size))
    manifests = list(reused)
    subset_truncated = False
    subset_limit_reason = None
    if reparse_files:
        subset_walk = WalkResult(
            project_id=walk_result.project_id,
            files=tuple(reparse_files),
            directories=walk_result.directories,
            total_bytes=sum(item.size for item in reparse_files),
            excluded=walk_result.excluded,
            truncated=False,
            limit_reason=None,
            case_collisions=walk_result.case_collisions,
        )
        subset = parse_walk_manifests(record, subset_walk, parser)
        manifests.extend(subset.manifests)
        issues.extend(subset.issues)
        subset_truncated = subset.truncated
        subset_limit_reason = subset.limit_reason
    manifests.sort(key=lambda item: (item.path.casefold(), item.path))
    issues.sort(key=lambda item: (item.path.casefold(), item.path))
    dep_truncated = any(item.dependencies_truncated for item in manifests)
    truncated = subset_truncated or dep_truncated
    limit_reason = subset_limit_reason or ("dependencies" if dep_truncated else None)
    result = ManifestParseResult(
        project_id=walk_result.project_id,
        parser_version=PARSER_VERSION,
        manifests=tuple(manifests),
        issues=tuple(issues),
        scan_truncated=walk_result.truncated,
        scan_limit_reason=walk_result.limit_reason,
        truncated=truncated,
        limit_reason=limit_reason,
        case_collisions=walk_result.case_collisions,
    )
    return result, IncrementalScanInfo(
        mode="incremental",
        baseline_scan_id=baseline.scan_id,
        baseline_summary_hash=baseline.summary_hash,
        fallback_reason=None,
        reused_manifests=len(reused),
        reparsed_manifests=len(reparse_files),
    )


def derive_project_profile(
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    *,
    snapshot_id: str | None = None,
    actor: str = "user",
) -> ScanProfile:
    """Derive one durable profile from a stored snapshot without rescanning."""
    project_id = validate_project_id(project_id)
    snapshot = (
        scan_store.get_snapshot(snapshot_id, actor=actor)
        if snapshot_id is not None
        else scan_store.get_current_snapshot(project_id, actor=actor)
    )
    if snapshot.project_id != project_id:
        raise ProjectScanError("snapshot_not_found")
    draft = build_profile_draft(snapshot)
    return scan_store.record_profile(draft, actor=actor)


def build_profile_draft(
    snapshot: ScanSnapshot,
    *,
    derived_at_ms: int | None = None,
) -> ProfileDraft:
    """Build a deterministic profile draft from one stored snapshot summary."""
    summary = snapshot.summary
    scan = _summary_mapping(summary.get("scan"))
    detections = _summary_list(summary.get("detections"))
    manifests = _summary_list(summary.get("manifests"))

    grouped: dict[str, list[dict[str, object]]] = {
        "build_systems": [],
        "frameworks": [],
        "languages": [],
    }
    truncated = bool(snapshot.truncated or scan.get("truncated") is True)
    truncated = truncated or summary.get("parser_truncated") is True
    for raw_detection in detections:
        detection = _summary_mapping(raw_detection)
        kind = detection.get("kind")
        name = detection.get("name")
        rule_id = detection.get("rule_id")
        raw_confidence = detection.get("confidence")
        evidence_count = detection.get("evidence_count")
        evidence_paths = _evidence_paths(detection.get("evidence_paths"))
        if (
            kind not in {"language", "framework", "build_system"}
            or not isinstance(name, str)
            or not name
            or len(name) > 128
            or not isinstance(rule_id, str)
            or not rule_id
            or len(rule_id) > 128
            or raw_confidence not in {"low", "medium", "high"}
            or not isinstance(evidence_count, int)
            or isinstance(evidence_count, bool)
            or evidence_count < 0
        ):
            raise ProjectScanError("profile_invalid_source")
        bucket = {
            "language": "languages",
            "framework": "frameworks",
            "build_system": "build_systems",
        }[str(kind)]
        grouped[bucket].append(
            {
                "confidence": raw_confidence,
                "evidence_count": evidence_count,
                "evidence_paths": list(evidence_paths),
                "name": name,
                "rule_id": rule_id,
                "truncated": bool(detection.get("truncated"))
                or len(evidence_paths) < evidence_count,
            }
        )
        if detection.get("truncated") is True or len(evidence_paths) < evidence_count:
            truncated = True
    for items in grouped.values():
        items.sort(
            key=lambda item: (
                str(item["name"]).casefold(),
                str(item["name"]),
                str(item["rule_id"]),
            )
        )

    dependencies: list[dict[str, object]] = []
    for raw_manifest in manifests:
        manifest = _summary_mapping(raw_manifest)
        path = manifest.get("path")
        fmt = manifest.get("format")
        if not isinstance(path, str) or not _safe_relative_path(path):
            raise ProjectScanError("profile_invalid_source")
        if manifest.get("dependencies_truncated") is True:
            truncated = True
        for raw_dependency in _summary_list(manifest.get("dependencies")):
            dependency = _summary_mapping(raw_dependency)
            dep_name = dependency.get("name")
            dep_version = dependency.get("version")
            dep_kind = dependency.get("kind")
            if (
                not isinstance(dep_name, str)
                or not dep_name
                or len(dep_name) > 128
                or any(character in dep_name for character in "\x00\r\n")
                or (dep_version is not None and not isinstance(dep_version, str))
                or (isinstance(dep_version, str) and len(dep_version) > 64)
                or dep_kind not in {"runtime", "development", "build", "optional", "lock"}
                or not isinstance(fmt, str)
                or not fmt
                or len(fmt) > 64
            ):
                raise ProjectScanError("profile_invalid_source")
            dependencies.append(
                {
                    "kind": dep_kind,
                    "manifest_format": fmt,
                    "manifest_path": path,
                    "name": dep_name,
                    "version": dep_version,
                }
            )
    dependencies.sort(
        key=lambda item: (
            str(item["manifest_path"]).casefold(),
            str(item["manifest_path"]),
            str(item["kind"]),
            str(item["name"]).casefold(),
            str(item["name"]),
            str(item["version"] or ""),
        )
    )
    dependencies_truncated = len(dependencies) > MAX_PROFILE_DEPENDENCIES
    if dependencies_truncated:
        truncated = True
        dependencies = dependencies[:MAX_PROFILE_DEPENDENCIES]

    completeness: ProfileCompleteness = "partial" if truncated else "complete"
    confidence: ProfileConfidence
    if truncated:
        confidence = "low"
    elif grouped["languages"] or grouped["frameworks"] or grouped["build_systems"] or manifests:
        confidence = "high"
    else:
        confidence = "medium"
    profile: dict[str, object] = {
        "build_systems": grouped["build_systems"],
        "case_collision_groups": summary.get("case_collision_groups", 0),
        "dependencies": dependencies,
        "frameworks": grouped["frameworks"],
        "invalid_files": summary.get("invalid_files", 0),
        "languages": grouped["languages"],
        "scan": {
            "directories": scan.get("directories", 0),
            "excluded": scan.get("excluded", 0),
            "file_count": scan.get("file_count", 0),
            "limit_reason": scan.get("limit_reason"),
            "total_bytes": scan.get("total_bytes", 0),
            "truncated": bool(scan.get("truncated")),
        },
        "source": {
            "limit_reason": snapshot.limit_reason,
            "truncated": snapshot.truncated,
        },
        "unknown_files": summary.get("unknown_files", 0),
    }
    if len(canonical_json_bytes(profile)) > MAX_PROFILE_BYTES:
        raise ProjectScanError("profile_too_large")
    document: dict[str, object] = {
        "completeness": completeness,
        "confidence": confidence,
        "config_hash": snapshot.config_hash,
        "detector_version": snapshot.detector_version,
        "fields": profile,
        "parser_version": snapshot.parser_version,
        "profile_version": PROFILE_VERSION,
        "project_id": snapshot.project_id,
        "root_identity": snapshot.root_identity,
        "root_sha256": snapshot.root_sha256,
        "snapshot_id": snapshot.scan_id,
        "summary_hash": snapshot.summary_hash,
        "walker_version": snapshot.walker_version,
    }
    profile_hash = hashlib.sha256(canonical_json_bytes(document)).hexdigest()
    return ProfileDraft(
        profile_id=f"prof_{profile_hash[:32]}",
        profile_hash=profile_hash,
        project_id=snapshot.project_id,
        snapshot_id=snapshot.scan_id,
        root_sha256=snapshot.root_sha256,
        root_identity=snapshot.root_identity,
        config_hash=snapshot.config_hash,
        summary_hash=snapshot.summary_hash,
        walker_version=snapshot.walker_version,
        detector_version=snapshot.detector_version,
        parser_version=snapshot.parser_version,
        profile=profile,
        completeness=completeness,
        confidence=confidence,
        truncated=truncated,
        limit_reason=snapshot.limit_reason,
        created_at_ms=_now_ms() if derived_at_ms is None else derived_at_ms,
    )


def _summary_mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ProjectScanError("profile_invalid_source")
    return {str(key): item for key, item in value.items()}


def _summary_list(value: object) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProjectScanError("profile_invalid_source")
    return list(value)


def _evidence_paths(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ProjectScanError("profile_invalid_source")
    paths: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _safe_relative_path(item):
            raise ProjectScanError("profile_invalid_source")
        paths.append(item)
    return tuple(sorted(set(paths), key=lambda path: (path.casefold(), path)))


def _safe_relative_path(path: str) -> bool:
    return (
        bool(path)
        and not path.startswith(("/", "\\"))
        and "\\" not in path
        and "\x00" not in path
        and "://" not in path
        and not (len(path) > 1 and path[1] == ":")
        and all(part not in {"", ".", ".."} for part in path.split("/"))
    )


def validate_retention_cutoff(cutoff_ms: int) -> int:
    if isinstance(cutoff_ms, bool) or not isinstance(cutoff_ms, int) or cutoff_ms < 1:
        raise ProjectScanError("invalid_retention_cutoff")
    return cutoff_ms


def preview_project_retention(
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    cutoff_ms: int,
) -> RetentionPreview:
    """Preview tombstone-mediated purge eligibility without writing anything."""
    return scan_store.preview_retention(
        validate_project_id(project_id),
        validate_retention_cutoff(cutoff_ms),
    )


def purge_project_retention(
    scan_store: ProjectScanSnapshotStore,
    project_id: str,
    cutoff_ms: int,
    *,
    actor: str = "user",
) -> RetentionPurgeResult:
    """Purge eligible superseded/stale records with tombstones and audit."""
    return scan_store.purge_retention(
        validate_project_id(project_id),
        validate_retention_cutoff(cutoff_ms),
        actor=actor,
    )


def _now_ms() -> int:
    return int(time.time() * 1000)


# Mapping is used by storage helpers to keep stale reasons typed in one place.
STALE_REASONS: tuple[StaleReason, ...] = (
    "root_removed",
    "root_unavailable",
    "root_replaced",
    "configuration_changed",
)
