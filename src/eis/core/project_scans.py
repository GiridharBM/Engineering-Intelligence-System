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

from eis.core.project_roots import ProjectRootRepository
from eis.core.repo_detector import (
    DETECTOR_VERSION,
    DetectionConfig,
    DetectionResult,
    detect_from_walk_result,
)
from eis.core.repo_manifests import (
    PARSER_VERSION,
    ManifestParserConfig,
    ManifestParseResult,
    parse_walk_manifests,
)
from eis.core.repo_walker import (
    WALKER_VERSION,
    WalkConfig,
    WalkError,
    WalkResult,
    walk_project,
)
from eis.policy import PolicyInputError, Resource

MAX_LABELS = 20
MAX_LABEL_CHARS = 64
MAX_EXCLUSIONS = 100
MAX_EXCLUSION_CHARS = 256
MAX_SNAPSHOT_SUMMARY_BYTES = 262_144

SnapshotStatus = Literal["current", "superseded", "stale"]
StaleReason = Literal[
    "root_removed",
    "root_unavailable",
    "root_replaced",
    "configuration_changed",
]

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
class CreatedProjectScan:
    snapshot: ScanSnapshot
    walk_result: WalkResult
    detection_result: DetectionResult
    manifest_result: ManifestParseResult


class ProjectScanSnapshotStore(Protocol):
    def get_settings(self, project_id: str) -> ProjectScanSettings: ...

    def record_snapshot(
        self,
        draft: SnapshotDraft,
        *,
        actor: str = "user",
    ) -> ScanSnapshot: ...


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
    started_at_ms = _now_ms()
    walk_result = walk_project(repository, project_id, effective_walk)
    record = repository.get(project_id)
    if record is None:
        raise WalkError("project_unavailable")
    detection_result = detect_from_walk_result(walk_result, detection)
    manifest_result = parse_walk_manifests(record, walk_result, parser)
    completed_at_ms = max(started_at_ms, _now_ms())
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
    summary: dict[str, object] = {
        "case_collision_groups": len(walk_result.case_collisions),
        "detections": [
            {
                "confidence": item.confidence,
                "evidence_count": item.evidence_count,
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
        config_hash=hashlib.sha256(canonical_json_bytes(config_value)).hexdigest(),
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
