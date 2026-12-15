# SPDX-License-Identifier: Apache-2.0

"""One-way local Obsidian projection from SQLite knowledge to Markdown.

SQLite remains authoritative; Obsidian edits never mutate EIS records.
Only explicitly selected incidents/reuse assessments are exported, as
metadata-only summaries (no incident text, errors, solutions, queries,
credentials, provider responses or absolute roots). Writes are confined to
`<vault>/EIS/` (archive: `<vault>/EIS/archive/`), use atomic replace, and
are bounded in count and size. Drift (file content differs from the recorded
hash) and unrecorded pre-existing files are never overwritten without an
explicit per-file confirmation; entity removal archives the generated note
instead of deleting it.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from eis.core.ecs import IncidentScoreRecord
from eis.core.incidents import IncidentRecord, VerificationRecord
from eis.core.project_roots import is_junction
from eis.core.reuse import ReuseAssessmentRecord

PROJECTION_VERSION = "obsidian-projection-v1"
MAX_SELECTIONS = 100
MAX_NOTE_BYTES = 16_384
MAX_TOTAL_BYTES = 1_048_576

_FILENAME_RE = re.compile(r"^(incident|assessment)-([0-9a-f]{32})\.md$")
_INCIDENT_ID_RE = re.compile(r"^inc_([0-9a-f]{32})$")
_ASSESSMENT_ID_RE = re.compile(r"^rea_([0-9a-f]{32})$")

EntityKind = Literal["incident", "reuse_assessment"]
FileOutcome = Literal["created", "updated", "unchanged", "drift", "blocked", "archived"]


class ObsidianError(RuntimeError):
    """Content-free projection failure; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ProjectionDraft:
    entity_kind: EntityKind
    entity_id: str
    vault_fingerprint: str
    filename: str
    content_hash: str
    status: Literal["active", "archived"]
    projection_version: str


@dataclass(frozen=True)
class ProjectionRecord:
    projection_id: str
    entity_kind: EntityKind
    entity_id: str
    vault_fingerprint: str
    filename: str
    content_hash: str
    status: Literal["active", "archived"]
    projection_version: str
    created_at_ms: int
    updated_at_ms: int


@dataclass(frozen=True)
class ExportFileResult:
    entity_kind: EntityKind
    entity_id: str
    filename: str
    outcome: FileOutcome
    code: str | None


@dataclass(frozen=True)
class ExportResult:
    files: tuple[ExportFileResult, ...]
    dry_run: bool


class ProjectionStore(Protocol):
    def get_projection(
        self, entity_kind: EntityKind, entity_id: str, vault_fingerprint: str
    ) -> ProjectionRecord | None: ...

    def record_projection(
        self, draft: ProjectionDraft, *, actor: str = "user"
    ) -> ProjectionRecord: ...

    def list_projections(
        self, *, vault_fingerprint: str | None = None, limit: int = 100
    ) -> tuple[ProjectionRecord, ...]: ...


class IncidentReader(Protocol):
    def get_incident(self, incident_id: str) -> IncidentRecord: ...

    def list_verifications(self, incident_id: str) -> tuple[VerificationRecord, ...]: ...

    def list_scores(
        self, incident_id: str, *, limit: int = 20
    ) -> tuple[IncidentScoreRecord, ...]: ...

    def get_assessment(self, assessment_id: str) -> ReuseAssessmentRecord: ...


def validate_projection_draft(draft: ProjectionDraft) -> None:
    if draft.projection_version != PROJECTION_VERSION:
        raise ObsidianError("unsupported_projection_version")
    if draft.entity_kind not in {"incident", "reuse_assessment"}:
        raise ObsidianError("invalid_projection")
    expected = (
        incident_filename(draft.entity_id)
        if draft.entity_kind == "incident"
        else assessment_filename(draft.entity_id)
    )
    if draft.filename != expected:
        raise ObsidianError("invalid_filename")
    for value in (draft.vault_fingerprint, draft.content_hash):
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ObsidianError("invalid_projection")


def vault_fingerprint(vault_root: Path) -> str:
    return hashlib.sha256(str(vault_root).encode("utf-8")).hexdigest()


def incident_filename(incident_id: str) -> str:
    match = _INCIDENT_ID_RE.fullmatch(incident_id)
    if match is None:
        raise ObsidianError("invalid_entity_id")
    return f"incident-{match.group(1)}.md"


def assessment_filename(assessment_id: str) -> str:
    match = _ASSESSMENT_ID_RE.fullmatch(assessment_id)
    if match is None:
        raise ObsidianError("invalid_entity_id")
    return f"assessment-{match.group(1)}.md"


def _is_link(path: Path) -> bool:
    return path.is_symlink() or is_junction(path)


def resolve_vault(vault: Path) -> tuple[Path, Path]:
    """Resolve and validate the vault boundary; returns (vault, eis_dir)."""
    try:
        metadata = os.lstat(vault)
    except OSError:
        raise ObsidianError("vault_unavailable") from None
    if _is_link(vault) or not stat.S_ISDIR(metadata.st_mode):
        raise ObsidianError("vault_unavailable")
    resolved = vault.resolve()
    eis_dir = resolved / "EIS"
    if eis_dir.exists():
        if _is_link(eis_dir) or not eis_dir.is_dir():
            raise ObsidianError("vault_unavailable")
        if eis_dir.resolve() != eis_dir:
            raise ObsidianError("vault_unavailable")
    return resolved, eis_dir


def _ensure_eis_dir(eis_dir: Path) -> Path:
    if not eis_dir.exists():
        eis_dir.mkdir()
    archive_dir = eis_dir / "archive"
    if archive_dir.exists():
        if _is_link(archive_dir) or not archive_dir.is_dir():
            raise ObsidianError("vault_unavailable")
    else:
        archive_dir.mkdir()
    return archive_dir


def _check_target_file(path: Path, *, expected_parent: Path) -> None:
    """Reject links, special files and escapes before touching a target."""
    if path.exists() or path.is_symlink():
        metadata = os.lstat(path)
        if _is_link(path) or not stat.S_ISREG(metadata.st_mode):
            raise ObsidianError("unsafe_target_path")
    if path.parent.resolve() != expected_parent.resolve():
        raise ObsidianError("unsafe_target_path")


def _atomic_write(path: Path, content: bytes) -> None:
    tmp_name = f".{path.name}.tmp-{uuid.uuid4().hex[:12]}.part"
    tmp_path = path.parent / tmp_name
    try:
        with tmp_path.open("wb") as handle:
            handle.write(content)
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise ObsidianError("projection_write_failed") from None


def _frontmatter(entity_kind: str, entity_id: str, body: bytes) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    header = (
        "---\n"
        "eis_generated: true\n"
        f"eis_id: {entity_id}\n"
        f"eis_entity_kind: {entity_kind}\n"
        f"eis_content_hash: {body_hash}\n"
        f"eis_version: {PROJECTION_VERSION}\n"
        "---\n\n"
    ).encode()
    return header + body


def render_incident_note(
    record: IncidentRecord,
    verifications: tuple[VerificationRecord, ...],
    latest_score: IncidentScoreRecord | None,
) -> bytes:
    method_counts: dict[str, int] = {}
    for item in verifications:
        method_counts[item.method] = method_counts.get(item.method, 0) + 1
    lines = [
        f"# Incident {record.incident_id}",
        "",
        f"- State: {record.state}",
        f"- Project: {record.project_id or 'none'}",
        f"- Signature: `{record.signature_hash}` ({record.signature_version})",
        f"- Normalization: {record.norm_version}",
        f"- Error code: {record.error_code or 'none'}",
        f"- Creator: {record.creator}",
        f"- Created (ms): {record.created_at_ms}",
        f"- Updated (ms): {record.updated_at_ms}",
        f"- Verifications: {len(verifications)}"
        + "".join(f", {name}={method_counts[name]}" for name in sorted(method_counts)),
    ]
    if latest_score is not None:
        lines += [
            f"- Latest ECS ({latest_score.formula_version}): {latest_score.ecs:.2f} "
            f"(v={latest_score.v:.6f}, e={latest_score.e:.6f}, "
            f"a={latest_score.a:.6f}, r={latest_score.r:.6f}, "
            f"basis={latest_score.verification_basis})",
        ]
    lines.append("")
    return _frontmatter("incident", record.incident_id, ("\n".join(lines)).encode("utf-8"))


def render_assessment_note(assessment: ReuseAssessmentRecord) -> bytes:
    lines = [
        f"# Reuse assessment {assessment.assessment_id}",
        "",
        f"- Incident: {assessment.incident_id}",
        f"- Verdict: {assessment.verdict} (hypothesis; requires new verification)",
        f"- Comparable dimensions: {assessment.comparable_count}",
        f"- Differences: {assessment.difference_count}",
        f"- Source profile: {assessment.source_profile_id or 'explicit'}",
        f"- Target profile: {assessment.target_profile_id or 'explicit'}",
        f"- Source incident state: {assessment.source_incident_state}",
        f"- Solution hash: {assessment.solution_hash or 'none'}",
        f"- Facts hash: `{assessment.facts_hash}`",
        "",
        "## Dimensions",
        "",
    ]
    for dimension in assessment.dimensions:
        lines.append(
            f"- {dimension.dimension}: {dimension.outcome} "
            f"(source={dimension.source_value or 'none'}, "
            f"target={dimension.target_value or 'none'})"
        )
    lines.append("")
    return _frontmatter(
        "reuse_assessment", assessment.assessment_id, ("\n".join(lines)).encode("utf-8")
    )


@dataclass(frozen=True)
class _PlannedFile:
    entity_kind: EntityKind
    entity_id: str
    filename: str
    content: bytes


def _plan_files(
    incidents: IncidentReader,
    *,
    incident_ids: tuple[str, ...],
    assessment_ids: tuple[str, ...],
) -> list[_PlannedFile]:
    if len(incident_ids) + len(assessment_ids) > MAX_SELECTIONS or (
        not incident_ids and not assessment_ids
    ):
        raise ObsidianError("invalid_selection")
    planned: list[_PlannedFile] = []
    total = 0
    for incident_id in incident_ids:
        record = incidents.get_incident(incident_id)
        verifications = incidents.list_verifications(incident_id)
        scores = incidents.list_scores(incident_id, limit=1)
        content = render_incident_note(record, verifications, scores[0] if scores else None)
        if len(content) > MAX_NOTE_BYTES:
            raise ObsidianError("note_too_large")
        total += len(content)
        planned.append(
            _PlannedFile("incident", incident_id, incident_filename(incident_id), content)
        )
    for assessment_id in assessment_ids:
        assessment = incidents.get_assessment(assessment_id)
        content = render_assessment_note(assessment)
        if len(content) > MAX_NOTE_BYTES:
            raise ObsidianError("note_too_large")
        total += len(content)
        planned.append(
            _PlannedFile(
                "reuse_assessment",
                assessment_id,
                assessment_filename(assessment_id),
                content,
            )
        )
    if total > MAX_TOTAL_BYTES:
        raise ObsidianError("projection_too_large")
    planned.sort(key=lambda item: (item.entity_kind, item.entity_id))
    return planned


def export_projections(
    incidents: IncidentReader,
    projections: ProjectionStore,
    vault: Path,
    *,
    incident_ids: tuple[str, ...] = (),
    assessment_ids: tuple[str, ...] = (),
    confirm_filenames: frozenset[str] = frozenset(),
    dry_run: bool = False,
    actor: str = "user",
) -> ExportResult:
    """Export selected summaries one-way; preview computes outcomes only."""
    resolved_vault, eis_dir = resolve_vault(vault)
    fingerprint = vault_fingerprint(resolved_vault)
    planned = _plan_files(incidents, incident_ids=incident_ids, assessment_ids=assessment_ids)
    results: list[ExportFileResult] = []
    for plan in planned:
        if not _FILENAME_RE.fullmatch(plan.filename):
            results.append(
                ExportFileResult(
                    plan.entity_kind, plan.entity_id, plan.filename, "blocked", "invalid_filename"
                )
            )
            continue
        existing_row = projections.get_projection(plan.entity_kind, plan.entity_id, fingerprint)
        target = eis_dir / plan.filename
        try:
            _check_target_file(target, expected_parent=eis_dir)
        except ObsidianError:
            results.append(
                ExportFileResult(
                    plan.entity_kind, plan.entity_id, plan.filename, "blocked", "unsafe_target_path"
                )
            )
            continue
        content_hash = hashlib.sha256(plan.content).hexdigest()
        file_exists = target.exists()
        if file_exists:
            try:
                current_hash = hashlib.sha256(target.read_bytes()).hexdigest()
            except OSError:
                results.append(
                    ExportFileResult(
                        plan.entity_kind,
                        plan.entity_id,
                        plan.filename,
                        "blocked",
                        "projection_read_failed",
                    )
                )
                continue
            if current_hash == content_hash:
                results.append(
                    ExportFileResult(
                        plan.entity_kind, plan.entity_id, plan.filename, "unchanged", None
                    )
                )
                continue
            if existing_row is None:
                results.append(
                    ExportFileResult(
                        plan.entity_kind, plan.entity_id, plan.filename, "drift", "unrecorded_file"
                    )
                )
                continue
            if current_hash != existing_row.content_hash and plan.filename not in confirm_filenames:
                results.append(
                    ExportFileResult(
                        plan.entity_kind, plan.entity_id, plan.filename, "drift", "content_drift"
                    )
                )
                continue
            outcome: FileOutcome = "updated"
        else:
            outcome = "created"
        if dry_run:
            results.append(
                ExportFileResult(plan.entity_kind, plan.entity_id, plan.filename, outcome, None)
            )
            continue
        _ensure_eis_dir(eis_dir)
        _atomic_write(target, plan.content)
        try:
            projections.record_projection(
                ProjectionDraft(
                    entity_kind=plan.entity_kind,
                    entity_id=plan.entity_id,
                    vault_fingerprint=fingerprint,
                    filename=plan.filename,
                    content_hash=content_hash,
                    status="active",
                    projection_version=PROJECTION_VERSION,
                ),
                actor=actor,
            )
        except Exception:
            # Best-effort cleanup so a failed state write leaves no note that
            # a later export would misread as drift-free generated content.
            try:
                if (
                    target.exists()
                    and hashlib.sha256(target.read_bytes()).hexdigest() == content_hash
                ):
                    target.unlink()
            except OSError:
                pass
            raise
        results.append(
            ExportFileResult(plan.entity_kind, plan.entity_id, plan.filename, outcome, None)
        )
    return ExportResult(files=tuple(results), dry_run=dry_run)


def archive_projection(
    projections: ProjectionStore,
    vault: Path,
    *,
    entity_kind: EntityKind,
    entity_id: str,
    actor: str = "user",
) -> ExportFileResult:
    """Move one generated note to EIS/archive/ and mark its row archived."""
    resolved_vault, eis_dir = resolve_vault(vault)
    fingerprint = vault_fingerprint(resolved_vault)
    row = projections.get_projection(entity_kind, entity_id, fingerprint)
    if row is None:
        raise ObsidianError("projection_not_found")
    filename = row.filename
    if not _FILENAME_RE.fullmatch(filename):
        raise ObsidianError("invalid_filename")
    archive_dir = _ensure_eis_dir(eis_dir)
    source = eis_dir / filename
    destination = archive_dir / filename
    _check_target_file(source, expected_parent=eis_dir)
    _check_target_file(destination, expected_parent=archive_dir)
    if destination.exists():
        raise ObsidianError("archive_conflict")
    if source.exists():
        os.replace(source, destination)
    projections.record_projection(
        ProjectionDraft(
            entity_kind=entity_kind,
            entity_id=entity_id,
            vault_fingerprint=fingerprint,
            filename=filename,
            content_hash=row.content_hash,
            status="archived",
            projection_version=PROJECTION_VERSION,
        ),
        actor=actor,
    )
    return ExportFileResult(entity_kind, entity_id, filename, "archived", None)
