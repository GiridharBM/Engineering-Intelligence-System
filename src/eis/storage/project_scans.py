# SPDX-License-Identifier: Apache-2.0

"""Durable M2 project scan settings and append-only snapshot history."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
from collections.abc import Iterable
from typing import cast

from eis.core.project_roots import ProjectRootRecord, root_status
from eis.core.project_scans import (
    MAX_PROFILE_BYTES,
    MAX_SNAPSHOT_SUMMARY_BYTES,
    STALE_REASONS,
    ProfileCompleteness,
    ProfileConfidence,
    ProfileDraft,
    ProfileStaleReason,
    ProjectScanError,
    ProjectScanSettings,
    RetentionPreview,
    RetentionPurgeResult,
    ScanProfile,
    ScanSnapshot,
    SnapshotDraft,
    SnapshotStatus,
    StaleReason,
    canonical_json_bytes,
    is_hash,
    sha256_hex,
    validate_exclusions,
    validate_labels,
    validate_project_id,
    validate_retention_cutoff,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_ALLOWED_LIMIT_REASONS = frozenset(
    {
        "file_count",
        "depth",
        "bytes",
        "entry_limit",
        "detection_count",
        "evidence_paths",
        "manifest_count",
        "total_bytes",
        "time",
        "dependencies",
    }
)
_SCAN_ID_RE = re.compile(r"^scan_[0-9a-f]{32}$")
_PROFILE_ID_RE = re.compile(r"^prof_[0-9a-f]{32}$")
_PROFILE_STALE_REASONS = STALE_REASONS + ("snapshot_superseded", "snapshot_stale")


class ProjectScanStore:
    """Project settings and snapshot history with chained audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()
        self._chain = AuditChainStore(database)

    @property
    def database(self) -> SqliteDatabase:
        return self._database

    def get_settings(self, project_id: str) -> ProjectScanSettings:
        project_id = validate_project_id(project_id)
        with self._database.session() as connection:
            self._root_row(connection, project_id)
            row = connection.execute(
                "SELECT * FROM project_scan_settings WHERE project_id = ?", (project_id,)
            ).fetchone()
        if row is None:
            return ProjectScanSettings(project_id=project_id)
        return _settings_from_row(row)

    def update_settings(
        self,
        project_id: str,
        *,
        labels: Iterable[str] | None = None,
        exclusions: Iterable[str] | None = None,
        actor: str = "user",
    ) -> ProjectScanSettings:
        """Replace provided setting values and stale any current snapshot."""
        project_id = validate_project_id(project_id)
        new_labels = validate_labels(labels) if labels is not None else None
        new_exclusions = validate_exclusions(exclusions) if exclusions is not None else None
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                self._require_available_root(connection, project_id)
                row = connection.execute(
                    "SELECT * FROM project_scan_settings WHERE project_id = ?",
                    (project_id,),
                ).fetchone()
                if row is None:
                    current_labels: tuple[str, ...] = ()
                    current_exclusions: tuple[str, ...] = ()
                    current_version = 0
                    created_at = now
                else:
                    current = _settings_from_row(row)
                    current_labels = current.labels
                    current_exclusions = current.exclusions
                    current_version = current.version
                    created_at = current.created_at_ms
                effective_labels = current_labels if new_labels is None else new_labels
                effective_exclusions = (
                    current_exclusions if new_exclusions is None else new_exclusions
                )
                if (
                    row is not None
                    and effective_labels == current_labels
                    and effective_exclusions == current_exclusions
                ):
                    return _settings_from_row(row)
                if row is None and not effective_labels and not effective_exclusions:
                    return ProjectScanSettings(project_id=project_id)

                version = current_version + 1
                labels_json = canonical_json_bytes(list(effective_labels)).decode("utf-8")
                exclusions_json = canonical_json_bytes(list(effective_exclusions)).decode("utf-8")
                if row is None:
                    connection.execute(
                        """
                        INSERT INTO project_scan_settings
                            (project_id, labels_json, exclusions_json, version,
                             created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            project_id,
                            labels_json,
                            exclusions_json,
                            version,
                            created_at,
                            now,
                        ),
                    )
                    decision = "created"
                else:
                    connection.execute(
                        """
                        UPDATE project_scan_settings
                        SET labels_json = ?, exclusions_json = ?, version = ?, updated_at = ?
                        WHERE project_id = ?
                        """,
                        (labels_json, exclusions_json, version, now, project_id),
                    )
                    decision = "updated"
                self._chain.append_in(
                    connection,
                    event_type="project_scan_settings_updated",
                    actor=actor,
                    subject_type="project_scan_settings",
                    subject_id=project_id,
                    decision=decision,
                    occurred_at_ms=now,
                    payload={
                        "exclusion_count": len(effective_exclusions),
                        "label_count": len(effective_labels),
                        "project_id": project_id,
                        "version": version,
                    },
                )
                self._mark_current_stale(
                    connection,
                    project_id,
                    "configuration_changed",
                    actor=actor,
                    now_ms=now,
                )
                updated = connection.execute(
                    "SELECT * FROM project_scan_settings WHERE project_id = ?",
                    (project_id,),
                ).fetchone()
                assert updated is not None
                return _settings_from_row(updated)
        except ProjectScanError:
            raise
        except sqlite3.IntegrityError:
            raise ProjectScanError("settings_write_failed") from None

    def clear_settings(
        self,
        project_id: str,
        *,
        labels: bool = False,
        exclusions: bool = False,
        actor: str = "user",
    ) -> ProjectScanSettings:
        if not labels and not exclusions:
            raise ProjectScanError("invalid_project_settings")
        return self.update_settings(
            project_id,
            labels=() if labels else None,
            exclusions=() if exclusions else None,
            actor=actor,
        )

    def record_snapshot(
        self,
        draft: SnapshotDraft,
        *,
        actor: str = "user",
    ) -> ScanSnapshot:
        """Append one current snapshot, superseding the previous current row."""
        _validate_draft(draft)
        summary_json = canonical_json_bytes(draft.summary).decode("utf-8")
        if len(summary_json.encode("utf-8")) > MAX_SNAPSHOT_SUMMARY_BYTES:
            raise ProjectScanError("snapshot_summary_too_large")
        summary_hash = hashlib.sha256(summary_json.encode("utf-8")).hexdigest()
        scan_id = f"scan_{uuid.uuid4().hex}"
        try:
            with self._database.session(immediate=True) as connection:
                record = self._require_available_root(connection, draft.project_id)
                if (
                    sha256_hex(record.root_path) != draft.root_sha256
                    or record.root_identity != draft.root_identity
                ):
                    raise ProjectScanError("project_root_replaced")
                previous = connection.execute(
                    """
                    SELECT id FROM project_snapshots
                    WHERE project_id = ? AND is_current = 1
                    """,
                    (draft.project_id,),
                ).fetchone()
                previous_id = str(previous["id"]) if previous is not None else None
                if previous_id is not None:
                    self._mark_profile_stale_for_snapshot(
                        connection,
                        previous_id,
                        "snapshot_superseded",
                        actor=actor,
                        now_ms=draft.completed_at_ms,
                    )
                    connection.execute(
                        """
                        UPDATE project_snapshots
                        SET status = 'superseded', is_current = 0,
                            stale_reason = NULL, superseded_by = ?
                        WHERE id = ?
                        """,
                        (scan_id, previous_id),
                    )
                connection.execute(
                    """
                    INSERT INTO project_snapshots
                        (id, project_id, root_sha256, root_identity, status, is_current,
                         created_at, completed_at, walker_version, detector_version,
                         parser_version, config_hash, summary_json, summary_hash,
                         truncated, limit_reason, stale_reason, superseded_by)
                    VALUES (?, ?, ?, ?, 'current', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        scan_id,
                        draft.project_id,
                        draft.root_sha256,
                        draft.root_identity,
                        draft.created_at_ms,
                        draft.completed_at_ms,
                        draft.walker_version,
                        draft.detector_version,
                        draft.parser_version,
                        draft.config_hash,
                        summary_json,
                        summary_hash,
                        1 if draft.truncated else 0,
                        draft.limit_reason,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="project_scan_snapshot_created",
                    actor=actor,
                    subject_type="project_scan_snapshot",
                    subject_id=scan_id,
                    decision="created",
                    occurred_at_ms=draft.completed_at_ms,
                    payload={
                        "config_hash": draft.config_hash,
                        "project_id": draft.project_id,
                        "scan_id": scan_id,
                        "summary_hash": summary_hash,
                        "truncated": draft.truncated,
                    },
                )
                if previous_id is not None:
                    self._chain.append_in(
                        connection,
                        event_type="project_scan_snapshot_superseded",
                        actor=actor,
                        subject_type="project_scan_snapshot",
                        subject_id=previous_id,
                        decision="superseded",
                        occurred_at_ms=draft.completed_at_ms,
                        payload={
                            "previous_scan_id": previous_id,
                            "project_id": draft.project_id,
                            "superseded_by": scan_id,
                        },
                    )
                row = connection.execute(
                    "SELECT * FROM project_snapshots WHERE id = ?", (scan_id,)
                ).fetchone()
                assert row is not None
                return _snapshot_from_row(row)
        except ProjectScanError:
            raise
        except sqlite3.IntegrityError:
            raise ProjectScanError("snapshot_write_failed") from None

    def list_snapshots(
        self,
        project_id: str,
        *,
        limit: int = 20,
        actor: str = "user",
    ) -> tuple[ScanSnapshot, ...]:
        project_id = validate_project_id(project_id)
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ProjectScanError("invalid_snapshot_limit")
        with self._database.session(immediate=True) as connection:
            self._reconcile_current(connection, project_id, actor=actor)
            count = connection.execute(
                "SELECT COUNT(*) FROM project_snapshots WHERE project_id = ?",
                (project_id,),
            ).fetchone()[0]
            if count == 0:
                self._root_row(connection, project_id)
            rows = connection.execute(
                """
                SELECT * FROM project_snapshots
                WHERE project_id = ?
                ORDER BY created_at DESC, completed_at DESC, rowid DESC
                LIMIT ?
                """,
                (project_id, limit),
            ).fetchall()
            return tuple(_snapshot_from_row(row) for row in rows)

    def get_snapshot(self, scan_id: str, *, actor: str = "user") -> ScanSnapshot:
        if not isinstance(scan_id, str) or not _SCAN_ID_RE.fullmatch(scan_id):
            raise ProjectScanError("snapshot_not_found")
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM project_snapshots WHERE id = ?", (scan_id,)
            ).fetchone()
            if row is None:
                raise ProjectScanError("snapshot_not_found")
            self._reconcile_current(connection, str(row["project_id"]), actor=actor)
            updated = connection.execute(
                "SELECT * FROM project_snapshots WHERE id = ?", (scan_id,)
            ).fetchone()
            assert updated is not None
            return _snapshot_from_row(updated)

    def get_current_snapshot(self, project_id: str, *, actor: str = "user") -> ScanSnapshot:
        project_id = validate_project_id(project_id)
        with self._database.session(immediate=True) as connection:
            self._reconcile_current(connection, project_id, actor=actor)
            row = connection.execute(
                """
                SELECT * FROM project_snapshots
                WHERE project_id = ? AND is_current = 1
                """,
                (project_id,),
            ).fetchone()
            if row is None:
                self._root_row(connection, project_id)
                raise ProjectScanError("snapshot_not_current")
            return _snapshot_from_row(row)

    def record_profile(
        self,
        draft: ProfileDraft,
        *,
        actor: str = "user",
    ) -> ScanProfile:
        """Insert one deterministic profile or return the existing identical row."""
        _validate_profile_draft(draft)
        profile_json = canonical_json_bytes(draft.profile).decode("utf-8")
        if len(profile_json.encode("utf-8")) > MAX_PROFILE_BYTES:
            raise ProjectScanError("profile_too_large")
        try:
            with self._database.session(immediate=True) as connection:
                self._reconcile_current(connection, draft.project_id, actor=actor)
                source = connection.execute(
                    "SELECT * FROM project_snapshots WHERE id = ?", (draft.snapshot_id,)
                ).fetchone()
                if source is None or str(source["project_id"]) != draft.project_id:
                    raise ProjectScanError("snapshot_not_found")
                existing = connection.execute(
                    "SELECT * FROM project_profiles WHERE id = ?", (draft.profile_id,)
                ).fetchone()
                if existing is not None:
                    _validate_existing_profile(existing, draft, profile_json)
                    reconciled = self._reconcile_profile(connection, existing, actor=actor)
                    updated = connection.execute(
                        "SELECT * FROM project_profiles WHERE id = ?", (draft.profile_id,)
                    ).fetchone()
                    assert updated is not None
                    return _profile_from_row(updated if reconciled is None else reconciled)

                source_status = str(source["status"])
                status: SnapshotStatus
                stale_reason: ProfileStaleReason | None
                if source_status == "current":
                    status = "current"
                    stale_reason = None
                elif source_status == "superseded":
                    status = "stale"
                    stale_reason = "snapshot_superseded"
                elif source_status == "stale":
                    status = "stale"
                    raw_reason = source["stale_reason"]
                    stale_reason = (
                        cast(ProfileStaleReason, raw_reason)
                        if raw_reason in _PROFILE_STALE_REASONS
                        else "snapshot_stale"
                    )
                else:
                    raise ProjectScanError("snapshot_invalid")

                previous_current = None
                if status == "current":
                    previous_current = connection.execute(
                        """
                        SELECT id FROM project_profiles
                        WHERE project_id = ? AND is_current = 1
                        """,
                        (draft.project_id,),
                    ).fetchone()
                    if previous_current is not None:
                        connection.execute(
                            """
                            UPDATE project_profiles
                            SET status = 'superseded', is_current = 0,
                                stale_reason = NULL, superseded_by = ?
                            WHERE id = ?
                            """,
                            (draft.profile_id, str(previous_current["id"])),
                        )
                connection.execute(
                    """
                    INSERT INTO project_profiles
                        (id, project_id, snapshot_id, root_sha256, root_identity,
                         config_hash, summary_hash, walker_version, detector_version,
                         parser_version, profile_hash, profile_json, status, is_current,
                         completeness, confidence, truncated, limit_reason,
                         stale_reason, superseded_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        draft.profile_id,
                        draft.project_id,
                        draft.snapshot_id,
                        draft.root_sha256,
                        draft.root_identity,
                        draft.config_hash,
                        draft.summary_hash,
                        draft.walker_version,
                        draft.detector_version,
                        draft.parser_version,
                        draft.profile_hash,
                        profile_json,
                        status,
                        1 if status == "current" else 0,
                        draft.completeness,
                        draft.confidence,
                        1 if draft.truncated else 0,
                        draft.limit_reason,
                        stale_reason,
                        None,
                        draft.created_at_ms,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="project_profile_created",
                    actor=actor,
                    subject_type="project_profile",
                    subject_id=draft.profile_id,
                    decision="created",
                    occurred_at_ms=draft.created_at_ms,
                    payload={
                        "completeness": draft.completeness,
                        "confidence": draft.confidence,
                        "config_hash": draft.config_hash,
                        "profile_hash": draft.profile_hash,
                        "project_id": draft.project_id,
                        "snapshot_id": draft.snapshot_id,
                        "status": status,
                        "summary_hash": draft.summary_hash,
                    },
                )
                if previous_current is not None:
                    previous_id = str(previous_current["id"])
                    self._chain.append_in(
                        connection,
                        event_type="project_profile_superseded",
                        actor=actor,
                        subject_type="project_profile",
                        subject_id=previous_id,
                        decision="superseded",
                        occurred_at_ms=draft.created_at_ms,
                        payload={
                            "previous_profile_id": previous_id,
                            "project_id": draft.project_id,
                            "superseded_by": draft.profile_id,
                        },
                    )
                row = connection.execute(
                    "SELECT * FROM project_profiles WHERE id = ?", (draft.profile_id,)
                ).fetchone()
                assert row is not None
                return _profile_from_row(row)
        except ProjectScanError:
            raise
        except sqlite3.IntegrityError:
            raise ProjectScanError("profile_write_failed") from None

    def get_profile(self, profile_id: str, *, actor: str = "user") -> ScanProfile:
        if not isinstance(profile_id, str) or not _PROFILE_ID_RE.fullmatch(profile_id):
            raise ProjectScanError("profile_not_found")
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM project_profiles WHERE id = ?", (profile_id,)
            ).fetchone()
            if row is None:
                raise ProjectScanError("profile_not_found")
            self._reconcile_current(connection, str(row["project_id"]), actor=actor)
            updated = connection.execute(
                "SELECT * FROM project_profiles WHERE id = ?", (profile_id,)
            ).fetchone()
            assert updated is not None
            reconciled = self._reconcile_profile(connection, updated, actor=actor)
            return _profile_from_row(updated if reconciled is None else reconciled)

    def get_current_profile(self, project_id: str, *, actor: str = "user") -> ScanProfile:
        project_id = validate_project_id(project_id)
        with self._database.session(immediate=True) as connection:
            self._reconcile_current(connection, project_id, actor=actor)
            row = connection.execute(
                """
                SELECT * FROM project_profiles
                WHERE project_id = ? AND is_current = 1
                """,
                (project_id,),
            ).fetchone()
            if row is None:
                raise ProjectScanError("profile_not_current")
            reconciled = self._reconcile_profile(connection, row, actor=actor)
            return _profile_from_row(row if reconciled is None else reconciled)

    def list_profiles(
        self,
        project_id: str,
        *,
        limit: int = 20,
        actor: str = "user",
    ) -> tuple[ScanProfile, ...]:
        project_id = validate_project_id(project_id)
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ProjectScanError("invalid_profile_limit")
        with self._database.session(immediate=True) as connection:
            self._reconcile_current(connection, project_id, actor=actor)
            count = connection.execute(
                "SELECT COUNT(*) FROM project_profiles WHERE project_id = ?",
                (project_id,),
            ).fetchone()[0]
            if count == 0:
                self._root_row(connection, project_id)
            rows = connection.execute(
                """
                SELECT * FROM project_profiles
                WHERE project_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (project_id, limit),
            ).fetchall()
            profiles: list[ScanProfile] = []
            for row in rows:
                reconciled = self._reconcile_profile(connection, row, actor=actor)
                profiles.append(_profile_from_row(row if reconciled is None else reconciled))
            return tuple(profiles)

    def preview_retention(self, project_id: str, cutoff_ms: int) -> RetentionPreview:
        """Report purge eligibility without writing anything."""
        project_id = validate_project_id(project_id)
        cutoff_ms = validate_retention_cutoff(cutoff_ms)
        with self._database.session() as connection:
            self._require_known_project(connection, project_id)
            snapshots, profiles, protected_snapshots, protected_profiles = _retention_candidates(
                connection, project_id, cutoff_ms
            )
            return RetentionPreview(
                project_id=project_id,
                cutoff_ms=cutoff_ms,
                eligible_snapshots=len(snapshots),
                eligible_profiles=len(profiles),
                protected_snapshots=protected_snapshots,
                protected_profiles=protected_profiles,
                oldest_snapshot_completed_ms=(
                    min(int(row["completed_at"]) for row in snapshots) if snapshots else None
                ),
                newest_snapshot_completed_ms=(
                    max(int(row["completed_at"]) for row in snapshots) if snapshots else None
                ),
                oldest_profile_created_ms=(
                    min(int(row["created_at"]) for row in profiles) if profiles else None
                ),
                newest_profile_created_ms=(
                    max(int(row["created_at"]) for row in profiles) if profiles else None
                ),
            )

    def purge_retention(
        self,
        project_id: str,
        cutoff_ms: int,
        *,
        actor: str = "user",
    ) -> RetentionPurgeResult:
        """Tombstone and delete eligible superseded/stale records atomically."""
        project_id = validate_project_id(project_id)
        cutoff_ms = validate_retention_cutoff(cutoff_ms)
        if (
            not isinstance(actor, str)
            or not actor
            or len(actor) > 64
            or any(character in actor for character in "\x00\r\n")
        ):
            raise ProjectScanError("invalid_actor")
        purged_at = _now_ms()
        batch_id = f"ret_{uuid.uuid4().hex}"
        try:
            with self._database.session(immediate=True) as connection:
                self._require_known_project(connection, project_id)
                snapshots, profiles, _protected_snapshots, _protected_profiles = (
                    _retention_candidates(connection, project_id, cutoff_ms)
                )
                for row in profiles:
                    record_id = str(row["id"])
                    connection.execute(
                        """
                        INSERT INTO project_retention_tombstones
                            (id, batch_id, project_id, record_kind, record_id, record_hash,
                             status_at_purge, record_created_at, cutoff_ms, purged_at, actor)
                        VALUES (?, ?, ?, 'profile', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"tmb_{uuid.uuid4().hex}",
                            batch_id,
                            project_id,
                            record_id,
                            str(row["profile_hash"]),
                            str(row["status"]),
                            int(row["created_at"]),
                            cutoff_ms,
                            purged_at,
                            actor,
                        ),
                    )
                    connection.execute("DELETE FROM project_profiles WHERE id = ?", (record_id,))
                for row in snapshots:
                    record_id = str(row["id"])
                    connection.execute(
                        """
                        INSERT INTO project_retention_tombstones
                            (id, batch_id, project_id, record_kind, record_id, record_hash,
                             status_at_purge, record_created_at, cutoff_ms, purged_at, actor)
                        VALUES (?, ?, ?, 'snapshot', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"tmb_{uuid.uuid4().hex}",
                            batch_id,
                            project_id,
                            record_id,
                            str(row["summary_hash"]),
                            str(row["status"]),
                            int(row["completed_at"]),
                            cutoff_ms,
                            purged_at,
                            actor,
                        ),
                    )
                    connection.execute("DELETE FROM project_snapshots WHERE id = ?", (record_id,))
                self._chain.append_in(
                    connection,
                    event_type="project_retention_purged",
                    actor=actor,
                    subject_type="project_retention",
                    subject_id=batch_id,
                    decision="purged",
                    occurred_at_ms=purged_at,
                    payload={
                        "batch_id": batch_id,
                        "cutoff_ms": cutoff_ms,
                        "project_id": project_id,
                        "purged_profiles": len(profiles),
                        "purged_snapshots": len(snapshots),
                    },
                )
                return RetentionPurgeResult(
                    project_id=project_id,
                    cutoff_ms=cutoff_ms,
                    purged_at_ms=purged_at,
                    batch_id=batch_id,
                    purged_snapshots=len(snapshots),
                    purged_profiles=len(profiles),
                )
        except ProjectScanError:
            raise
        except sqlite3.IntegrityError:
            raise ProjectScanError("retention_write_failed") from None

    def _require_known_project(
        self,
        connection: sqlite3.Connection,
        project_id: str,
    ) -> None:
        known = connection.execute(
            """
            SELECT
                EXISTS(SELECT 1 FROM project_roots WHERE project_id = ?)
                + EXISTS(SELECT 1 FROM project_scan_settings WHERE project_id = ?)
                + EXISTS(SELECT 1 FROM project_snapshots WHERE project_id = ?)
                + EXISTS(SELECT 1 FROM project_profiles WHERE project_id = ?)
                + EXISTS(SELECT 1 FROM project_retention_tombstones WHERE project_id = ?)
            """,
            (project_id,) * 5,
        ).fetchone()
        if known is None or int(known[0]) < 1:
            raise ProjectScanError("project_unavailable")

    def _require_available_root(
        self,
        connection: sqlite3.Connection,
        project_id: str,
    ) -> ProjectRootRecord:
        row = self._root_row(connection, project_id)
        record = _root_from_row(row)
        status = root_status(record)
        if status == "unavailable":
            raise ProjectScanError("project_unavailable")
        if status == "replaced":
            raise ProjectScanError("project_root_replaced")
        return record

    def _root_row(
        self,
        connection: sqlite3.Connection,
        project_id: str,
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM project_roots WHERE project_id = ?", (project_id,)
        ).fetchone()
        if row is None:
            raise ProjectScanError("project_unavailable")
        return cast(sqlite3.Row, row)

    def _reconcile_current(
        self,
        connection: sqlite3.Connection,
        project_id: str,
        *,
        actor: str,
    ) -> None:
        row = connection.execute(
            """
            SELECT * FROM project_snapshots
            WHERE project_id = ? AND is_current = 1
            """,
            (project_id,),
        ).fetchone()
        if row is None:
            return
        root_row = connection.execute(
            "SELECT * FROM project_roots WHERE project_id = ?", (project_id,)
        ).fetchone()
        reason: StaleReason | None = None
        if root_row is None:
            reason = "root_removed"
        else:
            record = _root_from_row(root_row)
            status = root_status(record)
            if status == "unavailable":
                reason = "root_unavailable"
            elif status == "replaced" or (
                sha256_hex(record.root_path) != str(row["root_sha256"])
                or record.root_identity != str(row["root_identity"])
            ):
                reason = "root_replaced"
        if reason is not None:
            self._mark_snapshot_stale(connection, row, reason, actor=actor)

    def _mark_current_stale(
        self,
        connection: sqlite3.Connection,
        project_id: str,
        reason: StaleReason,
        *,
        actor: str,
        now_ms: int | None = None,
    ) -> str | None:
        row = connection.execute(
            """
            SELECT * FROM project_snapshots
            WHERE project_id = ? AND is_current = 1
            """,
            (project_id,),
        ).fetchone()
        if row is None:
            return None
        return self._mark_snapshot_stale(connection, row, reason, actor=actor, now_ms=now_ms)

    def _mark_snapshot_stale(
        self,
        connection: sqlite3.Connection,
        row: sqlite3.Row,
        reason: StaleReason,
        *,
        actor: str,
        now_ms: int | None = None,
    ) -> str:
        scan_id = str(row["id"])
        occurred_at = _now_ms() if now_ms is None else now_ms
        connection.execute(
            """
            UPDATE project_snapshots
            SET status = 'stale', is_current = 0, stale_reason = ?, superseded_by = NULL
            WHERE id = ?
            """,
            (reason, scan_id),
        )
        self._chain.append_in(
            connection,
            event_type="project_scan_snapshot_stale",
            actor=actor,
            subject_type="project_scan_snapshot",
            subject_id=scan_id,
            decision="stale",
            occurred_at_ms=occurred_at,
            payload={
                "project_id": str(row["project_id"]),
                "reason": reason,
                "scan_id": scan_id,
            },
        )
        self._mark_profile_stale_for_snapshot(
            connection,
            scan_id,
            cast(ProfileStaleReason, reason),
            actor=actor,
            now_ms=occurred_at,
        )
        return scan_id

    def _mark_profile_stale_for_snapshot(
        self,
        connection: sqlite3.Connection,
        snapshot_id: str,
        reason: ProfileStaleReason,
        *,
        actor: str,
        now_ms: int | None = None,
    ) -> str | None:
        row = connection.execute(
            """
            SELECT * FROM project_profiles
            WHERE snapshot_id = ? AND is_current = 1
            """,
            (snapshot_id,),
        ).fetchone()
        if row is None:
            return None
        return self._mark_profile_stale_row(connection, row, reason, actor=actor, now_ms=now_ms)

    def _mark_profile_stale_row(
        self,
        connection: sqlite3.Connection,
        row: sqlite3.Row,
        reason: ProfileStaleReason,
        *,
        actor: str,
        now_ms: int | None = None,
    ) -> str:
        profile_id = str(row["id"])
        occurred_at = _now_ms() if now_ms is None else now_ms
        connection.execute(
            """
            UPDATE project_profiles
            SET status = 'stale', is_current = 0, stale_reason = ?, superseded_by = NULL
            WHERE id = ?
            """,
            (reason, profile_id),
        )
        self._chain.append_in(
            connection,
            event_type="project_profile_stale",
            actor=actor,
            subject_type="project_profile",
            subject_id=profile_id,
            decision="stale",
            occurred_at_ms=occurred_at,
            payload={
                "project_id": str(row["project_id"]),
                "reason": reason,
                "profile_id": profile_id,
                "snapshot_id": str(row["snapshot_id"]),
            },
        )
        return profile_id

    def _reconcile_profile(
        self,
        connection: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        actor: str,
    ) -> sqlite3.Row | None:
        if str(row["status"]) != "current":
            return None
        project_id = str(row["project_id"])
        source = connection.execute(
            "SELECT * FROM project_snapshots WHERE id = ?", (str(row["snapshot_id"]),)
        ).fetchone()
        reason: ProfileStaleReason | None = None
        if source is None:
            reason = "snapshot_stale"
        elif str(source["status"]) == "superseded":
            reason = "snapshot_superseded"
        elif str(source["status"]) == "stale":
            raw_reason = source["stale_reason"]
            reason = (
                cast(ProfileStaleReason, raw_reason)
                if raw_reason in _PROFILE_STALE_REASONS
                else "snapshot_stale"
            )
        else:
            root_row = connection.execute(
                "SELECT * FROM project_roots WHERE project_id = ?", (project_id,)
            ).fetchone()
            if root_row is None:
                reason = "root_removed"
            else:
                record = _root_from_row(root_row)
                status = root_status(record)
                if status == "unavailable":
                    reason = "root_unavailable"
                elif status == "replaced" or (
                    sha256_hex(record.root_path) != str(row["root_sha256"])
                    or record.root_identity != str(row["root_identity"])
                ):
                    reason = "root_replaced"
        if reason is None:
            return None
        self._mark_profile_stale_row(connection, row, reason, actor=actor)
        return cast(
            sqlite3.Row,
            connection.execute(
                "SELECT * FROM project_profiles WHERE id = ?", (str(row["id"]),)
            ).fetchone(),
        )


def _retention_candidates(
    connection: sqlite3.Connection,
    project_id: str,
    cutoff_ms: int,
) -> tuple[tuple[sqlite3.Row, ...], tuple[sqlite3.Row, ...], int, int]:
    """Return purge-eligible rows after protecting current/referenced records."""
    snapshots = tuple(
        connection.execute(
            """
            SELECT * FROM project_snapshots
            WHERE project_id = ?
            ORDER BY completed_at, id
            """,
            (project_id,),
        ).fetchall()
    )
    profiles = tuple(
        connection.execute(
            """
            SELECT * FROM project_profiles
            WHERE project_id = ?
            ORDER BY created_at, id
            """,
            (project_id,),
        ).fetchall()
    )
    initial_snapshots = {
        str(row["id"])
        for row in snapshots
        if str(row["status"]) != "current" and int(row["completed_at"]) < cutoff_ms
    }
    initial_profiles = {
        str(row["id"])
        for row in profiles
        if str(row["status"]) != "current" and int(row["created_at"]) < cutoff_ms
    }
    retained_snapshots = [row for row in snapshots if str(row["id"]) not in initial_snapshots]
    retained_profiles = [row for row in profiles if str(row["id"]) not in initial_profiles]
    protected_snapshot_ids = {str(row["snapshot_id"]) for row in retained_profiles} | {
        str(row["superseded_by"]) for row in retained_snapshots if row["superseded_by"] is not None
    }
    protected_profile_ids = {
        str(row["superseded_by"]) for row in retained_profiles if row["superseded_by"] is not None
    }
    eligible_snapshots = tuple(
        row for row in snapshots if str(row["id"]) in initial_snapshots - protected_snapshot_ids
    )
    eligible_profiles = tuple(
        row for row in profiles if str(row["id"]) in initial_profiles - protected_profile_ids
    )
    return (
        eligible_snapshots,
        eligible_profiles,
        len(initial_snapshots & protected_snapshot_ids),
        len(initial_profiles & protected_profile_ids),
    )


def _validate_profile_draft(draft: ProfileDraft) -> None:
    validate_project_id(draft.project_id)
    if not _PROFILE_ID_RE.fullmatch(draft.profile_id) or not _SCAN_ID_RE.fullmatch(
        draft.snapshot_id
    ):
        raise ProjectScanError("invalid_profile_provenance")
    if not is_hash(draft.profile_hash) or draft.profile_id != f"prof_{draft.profile_hash[:32]}":
        raise ProjectScanError("invalid_profile_provenance")
    if (
        not is_hash(draft.root_sha256)
        or not is_hash(draft.root_identity)
        or not is_hash(draft.config_hash)
        or not is_hash(draft.summary_hash)
    ):
        raise ProjectScanError("invalid_profile_provenance")
    for version in (draft.walker_version, draft.detector_version, draft.parser_version):
        if (
            not isinstance(version, str)
            or not version
            or len(version) > 64
            or any(character in version for character in "\x00\r\n")
        ):
            raise ProjectScanError("invalid_profile_provenance")
    if draft.completeness not in {"complete", "partial"} or draft.confidence not in {
        "low",
        "medium",
        "high",
    }:
        raise ProjectScanError("invalid_profile_provenance")
    if (
        isinstance(draft.created_at_ms, bool)
        or not isinstance(draft.created_at_ms, int)
        or draft.created_at_ms < 1
        or not isinstance(draft.truncated, bool)
    ):
        raise ProjectScanError("invalid_profile_provenance")
    if not isinstance(draft.profile, dict):
        raise ProjectScanError("invalid_profile")
    try:
        encoded = canonical_json_bytes(draft.profile)
    except (TypeError, ValueError):
        raise ProjectScanError("invalid_profile") from None
    if len(encoded) > MAX_PROFILE_BYTES:
        raise ProjectScanError("profile_too_large")


def _validate_existing_profile(
    row: sqlite3.Row,
    draft: ProfileDraft,
    profile_json: str,
) -> None:
    expected = {
        "project_id": draft.project_id,
        "snapshot_id": draft.snapshot_id,
        "root_sha256": draft.root_sha256,
        "root_identity": draft.root_identity,
        "config_hash": draft.config_hash,
        "summary_hash": draft.summary_hash,
        "walker_version": draft.walker_version,
        "detector_version": draft.detector_version,
        "parser_version": draft.parser_version,
        "profile_hash": draft.profile_hash,
        "profile_json": profile_json,
        "completeness": draft.completeness,
        "confidence": draft.confidence,
        "truncated": 1 if draft.truncated else 0,
        "limit_reason": draft.limit_reason,
    }
    if any(
        str(row[key]) != str(value) if value is not None else row[key] is not None
        for key, value in expected.items()
    ):
        raise ProjectScanError("profile_conflict")


def _profile_from_row(row: sqlite3.Row) -> ScanProfile:
    try:
        profile = json.loads(str(row["profile_json"]))
    except (TypeError, json.JSONDecodeError):
        raise ProjectScanError("profile_invalid") from None
    if not isinstance(profile, dict):
        raise ProjectScanError("profile_invalid")
    stale_raw = row["stale_reason"]
    stale_reason = (
        cast(ProfileStaleReason, stale_raw) if stale_raw in _PROFILE_STALE_REASONS else None
    )
    if stale_raw is not None and stale_reason is None:
        raise ProjectScanError("profile_invalid")
    return ScanProfile(
        profile_id=str(row["id"]),
        project_id=str(row["project_id"]),
        snapshot_id=str(row["snapshot_id"]),
        root_sha256=str(row["root_sha256"]),
        root_identity=str(row["root_identity"]),
        config_hash=str(row["config_hash"]),
        summary_hash=str(row["summary_hash"]),
        walker_version=str(row["walker_version"]),
        detector_version=str(row["detector_version"]),
        parser_version=str(row["parser_version"]),
        profile_hash=str(row["profile_hash"]),
        profile=cast(dict[str, object], profile),
        status=cast(SnapshotStatus, str(row["status"])),
        is_current=bool(row["is_current"]),
        completeness=cast(ProfileCompleteness, str(row["completeness"])),
        confidence=cast(ProfileConfidence, str(row["confidence"])),
        truncated=bool(row["truncated"]),
        limit_reason=str(row["limit_reason"]) if row["limit_reason"] is not None else None,
        stale_reason=stale_reason,
        superseded_by=str(row["superseded_by"]) if row["superseded_by"] is not None else None,
        created_at_ms=int(row["created_at"]),
    )


def _validate_draft(draft: SnapshotDraft) -> None:
    validate_project_id(draft.project_id)
    if not is_hash(draft.root_sha256) or not is_hash(draft.root_identity):
        raise ProjectScanError("invalid_snapshot_provenance")
    if not is_hash(draft.config_hash):
        raise ProjectScanError("invalid_snapshot_provenance")
    for version in (draft.walker_version, draft.detector_version, draft.parser_version):
        if (
            not isinstance(version, str)
            or not version
            or len(version) > 64
            or any(character in version for character in "\x00\r\n")
        ):
            raise ProjectScanError("invalid_snapshot_provenance")
    if (
        isinstance(draft.created_at_ms, bool)
        or isinstance(draft.completed_at_ms, bool)
        or not isinstance(draft.created_at_ms, int)
        or not isinstance(draft.completed_at_ms, int)
        or draft.created_at_ms < 1
        or draft.completed_at_ms < draft.created_at_ms
    ):
        raise ProjectScanError("invalid_snapshot_provenance")
    if not isinstance(draft.summary, dict):
        raise ProjectScanError("invalid_snapshot_summary")
    if draft.limit_reason is not None and draft.limit_reason not in _ALLOWED_LIMIT_REASONS:
        raise ProjectScanError("invalid_snapshot_provenance")
    try:
        canonical_json_bytes(draft.summary)
    except (TypeError, ValueError):
        raise ProjectScanError("invalid_snapshot_summary") from None


def _root_from_row(row: sqlite3.Row) -> ProjectRootRecord:
    return ProjectRootRecord(
        project_id=str(row["project_id"]),
        root_path=str(row["root_path"]),
        root_identity=str(row["root_identity"]),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
    )


def _settings_from_row(row: sqlite3.Row) -> ProjectScanSettings:
    return ProjectScanSettings(
        project_id=str(row["project_id"]),
        labels=_string_tuple(row["labels_json"], "settings_invalid"),
        exclusions=_string_tuple(row["exclusions_json"], "settings_invalid"),
        version=int(row["version"]),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
    )


def _snapshot_from_row(row: sqlite3.Row) -> ScanSnapshot:
    try:
        summary = json.loads(str(row["summary_json"]))
    except (TypeError, json.JSONDecodeError):
        raise ProjectScanError("snapshot_invalid") from None
    if not isinstance(summary, dict):
        raise ProjectScanError("snapshot_invalid")
    stale_raw = row["stale_reason"]
    stale_reason = cast(StaleReason, stale_raw) if stale_raw in STALE_REASONS else None
    if stale_raw is not None and stale_reason is None:
        raise ProjectScanError("snapshot_invalid")
    return ScanSnapshot(
        scan_id=str(row["id"]),
        project_id=str(row["project_id"]),
        root_sha256=str(row["root_sha256"]),
        root_identity=str(row["root_identity"]),
        status=cast(SnapshotStatus, str(row["status"])),
        is_current=bool(row["is_current"]),
        created_at_ms=int(row["created_at"]),
        completed_at_ms=int(row["completed_at"]),
        walker_version=str(row["walker_version"]),
        detector_version=str(row["detector_version"]),
        parser_version=str(row["parser_version"]),
        config_hash=str(row["config_hash"]),
        summary=cast(dict[str, object], summary),
        summary_hash=str(row["summary_hash"]),
        truncated=bool(row["truncated"]),
        limit_reason=str(row["limit_reason"]) if row["limit_reason"] is not None else None,
        stale_reason=stale_reason,
        superseded_by=str(row["superseded_by"]) if row["superseded_by"] is not None else None,
    )


def _string_tuple(value: object, code: str) -> tuple[str, ...]:
    try:
        parsed = json.loads(str(value))
    except (TypeError, json.JSONDecodeError):
        raise ProjectScanError(code) from None
    if not isinstance(parsed, list) or any(not isinstance(item, str) for item in parsed):
        raise ProjectScanError(code)
    return tuple(cast(list[str], parsed))


def _now_ms() -> int:
    return int(time.time() * 1000)
