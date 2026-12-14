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
    MAX_SNAPSHOT_SUMMARY_BYTES,
    STALE_REASONS,
    ProjectScanError,
    ProjectScanSettings,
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
        return scan_id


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
