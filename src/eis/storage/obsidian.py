# SPDX-License-Identifier: Apache-2.0

"""Durable Obsidian projection metadata with chained, content-free audit events."""

from __future__ import annotations

import re
import sqlite3
import time
import uuid
from typing import Literal, cast

from eis.core.incidents import IncidentError
from eis.core.obsidian import (
    EntityKind,
    ProjectionDraft,
    ProjectionRecord,
    validate_projection_draft,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_FILENAME_RE = re.compile(r"^(incident|assessment)-[0-9a-f]{32}\.md$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class ObsidianProjectionStore:
    """Projection rows: identity immutable, hash/status lifecycle only."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()
        self._chain = AuditChainStore(database)

    def get_projection(
        self, entity_kind: str, entity_id: str, vault_fingerprint: str
    ) -> ProjectionRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT * FROM obsidian_projections
                WHERE entity_kind = ? AND entity_id = ? AND vault_fingerprint = ?
                """,
                (entity_kind, entity_id, vault_fingerprint),
            ).fetchone()
        return _projection_from_row(row) if row is not None else None

    def record_projection(self, draft: ProjectionDraft, *, actor: str = "user") -> ProjectionRecord:
        """Insert or lifecycle-update one projection row atomically with audit."""
        _validate_actor(actor)
        validate_projection_draft(draft)
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    """
                    SELECT * FROM obsidian_projections
                    WHERE entity_kind = ? AND entity_id = ? AND vault_fingerprint = ?
                    """,
                    (draft.entity_kind, draft.entity_id, draft.vault_fingerprint),
                ).fetchone()
                if existing is not None:
                    if (
                        str(existing["filename"]) == draft.filename
                        and str(existing["content_hash"]) == draft.content_hash
                        and str(existing["status"]) == draft.status
                    ):
                        return _projection_from_row(existing)
                    connection.execute(
                        """
                        UPDATE obsidian_projections
                        SET content_hash = ?, status = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (draft.content_hash, draft.status, now, str(existing["id"])),
                    )
                    projection_id = str(existing["id"])
                    action = "updated" if draft.status == "active" else "archived"
                else:
                    projection_id = f"prj_{uuid.uuid4().hex}"
                    connection.execute(
                        """
                        INSERT INTO obsidian_projections
                            (id, entity_kind, entity_id, vault_fingerprint, filename,
                             content_hash, status, projection_version, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            projection_id,
                            draft.entity_kind,
                            draft.entity_id,
                            draft.vault_fingerprint,
                            draft.filename,
                            draft.content_hash,
                            draft.status,
                            draft.projection_version,
                            now,
                            now,
                        ),
                    )
                    action = "created" if draft.status == "active" else "archived"
                self._chain.append_in(
                    connection,
                    event_type="knowledge_obsidian_projected",
                    actor=actor,
                    subject_type="obsidian_projection",
                    subject_id=projection_id,
                    decision=action,
                    occurred_at_ms=now,
                    payload={
                        "action": action,
                        "content_hash": draft.content_hash,
                        "entity_id": draft.entity_id,
                        "entity_kind": draft.entity_kind,
                        "filename": draft.filename,
                        "projection_id": projection_id,
                        "projection_version": draft.projection_version,
                        "vault_fingerprint": draft.vault_fingerprint,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM obsidian_projections WHERE id = ?", (projection_id,)
                ).fetchone()
                assert row is not None
                return _projection_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("projection_write_failed") from None

    def list_projections(
        self, *, vault_fingerprint: str | None = None, limit: int = 100
    ) -> tuple[ProjectionRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            if vault_fingerprint is None:
                rows = connection.execute(
                    """
                    SELECT * FROM obsidian_projections
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM obsidian_projections WHERE vault_fingerprint = ?
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (vault_fingerprint, limit),
                ).fetchall()
        return tuple(_projection_from_row(row) for row in rows)


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise IncidentError("invalid_actor")


def _projection_from_row(row: sqlite3.Row) -> ProjectionRecord:
    return ProjectionRecord(
        projection_id=str(row["id"]),
        entity_kind=cast(EntityKind, str(row["entity_kind"])),
        entity_id=str(row["entity_id"]),
        vault_fingerprint=str(row["vault_fingerprint"]),
        filename=str(row["filename"]),
        content_hash=str(row["content_hash"]),
        status=cast(Literal["active", "archived"], str(row["status"])),
        projection_version=str(row["projection_version"]),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
    )


def _now_ms() -> int:
    return int(time.time() * 1000)
