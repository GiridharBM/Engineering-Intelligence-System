# SPDX-License-Identifier: Apache-2.0

"""Durable M3 incident knowledge with chained, content-free audit events."""

from __future__ import annotations

import math
import re
import sqlite3
import time
import uuid
from typing import cast

from eis.core.incidents import (
    INCIDENT_NORM_VERSION,
    INCIDENT_SIGNATURE_VERSION,
    SEARCH_TIMEOUT_SECONDS,
    IncidentDraft,
    IncidentError,
    IncidentRecord,
    IncidentSearchHit,
    IncidentState,
    VerificationDraft,
    VerificationMethod,
    VerificationRecord,
    compute_signature,
    validate_evidence_hash,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_INCIDENT_ID_RE = re.compile(r"^inc_[0-9a-f]{32}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class IncidentStore:
    """Incident records and verifications with chained audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()
        self._chain = AuditChainStore(database)

    @property
    def database(self) -> SqliteDatabase:
        return self._database

    def add_incident(self, draft: IncidentDraft, *, actor: str = "user") -> IncidentRecord:
        """Persist one captured incident and its content-free audit event."""
        _validate_actor(actor)
        _validate_actor(draft.creator)
        _validate_draft(draft)
        incident_id = f"inc_{uuid.uuid4().hex}"
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                if draft.project_id is not None:
                    known = connection.execute(
                        "SELECT 1 FROM project_roots WHERE project_id = ?",
                        (draft.project_id,),
                    ).fetchone()
                    if known is None:
                        raise IncidentError("project_not_found")
                connection.execute(
                    """
                    INSERT INTO incidents
                        (id, project_id, title_norm, symptom_norm, error_norm,
                         root_cause_norm, solution_norm, error_code, signature_hash,
                         signature_version, norm_version, state, creator,
                         created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hypothesised', ?, ?, ?)
                    """,
                    (
                        incident_id,
                        draft.project_id,
                        draft.title_norm,
                        draft.symptom_norm,
                        draft.error_norm,
                        draft.root_cause_norm,
                        draft.solution_norm,
                        draft.error_code,
                        draft.signature_hash,
                        draft.signature_version,
                        draft.norm_version,
                        draft.creator,
                        now,
                        now,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="knowledge_incident_created",
                    actor=actor,
                    subject_type="incident",
                    subject_id=incident_id,
                    decision="captured",
                    occurred_at_ms=now,
                    payload={
                        "error_code_present": draft.error_code is not None,
                        "has_error": draft.error_norm is not None,
                        "has_root_cause": draft.root_cause_norm is not None,
                        "has_solution": draft.solution_norm is not None,
                        "incident_id": incident_id,
                        "norm_version": draft.norm_version,
                        "project_id": draft.project_id,
                        "signature_version": draft.signature_version,
                        "symptom_chars": len(draft.symptom_norm),
                        "title_chars": len(draft.title_norm),
                    },
                )
                row = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
                assert row is not None
                return _incident_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("incident_write_failed") from None

    def record_verification(
        self, draft: VerificationDraft, *, actor: str = "user"
    ) -> IncidentRecord:
        """Append verification evidence and mark the incident verified."""
        _validate_actor(actor)
        _validate_actor(draft.verifier)
        if not _INCIDENT_ID_RE.fullmatch(draft.incident_id):
            raise IncidentError("incident_not_found")
        if draft.method not in {"manual_review", "test_run", "execution"}:
            raise IncidentError("invalid_verification_method")
        evidence_hash = validate_evidence_hash(draft.evidence_hash, draft.method)
        verification_id = f"ver_{uuid.uuid4().hex}"
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                row = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (draft.incident_id,)
                ).fetchone()
                if row is None:
                    raise IncidentError("incident_not_found")
                connection.execute(
                    """
                    INSERT INTO incident_verifications
                        (id, incident_id, method, evidence_hash, verifier, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        verification_id,
                        draft.incident_id,
                        draft.method,
                        evidence_hash,
                        draft.verifier,
                        now,
                    ),
                )
                connection.execute(
                    """
                    UPDATE incidents SET state = 'verified', updated_at = ?
                    WHERE id = ?
                    """,
                    (now, draft.incident_id),
                )
                self._chain.append_in(
                    connection,
                    event_type="knowledge_incident_verified",
                    actor=actor,
                    subject_type="incident",
                    subject_id=draft.incident_id,
                    decision="verified",
                    occurred_at_ms=now,
                    payload={
                        "evidence_present": evidence_hash is not None,
                        "incident_id": draft.incident_id,
                        "method": draft.method,
                        "verification_id": verification_id,
                    },
                )
                updated = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (draft.incident_id,)
                ).fetchone()
                assert updated is not None
                return _incident_from_row(updated)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("verification_write_failed") from None

    def get_incident(self, incident_id: str) -> IncidentRecord:
        if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
            raise IncidentError("incident_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        if row is None:
            raise IncidentError("incident_not_found")
        return _incident_from_row(row)

    def list_incidents(
        self, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[IncidentRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            if project_id is None:
                rows = connection.execute(
                    """
                    SELECT * FROM incidents
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM incidents WHERE project_id = ?
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (project_id, limit),
                ).fetchall()
        return tuple(_incident_from_row(row) for row in rows)

    def list_verifications(self, incident_id: str) -> tuple[VerificationRecord, ...]:
        if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
            raise IncidentError("incident_not_found")
        with self._database.session() as connection:
            exists = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if exists is None:
                raise IncidentError("incident_not_found")
            rows = connection.execute(
                """
                SELECT * FROM incident_verifications WHERE incident_id = ?
                ORDER BY created_at, rowid
                """,
                (incident_id,),
            ).fetchall()
        return tuple(_verification_from_row(row) for row in rows)

    def search_incidents(
        self, fts_query: str, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[IncidentSearchHit, ...]:
        """Bounded FTS5 search over local incident text; never audits the query."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        deadline = time.monotonic() + SEARCH_TIMEOUT_SECONDS

        def progress() -> int:
            return 1 if time.monotonic() > deadline else 0

        try:
            with self._database.session() as connection:
                connection.set_progress_handler(progress, 1000)
                if project_id is None:
                    rows = connection.execute(
                        """
                        SELECT i.*, f.rank AS search_rank
                        FROM incidents i
                        JOIN incidents_fts f ON f.rowid = i.rowid
                        WHERE incidents_fts MATCH ?
                        ORDER BY f.rank, i.created_at DESC, i.id DESC
                        LIMIT ?
                        """,
                        (fts_query, limit),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        """
                        SELECT i.*, f.rank AS search_rank
                        FROM incidents i
                        JOIN incidents_fts f ON f.rowid = i.rowid
                        WHERE incidents_fts MATCH ? AND i.project_id = ?
                        ORDER BY f.rank, i.created_at DESC, i.id DESC
                        LIMIT ?
                        """,
                        (fts_query, project_id, limit),
                    ).fetchall()
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc):
                raise IncidentError("search_timeout") from None
            raise IncidentError("incident_index_unavailable") from None
        except sqlite3.DatabaseError:
            raise IncidentError("incident_index_unavailable") from None
        hits: list[IncidentSearchHit] = []
        for row in rows:
            rank = float(row["search_rank"])
            if not math.isfinite(rank):
                rank = 0.0
            hits.append(IncidentSearchHit(record=_incident_from_row(row), rank=rank))
        return tuple(hits)

    def verify_index(self) -> bool:
        """Run the FTS5 integrity check; False when missing/corrupt/unavailable."""
        try:
            with self._database.session() as connection:
                connection.execute(
                    "INSERT INTO incidents_fts(incidents_fts) VALUES('integrity-check')"
                )
        except sqlite3.DatabaseError:
            return False
        return True


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise IncidentError("invalid_actor")


def _validate_draft(draft: IncidentDraft) -> None:
    if draft.signature_version != INCIDENT_SIGNATURE_VERSION:
        raise IncidentError("incident_signature_unsupported")
    if draft.norm_version != INCIDENT_NORM_VERSION:
        raise IncidentError("incident_signature_unsupported")
    if not _HASH_RE.fullmatch(draft.signature_hash):
        raise IncidentError("invalid_signature")
    expected = compute_signature(
        title_norm=draft.title_norm,
        symptom_norm=draft.symptom_norm,
        error_norm=draft.error_norm,
        error_code=draft.error_code,
    )
    if expected != draft.signature_hash:
        raise IncidentError("invalid_signature")
    if not draft.title_norm or not draft.symptom_norm:
        raise IncidentError("invalid_incident_text")


def _incident_from_row(row: sqlite3.Row) -> IncidentRecord:
    return IncidentRecord(
        incident_id=str(row["id"]),
        project_id=str(row["project_id"]) if row["project_id"] is not None else None,
        title_norm=str(row["title_norm"]),
        symptom_norm=str(row["symptom_norm"]),
        error_norm=str(row["error_norm"]) if row["error_norm"] is not None else None,
        root_cause_norm=(
            str(row["root_cause_norm"]) if row["root_cause_norm"] is not None else None
        ),
        solution_norm=(str(row["solution_norm"]) if row["solution_norm"] is not None else None),
        error_code=str(row["error_code"]) if row["error_code"] is not None else None,
        signature_hash=str(row["signature_hash"]),
        signature_version=str(row["signature_version"]),
        norm_version=str(row["norm_version"]),
        state=cast(IncidentState, str(row["state"])),
        creator=str(row["creator"]),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
    )


def _verification_from_row(row: sqlite3.Row) -> VerificationRecord:
    return VerificationRecord(
        verification_id=str(row["id"]),
        incident_id=str(row["incident_id"]),
        method=cast(VerificationMethod, str(row["method"])),
        evidence_hash=(str(row["evidence_hash"]) if row["evidence_hash"] is not None else None),
        verifier=str(row["verifier"]),
        created_at_ms=int(row["created_at"]),
    )


def _now_ms() -> int:
    return int(time.time() * 1000)
