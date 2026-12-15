# SPDX-License-Identifier: Apache-2.0

"""Durable M3 incident knowledge with chained, content-free audit events."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
import uuid
from typing import cast

from eis.core.ecs import (
    ApplicabilityLevel,
    EvidenceKind,
    IncidentScoreDraft,
    IncidentScoreRecord,
    VerificationBasis,
    validate_score_draft,
)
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
from eis.core.reuse import (
    DimensionOutcome,
    ReuseAssessmentDraft,
    ReuseAssessmentRecord,
    Verdict,
    validate_assessment_draft,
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

    def find_by_signature(
        self, signature_hash: str, *, limit: int = 20
    ) -> tuple[IncidentRecord, ...]:
        if not _HASH_RE.fullmatch(signature_hash):
            raise IncidentError("invalid_signature_hash")
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM incidents WHERE signature_hash = ?
                ORDER BY created_at DESC, id DESC LIMIT ?
                """,
                (signature_hash, limit),
            ).fetchall()
        return tuple(_incident_from_row(row) for row in rows)

    def find_by_error_code(self, error_code: str, *, limit: int = 20) -> tuple[IncidentRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM incidents WHERE error_code = ?
                ORDER BY created_at DESC, id DESC LIMIT ?
                """,
                (error_code, limit),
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

    def record_score(
        self, draft: IncidentScoreDraft, *, actor: str = "user"
    ) -> IncidentScoreRecord:
        """Append one ECS score row idempotently; audit event is atomic."""
        _validate_actor(actor)
        validate_score_draft(draft)
        source_facts = {
            "has_manual_review": draft.has_manual_review,
            "has_run_evidence": draft.has_run_evidence,
            "observed_error": draft.observed_error,
            "state_at_scoring": draft.state_at_scoring,
            "verification_count": draft.verification_count,
        }
        facts_json = canonical_facts_json(source_facts)
        score_id = f"ecs_{uuid.uuid4().hex}"
        try:
            with self._database.session(immediate=True) as connection:
                incident = connection.execute(
                    "SELECT 1 FROM incidents WHERE id = ?", (draft.incident_id,)
                ).fetchone()
                if incident is None:
                    raise IncidentError("incident_not_found")
                existing = connection.execute(
                    """
                    SELECT * FROM incident_scores
                    WHERE incident_id = ? AND facts_hash = ?
                    """,
                    (draft.incident_id, draft.facts_hash),
                ).fetchone()
                if existing is not None:
                    return _score_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO incident_scores
                        (id, incident_id, ecs, v, e, a, r, formula_version, applicability,
                         evidence_kind, verification_basis, state_at_scoring, age_days,
                         target_context_hash, facts_hash, source_facts_json,
                         calculated_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        score_id,
                        draft.incident_id,
                        draft.ecs,
                        draft.v,
                        draft.e,
                        draft.a,
                        draft.r,
                        draft.formula_version,
                        draft.applicability,
                        draft.evidence_kind,
                        draft.verification_basis,
                        draft.state_at_scoring,
                        draft.age_days,
                        draft.target_context_hash,
                        draft.facts_hash,
                        facts_json,
                        draft.calculated_at_ms,
                        draft.calculated_at_ms,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="knowledge_incident_scored",
                    actor=actor,
                    subject_type="incident",
                    subject_id=draft.incident_id,
                    decision="scored",
                    occurred_at_ms=draft.calculated_at_ms,
                    payload={
                        "applicability": draft.applicability,
                        "ecs": draft.ecs,
                        "evidence_kind": draft.evidence_kind,
                        "formula_version": draft.formula_version,
                        "incident_id": draft.incident_id,
                        "score_id": score_id,
                        "target_context_hash": draft.target_context_hash,
                        "verification_basis": draft.verification_basis,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM incident_scores WHERE id = ?", (score_id,)
                ).fetchone()
                assert row is not None
                return _score_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("score_write_failed") from None

    def list_scores(self, incident_id: str, *, limit: int = 20) -> tuple[IncidentScoreRecord, ...]:
        if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
            raise IncidentError("incident_not_found")
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            exists = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if exists is None:
                raise IncidentError("incident_not_found")
            rows = connection.execute(
                """
                SELECT * FROM incident_scores WHERE incident_id = ?
                ORDER BY calculated_at DESC, rowid DESC LIMIT ?
                """,
                (incident_id, limit),
            ).fetchall()
        return tuple(_score_from_row(row) for row in rows)

    def record_assessment(
        self, draft: ReuseAssessmentDraft, *, actor: str = "user"
    ) -> ReuseAssessmentRecord:
        """Append one immutable reuse assessment idempotently; audit atomic."""
        _validate_actor(actor)
        validate_assessment_draft(draft)
        dimensions_json = canonical_facts_json(
            {
                "dimensions": [
                    {
                        "dimension": item.dimension,
                        "outcome": item.outcome,
                        "source_value": item.source_value,
                        "target_value": item.target_value,
                    }
                    for item in draft.dimensions
                ]
            }
        )
        differences_json = canonical_facts_json({"differences": list(draft.differences)})
        if len(dimensions_json) > 16384 or len(differences_json) > 16384:
            raise IncidentError("invalid_assessment")
        assessment_id = f"rea_{uuid.uuid4().hex}"
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                incident = connection.execute(
                    "SELECT 1 FROM incidents WHERE id = ?", (draft.incident_id,)
                ).fetchone()
                if incident is None:
                    raise IncidentError("incident_not_found")
                existing = connection.execute(
                    """
                    SELECT * FROM reuse_assessments
                    WHERE incident_id = ? AND facts_hash = ?
                    """,
                    (draft.incident_id, draft.facts_hash),
                ).fetchone()
                if existing is not None:
                    return _assessment_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO reuse_assessments
                        (id, incident_id, source_project_id, target_project_id,
                         source_profile_id, target_profile_id, source_context_hash,
                         target_context_hash, verdict, comparable_count, difference_count,
                         dimensions_json, differences_json, solution_hash,
                         source_incident_state, assessment_version, facts_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        assessment_id,
                        draft.incident_id,
                        draft.source_project_id,
                        draft.target_project_id,
                        draft.source_profile_id,
                        draft.target_profile_id,
                        draft.source_context_hash,
                        draft.target_context_hash,
                        draft.verdict,
                        draft.comparable_count,
                        draft.difference_count,
                        dimensions_json,
                        differences_json,
                        draft.solution_hash,
                        draft.source_incident_state,
                        draft.assessment_version,
                        draft.facts_hash,
                        now,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="knowledge_reuse_assessed",
                    actor=actor,
                    subject_type="incident",
                    subject_id=draft.incident_id,
                    decision=draft.verdict,
                    occurred_at_ms=now,
                    payload={
                        "assessment_id": assessment_id,
                        "assessment_version": draft.assessment_version,
                        "comparable_count": draft.comparable_count,
                        "difference_count": draft.difference_count,
                        "incident_id": draft.incident_id,
                        "source_profile_id": draft.source_profile_id,
                        "target_profile_id": draft.target_profile_id,
                        "verdict": draft.verdict,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM reuse_assessments WHERE id = ?", (assessment_id,)
                ).fetchone()
                assert row is not None
                return _assessment_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("assessment_write_failed") from None

    def get_assessment(self, assessment_id: str) -> ReuseAssessmentRecord:
        if not isinstance(assessment_id, str) or not re.fullmatch(
            r"rea_[0-9a-f]{32}", assessment_id
        ):
            raise IncidentError("assessment_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM reuse_assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        if row is None:
            raise IncidentError("assessment_not_found")
        return _assessment_from_row(row)

    def list_assessments(
        self, incident_id: str, *, limit: int = 20
    ) -> tuple[ReuseAssessmentRecord, ...]:
        if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
            raise IncidentError("incident_not_found")
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            exists = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if exists is None:
                raise IncidentError("incident_not_found")
            rows = connection.execute(
                """
                SELECT * FROM reuse_assessments WHERE incident_id = ?
                ORDER BY created_at DESC, rowid DESC LIMIT ?
                """,
                (incident_id, limit),
            ).fetchall()
        return tuple(_assessment_from_row(row) for row in rows)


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


def canonical_facts_json(source_facts: dict[str, object]) -> str:
    return json.dumps(source_facts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _score_from_row(row: sqlite3.Row) -> IncidentScoreRecord:
    try:
        source_facts = json.loads(str(row["source_facts_json"]))
    except (TypeError, json.JSONDecodeError):
        raise IncidentError("score_invalid") from None
    if not isinstance(source_facts, dict):
        raise IncidentError("score_invalid")
    return IncidentScoreRecord(
        score_id=str(row["id"]),
        incident_id=str(row["incident_id"]),
        ecs=float(row["ecs"]),
        v=float(row["v"]),
        e=float(row["e"]),
        a=float(row["a"]),
        r=float(row["r"]),
        formula_version=str(row["formula_version"]),
        applicability=cast(ApplicabilityLevel, str(row["applicability"])),
        evidence_kind=cast(EvidenceKind, str(row["evidence_kind"])),
        verification_basis=cast(VerificationBasis, str(row["verification_basis"])),
        state_at_scoring=str(row["state_at_scoring"]),
        age_days=float(row["age_days"]),
        target_context_hash=str(row["target_context_hash"]),
        facts_hash=str(row["facts_hash"]),
        source_facts={str(k): v for k, v in source_facts.items()},
        calculated_at_ms=int(row["calculated_at"]),
        created_at_ms=int(row["created_at"]),
    )


def _assessment_from_row(row: sqlite3.Row) -> ReuseAssessmentRecord:
    from eis.core.reuse import DimensionResult

    try:
        dimensions_raw = json.loads(str(row["dimensions_json"]))
        differences_raw = json.loads(str(row["differences_json"]))
    except (TypeError, json.JSONDecodeError):
        raise IncidentError("assessment_invalid") from None
    dimension_entries = (
        dimensions_raw.get("dimensions") if isinstance(dimensions_raw, dict) else None
    )
    difference_entries = (
        differences_raw.get("differences") if isinstance(differences_raw, dict) else None
    )
    if not isinstance(dimension_entries, list) or not isinstance(difference_entries, list):
        raise IncidentError("assessment_invalid")
    dimensions = []
    for entry in dimension_entries:
        if not isinstance(entry, dict):
            raise IncidentError("assessment_invalid")
        dimensions.append(
            DimensionResult(
                dimension=str(entry["dimension"]),
                outcome=cast(DimensionOutcome, str(entry["outcome"])),
                source_value=entry["source_value"]
                if isinstance(entry["source_value"], str) or entry["source_value"] is None
                else None,
                target_value=entry["target_value"]
                if isinstance(entry["target_value"], str) or entry["target_value"] is None
                else None,
            )
        )
    differences = tuple(
        {str(k): v for k, v in entry.items()}
        for entry in difference_entries
        if isinstance(entry, dict)
    )
    if len(differences) != len(difference_entries):
        raise IncidentError("assessment_invalid")
    return ReuseAssessmentRecord(
        assessment_id=str(row["id"]),
        incident_id=str(row["incident_id"]),
        source_project_id=(
            str(row["source_project_id"]) if row["source_project_id"] is not None else None
        ),
        target_project_id=(
            str(row["target_project_id"]) if row["target_project_id"] is not None else None
        ),
        source_profile_id=(
            str(row["source_profile_id"]) if row["source_profile_id"] is not None else None
        ),
        target_profile_id=(
            str(row["target_profile_id"]) if row["target_profile_id"] is not None else None
        ),
        source_context_hash=str(row["source_context_hash"]),
        target_context_hash=str(row["target_context_hash"]),
        verdict=cast(Verdict, str(row["verdict"])),
        comparable_count=int(row["comparable_count"]),
        difference_count=int(row["difference_count"]),
        dimensions=tuple(dimensions),
        differences=differences,
        solution_hash=str(row["solution_hash"]) if row["solution_hash"] is not None else None,
        source_incident_state=str(row["source_incident_state"]),
        assessment_version=str(row["assessment_version"]),
        facts_hash=str(row["facts_hash"]),
        created_at_ms=int(row["created_at"]),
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
