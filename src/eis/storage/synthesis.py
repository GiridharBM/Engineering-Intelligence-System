# SPDX-License-Identifier: Apache-2.0

"""Append-only primary synthesis lifecycle records with atomic audit (ADR-079)."""

from __future__ import annotations

import re
import sqlite3
import uuid

from eis.core.synthesis import (
    SynthesisFinish,
    SynthesisRecord,
    SynthesisStart,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_SYNTHESIS_RE = re.compile(r"^syn_[0-9a-f]{32}$")
_TASK_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TERMINAL = frozenset({"completed", "failed", "unavailable", "synthesis_unverified"})
_STATUSES = _TERMINAL | {"running"}
_COUNT_FIELDS = (
    (0, 100),
    (0, 1_000),
    (0, 500),
    (0, 1_000),
    (0, 500),
)


def _event_id() -> str:
    return f"sye_{uuid.uuid4().hex}"


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise ValueError("invalid_actor")


def _validate_start(start: SynthesisStart) -> None:
    if not isinstance(start, SynthesisStart):
        raise ValueError("invalid_synthesis")
    if not _SYNTHESIS_RE.fullmatch(start.synthesis_id):
        raise ValueError("invalid_synthesis")
    if not _TASK_RE.fullmatch(start.parent_task_id):
        raise ValueError("invalid_parent_task")
    if not _HASH_RE.fullmatch(start.input_hash):
        raise ValueError("invalid_input")
    counts = (
        start.result_count,
        start.claim_count,
        start.hypothesis_count,
        start.evidence_count,
        start.conflict_count,
    )
    for count, (low, high) in zip(counts, _COUNT_FIELDS, strict=True):
        if isinstance(count, bool) or not isinstance(count, int) or not low <= count <= high:
            raise ValueError("invalid_counts")
    if not isinstance(start.summary_requested, bool):
        raise ValueError("invalid_summary")
    if not 1 <= len(start.policy_decision_id) <= 128:
        raise ValueError("invalid_policy")
    if not 1 <= len(start.policy_version) <= 64:
        raise ValueError("invalid_policy")
    if not _HASH_RE.fullmatch(start.policy_hash):
        raise ValueError("invalid_policy")
    if start.started_at_ms < 1:
        raise ValueError("invalid_time")


def _validate_finish(finish: SynthesisFinish) -> None:
    if not isinstance(finish, SynthesisFinish):
        raise ValueError("invalid_synthesis")
    if not _SYNTHESIS_RE.fullmatch(finish.synthesis_id):
        raise ValueError("invalid_synthesis")
    if finish.status not in _TERMINAL:
        raise ValueError("invalid_status")
    if not _REASON_RE.fullmatch(finish.reason_code):
        raise ValueError("invalid_reason")
    for digest in (finish.output_sha256, finish.summary_sha256):
        if digest is not None and not _HASH_RE.fullmatch(digest):
            raise ValueError("invalid_hash")
    if finish.status == "completed" and finish.output_sha256 is None:
        raise ValueError("missing_output")
    if finish.status != "completed" and finish.output_sha256 is not None:
        raise ValueError("invalid_output")
    if finish.ended_at_ms < 1:
        raise ValueError("invalid_time")


class SqliteSynthesisStore:
    """Persist synthesis start/terminal events atomically with audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def require_audit_intact(self) -> None:
        self._chain.require_intact()

    def record_synthesis_start(
        self, start: SynthesisStart, *, actor: str = "user"
    ) -> SynthesisRecord:
        _validate_start(start)
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM synthesis_events WHERE synthesis_id = ? AND phase = 'started'",
                (start.synthesis_id,),
            ).fetchone()
            if existing is not None:
                return self._record_from_rows(existing, None)
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO synthesis_events
                    (id, synthesis_id, phase, parent_task_id, input_hash, result_count,
                     claim_count, hypothesis_count, evidence_count, conflict_count,
                     summary_requested, summary_sha256, output_sha256, status, reason_code,
                     policy_decision_id, policy_version, policy_hash, actor,
                     started_at, ended_at, duration_ms)
                VALUES (?, ?, 'started', ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'running', NULL,
                        ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    event_id,
                    start.synthesis_id,
                    start.parent_task_id,
                    start.input_hash,
                    start.result_count,
                    start.claim_count,
                    start.hypothesis_count,
                    start.evidence_count,
                    start.conflict_count,
                    1 if start.summary_requested else 0,
                    start.policy_decision_id,
                    start.policy_version,
                    start.policy_hash,
                    actor,
                    start.started_at_ms,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="synthesis_started",
                actor=actor,
                subject_type="synthesis",
                subject_id=start.synthesis_id,
                decision="started",
                occurred_at_ms=start.started_at_ms,
                payload={
                    "synthesis_id": start.synthesis_id,
                    "parent_task_id": start.parent_task_id,
                    "input_hash": start.input_hash,
                    "result_count": start.result_count,
                    "summary_requested": start.summary_requested,
                    "policy_version": start.policy_version,
                    "policy_hash": start.policy_hash,
                },
            )
            row = connection.execute(
                "SELECT * FROM synthesis_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return self._record_from_rows(row, None)

    def record_synthesis_terminal(
        self, finish: SynthesisFinish, *, actor: str = "user"
    ) -> SynthesisRecord:
        _validate_finish(finish)
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            start = connection.execute(
                "SELECT * FROM synthesis_events WHERE synthesis_id = ? AND phase = 'started'",
                (finish.synthesis_id,),
            ).fetchone()
            if start is None:
                raise ValueError("synthesis_not_found")
            terminal = connection.execute(
                "SELECT * FROM synthesis_events WHERE synthesis_id = ? AND phase = 'terminated'",
                (finish.synthesis_id,),
            ).fetchone()
            if terminal is not None:
                return self._record_from_rows(start, terminal)
            if finish.ended_at_ms < int(start["started_at"]):
                raise ValueError("invalid_time")
            if (
                int(start["summary_requested"]) == 1
                and finish.status == "completed"
                and finish.summary_sha256 is None
            ):
                raise ValueError("missing_summary")
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO synthesis_events
                    (id, synthesis_id, phase, parent_task_id, input_hash, result_count,
                     claim_count, hypothesis_count, evidence_count, conflict_count,
                     summary_requested, summary_sha256, output_sha256, status, reason_code,
                     policy_decision_id, policy_version, policy_hash, actor,
                     started_at, ended_at, duration_ms)
                VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    finish.synthesis_id,
                    start["parent_task_id"],
                    start["input_hash"],
                    start["result_count"],
                    start["claim_count"],
                    start["hypothesis_count"],
                    start["evidence_count"],
                    start["conflict_count"],
                    start["summary_requested"],
                    finish.summary_sha256,
                    finish.output_sha256,
                    finish.status,
                    finish.reason_code,
                    start["policy_decision_id"],
                    start["policy_version"],
                    start["policy_hash"],
                    actor,
                    start["started_at"],
                    finish.ended_at_ms,
                    finish.ended_at_ms - int(start["started_at"]),
                ),
            )
            self._chain.append_in(
                connection,
                event_type="synthesis_terminated",
                actor=actor,
                subject_type="synthesis",
                subject_id=finish.synthesis_id,
                decision=finish.status,
                occurred_at_ms=finish.ended_at_ms,
                payload={
                    "synthesis_id": finish.synthesis_id,
                    "parent_task_id": str(start["parent_task_id"]),
                    "status": finish.status,
                    "reason_code": finish.reason_code,
                    "output_sha256": finish.output_sha256,
                    "summary_sha256": finish.summary_sha256,
                },
            )
            row = connection.execute(
                "SELECT * FROM synthesis_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return self._record_from_rows(start, row)

    def get_synthesis(self, synthesis_id: str) -> SynthesisRecord:
        if not isinstance(synthesis_id, str) or not _SYNTHESIS_RE.fullmatch(synthesis_id):
            raise ValueError("synthesis_not_found")
        with self._database.session() as connection:
            start = connection.execute(
                "SELECT * FROM synthesis_events WHERE synthesis_id = ? AND phase = 'started'",
                (synthesis_id,),
            ).fetchone()
            if start is None:
                raise ValueError("synthesis_not_found")
            terminal = connection.execute(
                "SELECT * FROM synthesis_events WHERE synthesis_id = ? AND phase = 'terminated'",
                (synthesis_id,),
            ).fetchone()
        return self._record_from_rows(start, terminal)

    def list_syntheses(
        self, *, parent_task_id: str | None = None, limit: int = 100
    ) -> tuple[SynthesisRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        if parent_task_id is not None and not _TASK_RE.fullmatch(parent_task_id):
            raise ValueError("invalid_parent_task")
        query = """
            SELECT s.*, t.status AS terminal_status, t.reason_code AS terminal_reason,
                   t.summary_sha256 AS terminal_summary_sha256,
                   t.output_sha256 AS terminal_output_sha256,
                   t.ended_at AS terminal_ended_at, t.duration_ms AS terminal_duration_ms
            FROM synthesis_events s
            LEFT JOIN synthesis_events t
              ON t.synthesis_id = s.synthesis_id AND t.phase = 'terminated'
            WHERE s.phase = 'started'
        """
        params: tuple[object, ...] = ()
        if parent_task_id is not None:
            query += " AND s.parent_task_id = ?"
            params = (parent_task_id,)
        query += " ORDER BY s.started_at DESC, s.id DESC LIMIT ?"
        params += (limit,)
        with self._database.session() as connection:
            rows = connection.execute(query, params).fetchall()
        return tuple(self._record_from_joined(row) for row in rows)

    def find_synthesis(
        self,
        *,
        parent_task_id: str,
        input_hash: str,
        summary_requested: bool,
        status: str,
    ) -> SynthesisRecord | None:
        if not _TASK_RE.fullmatch(parent_task_id) or not _HASH_RE.fullmatch(input_hash):
            raise ValueError("invalid_lookup")
        if status not in _STATUSES or not isinstance(summary_requested, bool):
            raise ValueError("invalid_lookup")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT s.*, t.status AS terminal_status, t.reason_code AS terminal_reason,
                       t.summary_sha256 AS terminal_summary_sha256,
                       t.output_sha256 AS terminal_output_sha256,
                       t.ended_at AS terminal_ended_at, t.duration_ms AS terminal_duration_ms
                FROM synthesis_events s
                LEFT JOIN synthesis_events t
                  ON t.synthesis_id = s.synthesis_id AND t.phase = 'terminated'
                WHERE s.phase = 'started' AND s.parent_task_id = ? AND s.input_hash = ?
                  AND s.summary_requested = ?
                ORDER BY s.started_at DESC, s.id DESC LIMIT 20
                """,
                (parent_task_id, input_hash, 1 if summary_requested else 0),
            ).fetchall()
        for row in rows:
            record = self._record_from_joined(row)
            if record.status == status:
                return record
        return None

    @staticmethod
    def _record_from_joined(row: sqlite3.Row) -> SynthesisRecord:
        return SqliteSynthesisStore._record_from_row_data(
            row,
            terminal_status=row["terminal_status"],
            terminal_reason=row["terminal_reason"],
            summary_sha256=row["terminal_summary_sha256"],
            output_sha256=row["terminal_output_sha256"],
            ended_at=row["terminal_ended_at"],
            duration_ms=row["terminal_duration_ms"],
        )

    @staticmethod
    def _record_from_rows(start: sqlite3.Row, terminal: sqlite3.Row | None) -> SynthesisRecord:
        if terminal is None:
            return SqliteSynthesisStore._record_from_row_data(
                start,
                terminal_status=None,
                terminal_reason=None,
                summary_sha256=None,
                output_sha256=None,
                ended_at=None,
                duration_ms=None,
            )
        return SqliteSynthesisStore._record_from_row_data(
            start,
            terminal_status=terminal["status"],
            terminal_reason=terminal["reason_code"],
            summary_sha256=terminal["summary_sha256"],
            output_sha256=terminal["output_sha256"],
            ended_at=terminal["ended_at"],
            duration_ms=terminal["duration_ms"],
        )

    @staticmethod
    def _record_from_row_data(
        row: sqlite3.Row,
        *,
        terminal_status: str | None,
        terminal_reason: str | None,
        summary_sha256: str | None,
        output_sha256: str | None,
        ended_at: int | None,
        duration_ms: int | None,
    ) -> SynthesisRecord:
        return SynthesisRecord(
            synthesis_id=str(row["synthesis_id"]),
            parent_task_id=str(row["parent_task_id"]),
            status="running" if terminal_status is None else terminal_status,  # type: ignore[arg-type]
            reason_code=None if terminal_reason is None else terminal_reason,
            input_hash=str(row["input_hash"]),
            result_count=int(row["result_count"]),
            claim_count=int(row["claim_count"]),
            hypothesis_count=int(row["hypothesis_count"]),
            evidence_count=int(row["evidence_count"]),
            conflict_count=int(row["conflict_count"]),
            summary_requested=bool(row["summary_requested"]),
            summary_sha256=None if summary_sha256 is None else summary_sha256,
            output_sha256=None if output_sha256 is None else output_sha256,
            policy_version=str(row["policy_version"]),
            policy_hash=str(row["policy_hash"]),
            started_at_ms=int(row["started_at"]),
            ended_at_ms=None if ended_at is None else int(ended_at),
            duration_ms=None if duration_ms is None else int(duration_ms),
        )
