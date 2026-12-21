# SPDX-License-Identifier: Apache-2.0

"""Append-only specialist delegation lifecycle records with atomic audit (ADR-078)."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import uuid

from eis.core.delegation import (
    DelegationFinish,
    DelegationRecord,
    DelegationStart,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_DELEGATION_RE = re.compile(r"^dlg_[0-9a-f]{32}$")
_TASK_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TERMINAL = frozenset({"completed", "blocked", "failed", "cancelled", "delegation_unverified"})


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise ValueError("invalid_actor")


def _event_id() -> str:
    return f"sde_{uuid.uuid4().hex}"


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def _validate_start(start: DelegationStart) -> None:
    _require(isinstance(start, DelegationStart), "invalid_delegation")
    _require(bool(_DELEGATION_RE.fullmatch(start.delegation_id)), "invalid_delegation")
    _require(bool(_TASK_RE.fullmatch(start.parent_task_id)), "invalid_parent_task")
    _require(1 <= len(start.parent_principal) <= 96, "invalid_parent_principal")
    _require(1 <= len(start.role_name) <= 32, "invalid_role")
    _require(1 <= len(start.role_version) <= 32, "invalid_role")
    _require(1 <= len(start.role_principal) <= 96, "invalid_role")
    _require(bool(_HASH_RE.fullmatch(start.effective_capability_hash)), "invalid_capability")
    _require(0 <= start.capability_count <= 20, "invalid_capability")
    _require(1 <= start.max_steps <= 40, "invalid_budget")
    _require(1 <= start.max_tokens <= 200_000, "invalid_budget")
    _require(1 <= start.deadline_seconds <= 3_600, "invalid_budget")
    _require(1 <= len(start.policy_decision_id) <= 128, "invalid_policy")
    _require(1 <= len(start.policy_version) <= 64, "invalid_policy")
    _require(bool(_HASH_RE.fullmatch(start.policy_hash)), "invalid_policy")
    _require(bool(_HASH_RE.fullmatch(start.input_sha256)), "invalid_input")
    _require(1 <= start.input_bytes <= 20_000, "invalid_input")
    _require(bool(_HASH_RE.fullmatch(start.request_hash)), "invalid_request")
    _require(start.started_at_ms >= 1, "invalid_time")


def _validate_finish(finish: DelegationFinish) -> None:
    _require(isinstance(finish, DelegationFinish), "invalid_delegation")
    _require(bool(_DELEGATION_RE.fullmatch(finish.delegation_id)), "invalid_delegation")
    _require(finish.status in _TERMINAL, "invalid_status")
    _require(bool(_REASON_RE.fullmatch(finish.reason_code)), "invalid_reason")
    _require(bool(_HASH_RE.fullmatch(finish.request_hash)), "invalid_request")
    _require(finish.ended_at_ms >= 1, "invalid_time")
    for digest in (finish.response_sha256, finish.result_sha256):
        _require(digest is None or bool(_HASH_RE.fullmatch(digest)), "invalid_hash")
    _require(
        finish.response_bytes is None or 0 <= finish.response_bytes <= 1_048_576,
        "invalid_response",
    )
    for used, high in (
        (finish.steps_used, 40),
        (finish.tokens_used, 200_000),
        (finish.tool_calls, 40),
    ):
        _require(used is None or 0 <= used <= high, "invalid_usage")


class SqliteDelegationStore:
    """Persist start/terminal delegation events atomically with audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def require_audit_intact(self) -> None:
        self._chain.require_intact()

    def record_start(self, start: DelegationStart, *, actor: str = "user") -> DelegationRecord:
        _validate_start(start)
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'started'",
                (start.delegation_id,),
            ).fetchone()
            if existing is not None:
                return self._record_from_rows(existing, None)
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO specialist_delegation_events
                    (id, delegation_id, phase, parent_task_id, parent_principal,
                     role_name, role_version, role_principal,
                     effective_capability_hash, capability_count,
                     max_steps, max_tokens, deadline_seconds,
                     policy_decision_id, policy_version, policy_hash,
                     input_sha256, input_bytes, status, reason_code, request_hash,
                     response_sha256, response_bytes, result_sha256,
                     steps_used, tokens_used, tool_calls, started_at, ended_at, duration_ms)
                VALUES (?, ?, 'started', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        'running', NULL, ?, NULL, NULL, NULL, NULL, NULL, NULL, ?, NULL, NULL)
                """,
                (
                    event_id,
                    start.delegation_id,
                    start.parent_task_id,
                    start.parent_principal,
                    start.role_name,
                    start.role_version,
                    start.role_principal,
                    start.effective_capability_hash,
                    start.capability_count,
                    start.max_steps,
                    start.max_tokens,
                    start.deadline_seconds,
                    start.policy_decision_id,
                    start.policy_version,
                    start.policy_hash,
                    start.input_sha256,
                    start.input_bytes,
                    start.request_hash,
                    start.started_at_ms,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="specialist_delegation_started",
                actor=actor,
                subject_type="specialist_delegation",
                subject_id=start.delegation_id,
                decision="started",
                occurred_at_ms=start.started_at_ms,
                payload={
                    "delegation_id": start.delegation_id,
                    "parent_task_id": start.parent_task_id,
                    "role_name": start.role_name,
                    "role_version": start.role_version,
                    "effective_capability_hash": start.effective_capability_hash,
                    "capability_count": start.capability_count,
                    "max_steps": start.max_steps,
                    "max_tokens": start.max_tokens,
                    "deadline_seconds": start.deadline_seconds,
                    "policy_version": start.policy_version,
                    "policy_hash": start.policy_hash,
                },
            )
            row = connection.execute(
                "SELECT * FROM specialist_delegation_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return self._record_from_rows(row, None)

    def record_terminal(self, finish: DelegationFinish, *, actor: str = "user") -> DelegationRecord:
        _validate_finish(finish)
        _validate_actor(actor)
        with self._database.session(immediate=True) as connection:
            start = connection.execute(
                "SELECT * FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'started'",
                (finish.delegation_id,),
            ).fetchone()
            if start is None:
                raise ValueError("delegation_not_found")
            terminal = connection.execute(
                "SELECT * FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'terminated'",
                (finish.delegation_id,),
            ).fetchone()
            if terminal is not None:
                return self._record_from_rows(start, terminal)
            if finish.request_hash != str(start["request_hash"]):
                raise ValueError("request_mismatch")
            if finish.ended_at_ms < int(start["started_at"]):
                raise ValueError("invalid_time")
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO specialist_delegation_events
                    (id, delegation_id, phase, parent_task_id, parent_principal,
                     role_name, role_version, role_principal,
                     effective_capability_hash, capability_count,
                     max_steps, max_tokens, deadline_seconds,
                     policy_decision_id, policy_version, policy_hash,
                     input_sha256, input_bytes, status, reason_code, request_hash,
                     response_sha256, response_bytes, result_sha256,
                     steps_used, tokens_used, tool_calls, started_at, ended_at, duration_ms)
                VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    finish.delegation_id,
                    start["parent_task_id"],
                    start["parent_principal"],
                    start["role_name"],
                    start["role_version"],
                    start["role_principal"],
                    start["effective_capability_hash"],
                    start["capability_count"],
                    start["max_steps"],
                    start["max_tokens"],
                    start["deadline_seconds"],
                    start["policy_decision_id"],
                    start["policy_version"],
                    start["policy_hash"],
                    start["input_sha256"],
                    start["input_bytes"],
                    finish.status,
                    finish.reason_code,
                    finish.request_hash,
                    finish.response_sha256,
                    finish.response_bytes,
                    finish.result_sha256,
                    finish.steps_used,
                    finish.tokens_used,
                    finish.tool_calls,
                    start["started_at"],
                    finish.ended_at_ms,
                    finish.ended_at_ms - int(start["started_at"]),
                ),
            )
            if finish.result_sha256 is not None:
                payload = finish.result_payload
                if payload is None:
                    raise ValueError("missing_result_payload")
                if hashlib.sha256(payload.encode("utf-8")).hexdigest() != finish.result_sha256:
                    raise ValueError("result_hash_mismatch")
                connection.execute(
                    """
                    INSERT INTO specialist_delegation_results
                        (delegation_id, parent_task_id, role_name, role_version,
                         result_sha256, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finish.delegation_id,
                        start["parent_task_id"],
                        start["role_name"],
                        start["role_version"],
                        finish.result_sha256,
                        payload,
                        finish.ended_at_ms,
                    ),
                )
            self._chain.append_in(
                connection,
                event_type="specialist_delegation_terminated",
                actor=actor,
                subject_type="specialist_delegation",
                subject_id=finish.delegation_id,
                decision=finish.status,
                occurred_at_ms=finish.ended_at_ms,
                payload={
                    "delegation_id": finish.delegation_id,
                    "parent_task_id": str(start["parent_task_id"]),
                    "role_name": str(start["role_name"]),
                    "status": finish.status,
                    "reason_code": finish.reason_code,
                    "request_hash": finish.request_hash,
                    "response_sha256": finish.response_sha256,
                    "result_sha256": finish.result_sha256,
                    "steps_used": finish.steps_used,
                    "tokens_used": finish.tokens_used,
                    "tool_calls": finish.tool_calls,
                },
            )
            row = connection.execute(
                "SELECT * FROM specialist_delegation_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return self._record_from_rows(start, row)

    def get_delegation(self, delegation_id: str) -> DelegationRecord:
        if not isinstance(delegation_id, str) or not _DELEGATION_RE.fullmatch(delegation_id):
            raise ValueError("delegation_not_found")
        with self._database.session() as connection:
            start = connection.execute(
                "SELECT * FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'started'",
                (delegation_id,),
            ).fetchone()
            if start is None:
                raise ValueError("delegation_not_found")
            terminal = connection.execute(
                "SELECT * FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'terminated'",
                (delegation_id,),
            ).fetchone()
        return self._record_from_rows(start, terminal)

    def get_result_payload(self, delegation_id: str) -> str:
        """Return the stored validated result only if it matches the terminal hash."""
        if not isinstance(delegation_id, str) or not _DELEGATION_RE.fullmatch(delegation_id):
            raise ValueError("delegation_not_found")
        with self._database.session() as connection:
            terminal = connection.execute(
                "SELECT result_sha256 FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND phase = 'terminated'",
                (delegation_id,),
            ).fetchone()
            if terminal is None:
                raise ValueError("delegation_not_found")
            row = connection.execute(
                "SELECT * FROM specialist_delegation_results WHERE delegation_id = ?",
                (delegation_id,),
            ).fetchone()
        if row is None:
            raise ValueError("result_unavailable")
        payload = str(row["payload_json"])
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if digest != str(row["result_sha256"]) or digest != str(terminal["result_sha256"]):
            raise ValueError("result_tampered")
        return payload

    def list_delegations(
        self, *, parent_task_id: str | None = None, limit: int = 100
    ) -> tuple[DelegationRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        if parent_task_id is not None and (
            not isinstance(parent_task_id, str) or not _TASK_RE.fullmatch(parent_task_id)
        ):
            raise ValueError("invalid_parent_task")
        with self._database.session() as connection:
            if parent_task_id is None:
                rows = connection.execute(
                    """
                    SELECT s.*, t.status AS terminal_status, t.reason_code AS terminal_reason,
                           t.response_sha256 AS terminal_response_sha256,
                           t.response_bytes AS terminal_response_bytes,
                           t.result_sha256 AS terminal_result_sha256,
                           t.steps_used AS terminal_steps_used,
                           t.tokens_used AS terminal_tokens_used,
                           t.tool_calls AS terminal_tool_calls,
                           t.ended_at AS terminal_ended_at,
                           t.duration_ms AS terminal_duration_ms
                    FROM specialist_delegation_events s
                    LEFT JOIN specialist_delegation_events t
                      ON t.delegation_id = s.delegation_id AND t.phase = 'terminated'
                    WHERE s.phase = 'started'
                    ORDER BY s.started_at DESC, s.id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT s.*, t.status AS terminal_status, t.reason_code AS terminal_reason,
                           t.response_sha256 AS terminal_response_sha256,
                           t.response_bytes AS terminal_response_bytes,
                           t.result_sha256 AS terminal_result_sha256,
                           t.steps_used AS terminal_steps_used,
                           t.tokens_used AS terminal_tokens_used,
                           t.tool_calls AS terminal_tool_calls,
                           t.ended_at AS terminal_ended_at,
                           t.duration_ms AS terminal_duration_ms
                    FROM specialist_delegation_events s
                    LEFT JOIN specialist_delegation_events t
                      ON t.delegation_id = s.delegation_id AND t.phase = 'terminated'
                    WHERE s.phase = 'started' AND s.parent_task_id = ?
                    ORDER BY s.started_at DESC, s.id DESC LIMIT ?
                    """,
                    (parent_task_id, limit),
                ).fetchall()
        return tuple(self._record_from_joined(row) for row in rows)

    @staticmethod
    def _record_from_joined(row: sqlite3.Row) -> DelegationRecord:
        return SqliteDelegationStore._record_from_row_data(
            row,
            terminal_status=row["terminal_status"],
            terminal_reason=row["terminal_reason"],
            response_sha256=row["terminal_response_sha256"],
            response_bytes=row["terminal_response_bytes"],
            result_sha256=row["terminal_result_sha256"],
            steps_used=row["terminal_steps_used"],
            tokens_used=row["terminal_tokens_used"],
            tool_calls=row["terminal_tool_calls"],
            ended_at=row["terminal_ended_at"],
            duration_ms=row["terminal_duration_ms"],
        )

    @staticmethod
    def _record_from_rows(start: sqlite3.Row, terminal: sqlite3.Row | None) -> DelegationRecord:
        if terminal is None:
            return SqliteDelegationStore._record_from_row_data(
                start,
                terminal_status=None,
                terminal_reason=None,
                response_sha256=None,
                response_bytes=None,
                result_sha256=None,
                steps_used=None,
                tokens_used=None,
                tool_calls=None,
                ended_at=None,
                duration_ms=None,
            )
        return SqliteDelegationStore._record_from_row_data(
            start,
            terminal_status=terminal["status"],
            terminal_reason=terminal["reason_code"],
            response_sha256=terminal["response_sha256"],
            response_bytes=terminal["response_bytes"],
            result_sha256=terminal["result_sha256"],
            steps_used=terminal["steps_used"],
            tokens_used=terminal["tokens_used"],
            tool_calls=terminal["tool_calls"],
            ended_at=terminal["ended_at"],
            duration_ms=terminal["duration_ms"],
        )

    @staticmethod
    def _record_from_row_data(
        row: sqlite3.Row,
        *,
        terminal_status: str | None,
        terminal_reason: str | None,
        response_sha256: str | None,
        response_bytes: int | None,
        result_sha256: str | None,
        steps_used: int | None,
        tokens_used: int | None,
        tool_calls: int | None,
        ended_at: int | None,
        duration_ms: int | None,
    ) -> DelegationRecord:
        return DelegationRecord(
            delegation_id=str(row["delegation_id"]),
            parent_task_id=str(row["parent_task_id"]),
            parent_principal=str(row["parent_principal"]),
            role_name=str(row["role_name"]),
            role_version=str(row["role_version"]),
            role_principal=str(row["role_principal"]),
            status="running" if terminal_status is None else str(terminal_status),  # type: ignore[arg-type]
            reason_code=None if terminal_reason is None else str(terminal_reason),
            effective_capability_hash=str(row["effective_capability_hash"]),
            capability_count=int(row["capability_count"]),
            max_steps=int(row["max_steps"]),
            max_tokens=int(row["max_tokens"]),
            deadline_seconds=int(row["deadline_seconds"]),
            policy_version=str(row["policy_version"]),
            policy_hash=str(row["policy_hash"]),
            request_hash=str(row["request_hash"]),
            response_sha256=None if response_sha256 is None else str(response_sha256),
            response_bytes=None if response_bytes is None else int(response_bytes),
            result_sha256=None if result_sha256 is None else str(result_sha256),
            steps_used=None if steps_used is None else int(steps_used),
            tokens_used=None if tokens_used is None else int(tokens_used),
            tool_calls=None if tool_calls is None else int(tool_calls),
            started_at_ms=int(row["started_at"]),
            ended_at_ms=None if ended_at is None else int(ended_at),
            duration_ms=None if duration_ms is None else int(duration_ms),
        )
