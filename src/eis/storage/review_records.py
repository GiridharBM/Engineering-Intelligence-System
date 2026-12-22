# SPDX-License-Identifier: Apache-2.0

"""Append-only specialist review decisions with atomic audit (ADR-082)."""

from __future__ import annotations

import re
import sqlite3
import time

from eis.core.review_records import ReviewRoleDecision, ReviewRoleRecord
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_REVIEW_RE = re.compile(r"^rev_[0-9a-f]{32}$")
_TASK_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_STATUSES = frozenset({"completed", "failed", "skipped"})


def _now_ms() -> int:
    return int(time.time() * 1000)


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise ValueError("invalid_actor")


def _validate_decisions(decisions: object) -> tuple[ReviewRoleDecision, ...]:
    if not isinstance(decisions, tuple) or not 1 <= len(decisions) <= 6:
        raise ValueError("invalid_decisions")
    seen: set[str] = set()
    for decision in decisions:
        if not isinstance(decision, ReviewRoleDecision):
            raise ValueError("invalid_decisions")
        if not _ROLE_RE.fullmatch(decision.role_name) or decision.role_name in seen:
            raise ValueError("invalid_decisions")
        seen.add(decision.role_name)
        if decision.status not in _STATUSES:
            raise ValueError("invalid_decisions")
        if decision.status == "completed":
            if decision.reason_code is not None:
                raise ValueError("invalid_decisions")
        elif decision.reason_code is None or not _REASON_RE.fullmatch(decision.reason_code):
            raise ValueError("invalid_decisions")
    return decisions


class SqliteReviewRecordStore:
    """Persist one review's role decisions atomically with a content-free audit event."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def record_review(
        self,
        task_id: str,
        review_id: str,
        decisions: tuple[ReviewRoleDecision, ...],
        *,
        actor: str = "user",
    ) -> tuple[ReviewRoleRecord, ...]:
        if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
            raise ValueError("invalid_task")
        if not isinstance(review_id, str) or not _REVIEW_RE.fullmatch(review_id):
            raise ValueError("invalid_review")
        _validate_actor(actor)
        validated = _validate_decisions(decisions)
        now = _now_ms()
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM specialist_review_records WHERE review_id = ? ORDER BY role_name",
                (review_id,),
            ).fetchall()
            if existing:
                return tuple(_record_from_row(row) for row in existing)
            for decision in validated:
                connection.execute(
                    "INSERT INTO specialist_review_records "
                    "(review_id, task_id, role_name, status, reason_code, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        review_id,
                        task_id,
                        decision.role_name,
                        decision.status,
                        decision.reason_code,
                        now,
                    ),
                )
            self._chain.append_in(
                connection,
                event_type="specialist_review_recorded",
                actor=actor,
                subject_type="task",
                subject_id=task_id,
                decision="recorded",
                occurred_at_ms=now,
                payload={
                    "review_id": review_id,
                    "task_id": task_id,
                    "role_count": len(validated),
                    "completed": sum(1 for item in validated if item.status == "completed"),
                    "failed": sum(1 for item in validated if item.status == "failed"),
                    "skipped": sum(1 for item in validated if item.status == "skipped"),
                },
            )
            rows = connection.execute(
                "SELECT * FROM specialist_review_records WHERE review_id = ? ORDER BY role_name",
                (review_id,),
            ).fetchall()
        return tuple(_record_from_row(row) for row in rows)

    def list_reviews(self, task_id: str, *, limit: int = 100) -> tuple[ReviewRoleRecord, ...]:
        if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
            raise ValueError("invalid_task")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM specialist_review_records WHERE task_id = ? "
                "ORDER BY created_at DESC, review_id DESC, role_name LIMIT ?",
                (task_id, limit),
            ).fetchall()
        return tuple(_record_from_row(row) for row in rows)


def _record_from_row(row: sqlite3.Row) -> ReviewRoleRecord:
    return ReviewRoleRecord(
        review_id=str(row["review_id"]),
        task_id=str(row["task_id"]),
        role_name=str(row["role_name"]),
        status=str(row["status"]),  # type: ignore[arg-type]
        reason_code=None if row["reason_code"] is None else str(row["reason_code"]),
        created_at_ms=int(row["created_at"]),
    )
