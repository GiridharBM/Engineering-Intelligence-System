# SPDX-License-Identifier: Apache-2.0

"""Append-only task-to-delegation/synthesis links with atomic audit (ADR-081)."""

from __future__ import annotations

import re
import sqlite3
import time

from eis.core.task_links import TASK_LINK_KINDS, TaskLink
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_TASK_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_DELEGATION_RE = re.compile(r"^dlg_[0-9a-f]{32}$")
_SYNTHESIS_RE = re.compile(r"^syn_[0-9a-f]{32}$")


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


class SqliteTaskLinkStore:
    """Persist validated task links atomically with content-free audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def record_link(
        self, task_id: str, kind: str, record_id: str, *, actor: str = "user"
    ) -> TaskLink:
        if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
            raise ValueError("invalid_task")
        if kind not in TASK_LINK_KINDS:
            raise ValueError("invalid_kind")
        expected = _DELEGATION_RE if kind == "delegation" else _SYNTHESIS_RE
        if not isinstance(record_id, str) or not expected.fullmatch(record_id):
            raise ValueError("invalid_record")
        _validate_actor(actor)
        now = _now_ms()
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM task_specialist_links "
                "WHERE task_id = ? AND kind = ? AND record_id = ?",
                (task_id, kind, record_id),
            ).fetchone()
            if existing is not None:
                return _link_from_row(existing)
            if kind == "delegation":
                owned = connection.execute(
                    "SELECT 1 FROM specialist_delegation_events "
                    "WHERE delegation_id = ? AND parent_task_id = ? AND phase = 'started'",
                    (record_id, task_id),
                ).fetchone()
            else:
                owned = connection.execute(
                    "SELECT 1 FROM synthesis_events "
                    "WHERE synthesis_id = ? AND parent_task_id = ? AND phase = 'started'",
                    (record_id, task_id),
                ).fetchone()
            if owned is None:
                raise ValueError("link_target_mismatch")
            connection.execute(
                "INSERT INTO task_specialist_links (task_id, kind, record_id, created_at) "
                "VALUES (?, ?, ?, ?)",
                (task_id, kind, record_id, now),
            )
            self._chain.append_in(
                connection,
                event_type="task_specialist_linked",
                actor=actor,
                subject_type="task",
                subject_id=task_id,
                decision="linked",
                occurred_at_ms=now,
                payload={"task_id": task_id, "kind": kind, "record_id": record_id},
            )
            row = connection.execute(
                "SELECT * FROM task_specialist_links "
                "WHERE task_id = ? AND kind = ? AND record_id = ?",
                (task_id, kind, record_id),
            ).fetchone()
            assert row is not None
            return _link_from_row(row)

    def list_links(self, task_id: str, *, limit: int = 100) -> tuple[TaskLink, ...]:
        if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
            raise ValueError("invalid_task")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM task_specialist_links WHERE task_id = ? "
                "ORDER BY created_at DESC, kind, record_id LIMIT ?",
                (task_id, limit),
            ).fetchall()
        return tuple(_link_from_row(row) for row in rows)


def _link_from_row(row: sqlite3.Row) -> TaskLink:
    return TaskLink(
        task_id=str(row["task_id"]),
        kind=str(row["kind"]),  # type: ignore[arg-type]
        record_id=str(row["record_id"]),
        created_at_ms=int(row["created_at"]),
    )
