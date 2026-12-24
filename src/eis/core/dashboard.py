# SPDX-License-Identifier: Apache-2.0

"""Metadata-only activity timeline and SSE event feed for the M10 dashboard."""

from __future__ import annotations

import json
from typing import Any

from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase


def _table_exists(connection: Any, name: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        is not None
    )


def activity_timeline(database: SqliteDatabase, *, limit: int = 50) -> dict[str, object]:
    """Bounded, metadata-only activity feed; never returns payloads, paths or text."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("invalid_limit")
    items: list[dict[str, object]] = []
    with database.session() as connection:
        if _table_exists(connection, "verification_runs"):
            for row in connection.execute(
                "SELECT r.id, r.project_id, r.scanner_id, r.started_at, o.status, o.reason_code "
                "FROM verification_runs r LEFT JOIN verification_run_outcomes o ON o.run_id = r.id "
                "ORDER BY r.started_at DESC LIMIT ?",
                (limit,),
            ):
                items.append(
                    {
                        "kind": "verification",
                        "id": str(row["id"]),
                        "project_id": str(row["project_id"]),
                        "label": str(row["scanner_id"]),
                        "status": row["status"] or "running",
                        "reason_code": row["reason_code"],
                        "at_ms": int(row["started_at"]),
                    }
                )
        if _table_exists(connection, "automation_runs"):
            for row in connection.execute(
                "SELECT r.run_id, r.job_id, r.status, r.reason_code, r.created_at "
                "FROM automation_runs r JOIN ("
                "SELECT run_id, MAX(audit_seq) AS seq FROM automation_runs GROUP BY run_id"
                ") m ON m.run_id = r.run_id AND m.seq = r.audit_seq "
                "ORDER BY r.created_at DESC LIMIT ?",
                (limit,),
            ):
                items.append(
                    {
                        "kind": "automation",
                        "id": str(row["run_id"]),
                        "project_id": None,
                        "label": str(row["job_id"]),
                        "status": str(row["status"]),
                        "reason_code": row["reason_code"],
                        "at_ms": int(row["created_at"]),
                    }
                )
        for row in connection.execute(
            "SELECT seq, occurred_at, event_type, actor, subject_type, subject_id "
            "FROM audit_events ORDER BY seq DESC LIMIT ?",
            (limit,),
        ):
            items.append(
                {
                    "kind": "audit",
                    "id": f"seq:{row['seq']}",
                    "project_id": None,
                    "label": str(row["event_type"]),
                    "status": "recorded",
                    "reason_code": None,
                    "actor": str(row["actor"]),
                    "subject_type": str(row["subject_type"]),
                    "at_ms": int(row["occurred_at"]),
                }
            )
    items.sort(key=lambda item: (-item["at_ms"], str(item["id"])))  # type: ignore[operator]
    truncated = len(items) > limit
    return {"items": items[:limit], "truncated": truncated, "limit": limit}


def audit_stream_events(database: SqliteDatabase, *, limit: int = 50) -> list[dict[str, object]]:
    """Content-free SSE audit events in ascending sequence order."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("invalid_limit")
    count = AuditChainStore(database).status().event_count
    events = AuditChainStore(database).events_up_to(count)[-limit:]
    return [
        {
            "seq": event.seq,
            "event_type": event.event_type,
            "actor": event.actor,
            "subject_type": event.subject_type,
            "event_hash": event.event_hash,
            "occurred_at_ms": event.occurred_at_ms,
        }
        for event in events
    ]


def sse_frame(payload: dict[str, object], *, event: str = "update") -> str:
    return f"event: {event}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
