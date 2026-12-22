# SPDX-License-Identifier: Apache-2.0

"""Append-only egress ledger with atomic content-free audit (ADR-085)."""

from __future__ import annotations

import re
import sqlite3
import time
import uuid

from eis.core.egress import EgressDestination, EgressGrant, EgressLedgerEntry
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_EGRESS_RE = re.compile(r"^egr_[0-9a-f]{32}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DATA_CLASSES = frozenset({"C0", "C1", "C2", "C3"})


def _now_ms() -> int:
    return int(time.time() * 1000)


def _event_id() -> str:
    return f"ege_{uuid.uuid4().hex}"


def _actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise ValueError("invalid_actor")


def _validate_destination(scheme: str | None, host: str | None, port: int | None) -> None:
    if scheme is not None and scheme not in {"http", "https"}:
        raise ValueError("invalid_destination")
    if host is not None and (not host or len(host) > 253):
        raise ValueError("invalid_destination")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("invalid_destination")


def _validate_data_class(data_class: str) -> None:
    if data_class not in _DATA_CLASSES:
        raise ValueError("invalid_data_class")


class SqliteEgressLedger:
    """Persist egress decisions and outcomes atomically with audit events."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def record_authorized(self, grant: EgressGrant, *, actor: str = "system") -> EgressLedgerEntry:
        _actor(actor)
        if not _EGRESS_RE.fullmatch(grant.egress_id):
            raise ValueError("invalid_egress")
        _validate_destination(
            grant.destination.scheme, grant.destination.host, grant.destination.port
        )
        _validate_data_class(grant.data_class)
        now = _now_ms()
        addresses = grant.pinned_address
        with self._database.session(immediate=True) as connection:
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO egress_ledger_events
                    (id, egress_id, phase, decision, reason_code, scope, scheme, host,
                     port, resolved_addresses, data_class, policy_decision_id,
                     policy_version, policy_hash, consent_id, status_code,
                     response_bytes, duration_ms, created_at)
                VALUES (?, ?, 'authorized', 'allow', 'authorized', ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, NULL, NULL, NULL, ?)
                """,
                (
                    event_id,
                    grant.egress_id,
                    grant.scope,
                    grant.destination.scheme,
                    grant.destination.host,
                    grant.destination.port,
                    addresses,
                    grant.data_class,
                    grant.policy_decision_id,
                    None,
                    None,
                    grant.consent_id or None,
                    now,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="egress_authorized",
                actor=actor,
                subject_type="egress",
                subject_id=grant.egress_id,
                decision="allow",
                occurred_at_ms=now,
                payload={
                    "egress_id": grant.egress_id,
                    "scope": grant.scope,
                    "scheme": grant.destination.scheme,
                    "host": grant.destination.host,
                    "port": grant.destination.port,
                    "data_class": grant.data_class,
                    "policy_decision_id": grant.policy_decision_id,
                    "address_count": 1,
                },
            )
            row = connection.execute(
                "SELECT * FROM egress_ledger_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return _entry(row)

    def record_denied(
        self,
        *,
        egress_id: str,
        destination: EgressDestination | None,
        scope: str,
        data_class: str,
        reason_code: str,
        policy_decision_id: str | None = None,
        policy_version: str | None = None,
        policy_hash: str | None = None,
        consent_id: str | None = None,
        resolved_addresses: tuple[str, ...] = (),
        actor: str = "system",
    ) -> EgressLedgerEntry:
        _actor(actor)
        if not _EGRESS_RE.fullmatch(egress_id):
            raise ValueError("invalid_egress")
        _validate_data_class(data_class)
        if not _REASON_RE.fullmatch(reason_code):
            raise ValueError("invalid_reason")
        scheme = destination.scheme if destination is not None else None
        host = destination.host if destination is not None else None
        port = destination.port if destination is not None else None
        _validate_destination(scheme, host, port)
        now = _now_ms()
        with self._database.session(immediate=True) as connection:
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO egress_ledger_events
                    (id, egress_id, phase, decision, reason_code, scope, scheme, host,
                     port, resolved_addresses, data_class, policy_decision_id,
                     policy_version, policy_hash, consent_id, status_code,
                     response_bytes, duration_ms, created_at)
                VALUES (?, ?, 'denied', 'deny', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        NULL, NULL, NULL, ?)
                """,
                (
                    event_id,
                    egress_id,
                    reason_code,
                    scope,
                    scheme,
                    host,
                    port,
                    ",".join(sorted(resolved_addresses))[:2048],
                    data_class,
                    policy_decision_id,
                    policy_version,
                    policy_hash,
                    consent_id,
                    now,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="egress_denied",
                actor=actor,
                subject_type="egress",
                subject_id=egress_id,
                decision="deny",
                occurred_at_ms=now,
                payload={
                    "egress_id": egress_id,
                    "scope": scope,
                    "scheme": scheme,
                    "host": host,
                    "port": port,
                    "data_class": data_class,
                    "reason_code": reason_code,
                },
            )
            row = connection.execute(
                "SELECT * FROM egress_ledger_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return _entry(row)

    def record_outcome(
        self,
        grant: EgressGrant,
        *,
        status_code: int | None,
        response_bytes: int | None,
        duration_ms: int,
        reason_code: str,
        actor: str = "system",
    ) -> EgressLedgerEntry:
        _actor(actor)
        if not _EGRESS_RE.fullmatch(grant.egress_id):
            raise ValueError("invalid_egress")
        if not _REASON_RE.fullmatch(reason_code):
            raise ValueError("invalid_reason")
        if status_code is not None and not 100 <= status_code <= 599:
            raise ValueError("invalid_status")
        if response_bytes is not None and not 0 <= response_bytes <= 8_388_608:
            raise ValueError("invalid_bytes")
        if not 0 <= duration_ms <= 3_600_000:
            raise ValueError("invalid_duration")
        decision = "completed" if reason_code == "completed" else "failed"
        now = _now_ms()
        with self._database.session(immediate=True) as connection:
            event_id = _event_id()
            connection.execute(
                """
                INSERT INTO egress_ledger_events
                    (id, egress_id, phase, decision, reason_code, scope, scheme, host,
                     port, resolved_addresses, data_class, policy_decision_id,
                     policy_version, policy_hash, consent_id, status_code,
                     response_bytes, duration_ms, created_at)
                VALUES (?, ?, 'outcome', ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL,
                        ?, ?, ?, ?)
                """,
                (
                    event_id,
                    grant.egress_id,
                    decision,
                    reason_code,
                    grant.scope,
                    grant.destination.scheme,
                    grant.destination.host,
                    grant.destination.port,
                    grant.pinned_address,
                    grant.data_class,
                    status_code,
                    response_bytes,
                    duration_ms,
                    now,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="egress_outcome",
                actor=actor,
                subject_type="egress",
                subject_id=grant.egress_id,
                decision=decision,
                occurred_at_ms=now,
                payload={
                    "egress_id": grant.egress_id,
                    "status_code": status_code,
                    "response_bytes": response_bytes,
                    "duration_ms": duration_ms,
                    "reason_code": reason_code,
                },
            )
            row = connection.execute(
                "SELECT * FROM egress_ledger_events WHERE id = ?", (event_id,)
            ).fetchone()
            assert row is not None
            return _entry(row)

    def list_entries(self, *, limit: int = 50) -> tuple[EgressLedgerEntry, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM egress_ledger_events ORDER BY created_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return tuple(_entry(row) for row in rows)


def _entry(row: sqlite3.Row) -> EgressLedgerEntry:
    addresses = str(row["resolved_addresses"])
    return EgressLedgerEntry(
        egress_id=str(row["egress_id"]),
        phase=str(row["phase"]),  # type: ignore[arg-type]
        decision=str(row["decision"]),
        reason_code=str(row["reason_code"]),
        scope=str(row["scope"]),
        scheme=str(row["scheme"]) if row["scheme"] is not None else "",
        host=str(row["host"]) if row["host"] is not None else "",
        port=int(row["port"]) if row["port"] is not None else 0,
        resolved_addresses=tuple(item for item in addresses.split(",") if item),
        data_class=str(row["data_class"]),
        policy_decision_id=(
            None if row["policy_decision_id"] is None else str(row["policy_decision_id"])
        ),
        policy_version=(None if row["policy_version"] is None else str(row["policy_version"])),
        policy_hash=None if row["policy_hash"] is None else str(row["policy_hash"]),
        consent_id=None if row["consent_id"] is None else str(row["consent_id"]),
        status_code=None if row["status_code"] is None else int(row["status_code"]),
        response_bytes=(None if row["response_bytes"] is None else int(row["response_bytes"])),
        duration_ms=None if row["duration_ms"] is None else int(row["duration_ms"]),
        created_at_ms=int(row["created_at"]),
    )
