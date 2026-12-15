# SPDX-License-Identifier: Apache-2.0

"""Durable skill package quarantine registry with chained audit events."""

from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from typing import Literal, cast

from eis.core.incidents import IncidentError
from eis.core.skill_packages import (
    SKILL_PARSER_VERSION,
    VALIDATOR_VERSION,
    SkillPackageDraft,
    SkillPackageRecord,
    StageResult,
    TrustClass,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class SkillPackageStore:
    """Append-only quarantine registry; writes are audit-atomic."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()
        self._chain = AuditChainStore(database)

    def record_package(
        self, draft: SkillPackageDraft, *, actor: str = "user"
    ) -> SkillPackageRecord:
        """Insert one quarantined package, or return the existing identical row."""
        _validate_actor(actor)
        _validate_draft(draft)
        stages_json = _canonical(
            {
                "stages": [
                    {"code": stage.code, "stage": stage.stage, "status": stage.status}
                    for stage in draft.stages
                ]
            }
        )
        capabilities_json = _canonical({"capabilities": list(draft.capabilities)})
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    "SELECT * FROM skill_packages WHERE package_hash = ?",
                    (draft.package_hash,),
                ).fetchone()
                if existing is not None:
                    if (
                        str(existing["name"]) != str(draft.name)
                        and not (existing["name"] is None and draft.name is None)
                    ) or str(existing["trust_class"]) != draft.trust_class:
                        raise IncidentError("package_conflict")
                    return _package_from_row(existing)
                package_id = f"pkg_{uuid.uuid4().hex}"
                connection.execute(
                    """
                    INSERT INTO skill_packages
                        (id, package_hash, name, version, trust_class, status,
                         quarantine_relpath, parser_version, validator_version,
                         entry_count, total_bytes, capabilities_json, stages_json,
                         report_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        package_id,
                        draft.package_hash,
                        draft.name,
                        draft.version,
                        draft.trust_class,
                        draft.quarantine_relpath,
                        SKILL_PARSER_VERSION,
                        VALIDATOR_VERSION,
                        draft.entry_count,
                        draft.total_bytes,
                        capabilities_json,
                        stages_json,
                        draft.report_hash,
                        now,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_package_quarantined",
                    actor=actor,
                    subject_type="skill_package",
                    subject_id=package_id,
                    decision="quarantined",
                    occurred_at_ms=now,
                    payload={
                        "entry_count": draft.entry_count,
                        "failed_stages": sum(1 for stage in draft.stages if stage.status == "fail"),
                        "name": draft.name,
                        "package_hash": draft.package_hash,
                        "package_id": package_id,
                        "report_hash": draft.report_hash,
                        "trust_class": draft.trust_class,
                        "version": draft.version,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_packages WHERE id = ?", (package_id,)
                ).fetchone()
                assert row is not None
                return _package_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("package_write_failed") from None

    def get_package(self, package_id: str) -> SkillPackageRecord:
        if not isinstance(package_id, str) or not _PACKAGE_ID_RE.fullmatch(package_id):
            raise IncidentError("package_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_packages WHERE id = ?", (package_id,)
            ).fetchone()
        if row is None:
            raise IncidentError("package_not_found")
        return _package_from_row(row)

    def list_packages(self, *, limit: int = 20) -> tuple[SkillPackageRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM skill_packages
                ORDER BY created_at DESC, rowid DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return tuple(_package_from_row(row) for row in rows)


def _validate_actor(actor: str) -> None:
    if (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 64
        or any(character in actor for character in "\x00\r\n")
    ):
        raise IncidentError("invalid_actor")


def _validate_draft(draft: SkillPackageDraft) -> None:
    if not _HASH_RE.fullmatch(draft.package_hash) or not _HASH_RE.fullmatch(draft.report_hash):
        raise IncidentError("invalid_package_provenance")
    if draft.trust_class not in {
        "quarantined-invalid",
        "quarantined-declarative",
        "quarantined-executable",
    }:
        raise IncidentError("invalid_package_provenance")
    if (
        not draft.quarantine_relpath
        or "/" in draft.quarantine_relpath
        or "\\" in draft.quarantine_relpath
    ):
        raise IncidentError("invalid_package_provenance")
    if not (0 <= draft.entry_count <= 200) or draft.total_bytes < 0:
        raise IncidentError("invalid_package_provenance")


def _package_from_row(row: sqlite3.Row) -> SkillPackageRecord:
    try:
        stages_raw = json.loads(str(row["stages_json"]))
        capabilities_raw = json.loads(str(row["capabilities_json"]))
    except (TypeError, json.JSONDecodeError):
        raise IncidentError("package_invalid") from None
    stage_entries = stages_raw.get("stages") if isinstance(stages_raw, dict) else None
    capability_entries = (
        capabilities_raw.get("capabilities") if isinstance(capabilities_raw, dict) else None
    )
    if not isinstance(stage_entries, list) or not isinstance(capability_entries, list):
        raise IncidentError("package_invalid")
    stages = tuple(
        StageResult(
            stage=str(entry["stage"]),
            status=cast(Literal["pass", "fail"], str(entry["status"])),
            code=str(entry["code"]) if entry["code"] is not None else None,
        )
        for entry in stage_entries
        if isinstance(entry, dict)
    )
    if len(stages) != len(stage_entries):
        raise IncidentError("package_invalid")
    return SkillPackageRecord(
        package_id=str(row["id"]),
        package_hash=str(row["package_hash"]),
        name=str(row["name"]) if row["name"] is not None else None,
        version=str(row["version"]) if row["version"] is not None else None,
        trust_class=cast(TrustClass, str(row["trust_class"])),
        status=str(row["status"]),
        quarantine_relpath=str(row["quarantine_relpath"]),
        parser_version=str(row["parser_version"]),
        validator_version=str(row["validator_version"]),
        entry_count=int(row["entry_count"]),
        total_bytes=int(row["total_bytes"]),
        capabilities=tuple(str(item) for item in capability_entries),
        stages=stages,
        report_hash=str(row["report_hash"]),
        created_at_ms=int(row["created_at"]),
    )


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _now_ms() -> int:
    return int(time.time() * 1000)
