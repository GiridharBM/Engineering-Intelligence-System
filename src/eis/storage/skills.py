# SPDX-License-Identifier: Apache-2.0

"""Durable skill package quarantine registry with chained audit events."""

from __future__ import annotations

import hmac
import json
import re
import sqlite3
import time
import uuid
from typing import Literal, cast

from eis.core.approvals import (
    ApprovalError,
    ApprovalRecord,
    skill_activation_digest_from_record,
)
from eis.core.incidents import IncidentError
from eis.core.skill_activation import (
    SkillActivationError,
)
from eis.core.skill_activation import (
    grant_state_sha256 as canonical_grant_state_sha256,
)
from eis.core.skill_evaluation import (
    REASON_CODES,
    EvaluationDraft,
    EvaluationRecord,
    ReasonCode,
)
from eis.core.skill_grants import GrantDraft, GrantRecord
from eis.core.skill_packages import (
    SKILL_PARSER_VERSION,
    VALIDATOR_VERSION,
    ActiveVersionRecord,
    SkillPackageDraft,
    SkillPackageRecord,
    StageResult,
    TrustClass,
)
from eis.core.skill_runtime import (
    ExecutionStatus,
    SkillExecutionFinish,
    SkillExecutionRecord,
    SkillExecutionStart,
    SkillRuntimeError,
    validate_execution_finish,
    validate_execution_start,
)
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_EVALUATION_ID_RE = re.compile(r"^evl_[0-9a-f]{32}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_HASH_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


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

    def record_grant(self, draft: GrantDraft, *, actor: str = "user") -> GrantRecord:
        """Insert one active grant atomically with its audit event (idempotent)."""
        _validate_actor(actor)
        _validate_grant_draft(draft)
        capabilities_json = _canonical({"capabilities": list(draft.capabilities)})
        now = _now_ms()
        if draft.expires_at_ms < 1:
            raise IncidentError("invalid_expiry")
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    """
                    SELECT * FROM skill_grants
                    WHERE skill_name = ? AND principal = ? AND package_hash = ?
                      AND status = 'active'
                    """,
                    (draft.skill_name, draft.principal, draft.package_hash),
                ).fetchone()
                if existing is not None:
                    if (
                        str(existing["capabilities_json"]) == capabilities_json
                        and int(existing["expires_at"]) == draft.expires_at_ms
                        and str(existing["package_id"]) == draft.package_id
                    ):
                        return _grant_from_row(existing)
                    raise IncidentError("grant_conflict")
                grant_id = f"grt_{uuid.uuid4().hex}"
                connection.execute(
                    """
                    INSERT INTO skill_grants
                        (id, skill_name, package_id, package_hash, version, principal,
                         capabilities_json, status, expires_at, policy_version,
                         policy_hash, created_at, updated_at, revoked_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        grant_id,
                        draft.skill_name,
                        draft.package_id,
                        draft.package_hash,
                        draft.version,
                        draft.principal,
                        capabilities_json,
                        draft.expires_at_ms,
                        draft.policy_version,
                        draft.policy_hash,
                        now,
                        now,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_capability_granted",
                    actor=actor,
                    subject_type="skill_grant",
                    subject_id=grant_id,
                    decision="granted",
                    occurred_at_ms=now,
                    payload={
                        "capabilities": list(draft.capabilities),
                        "expires_at_ms": draft.expires_at_ms,
                        "grant_id": grant_id,
                        "package_hash": draft.package_hash,
                        "package_id": draft.package_id,
                        "policy_hash": draft.policy_hash,
                        "policy_version": draft.policy_version,
                        "principal": draft.principal,
                        "skill_name": draft.skill_name,
                        "version": draft.version,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_grants WHERE id = ?", (grant_id,)
                ).fetchone()
                assert row is not None
                return _grant_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("grant_write_failed") from None

    def revoke_grant_record(self, grant_id: str, *, actor: str = "user") -> GrantRecord:
        """Atomically revoke one grant; effective on the next check."""
        _validate_actor(actor)
        if not re.fullmatch(r"^grt_[0-9a-f]{32}$", grant_id):
            raise IncidentError("grant_not_found")
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    "SELECT * FROM skill_grants WHERE id = ?", (grant_id,)
                ).fetchone()
                if existing is None:
                    raise IncidentError("grant_not_found")
                if str(existing["status"]) == "revoked":
                    return _grant_from_row(existing)
                connection.execute(
                    """
                    UPDATE skill_grants
                    SET status = 'revoked', revoked_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (now, now, grant_id),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_capability_revoked",
                    actor=actor,
                    subject_type="skill_grant",
                    subject_id=grant_id,
                    decision="revoked",
                    occurred_at_ms=now,
                    payload={
                        "grant_id": grant_id,
                        "package_hash": str(existing["package_hash"]),
                        "principal": str(existing["principal"]),
                        "skill_name": str(existing["skill_name"]),
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_grants WHERE id = ?", (grant_id,)
                ).fetchone()
                assert row is not None
                return _grant_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("grant_write_failed") from None

    def get_grant(self, grant_id: str) -> GrantRecord:
        if not isinstance(grant_id, str) or not re.fullmatch(r"^grt_[0-9a-f]{32}$", grant_id):
            raise IncidentError("grant_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_grants WHERE id = ?", (grant_id,)
            ).fetchone()
        if row is None:
            raise IncidentError("grant_not_found")
        return _grant_from_row(row)

    def get_active_grant(self, skill_name: str, principal: str) -> GrantRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT * FROM skill_grants
                WHERE skill_name = ? AND principal = ? AND status = 'active'
                ORDER BY created_at DESC, rowid DESC LIMIT 1
                """,
                (skill_name, principal),
            ).fetchone()
        return _grant_from_row(row) if row is not None else None

    def list_grants(
        self, *, skill_name: str | None = None, limit: int = 100
    ) -> tuple[GrantRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            if skill_name is None:
                rows = connection.execute(
                    """
                    SELECT * FROM skill_grants
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM skill_grants WHERE skill_name = ?
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (skill_name, limit),
                ).fetchall()
        return tuple(_grant_from_row(row) for row in rows)

    def get_package_by_hash(self, package_hash: str) -> SkillPackageRecord:
        if not isinstance(package_hash, str) or not _HASH_RE.fullmatch(package_hash):
            raise IncidentError("package_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_packages WHERE package_hash = ?", (package_hash,)
            ).fetchone()
        if row is None:
            raise IncidentError("package_not_found")
        return _package_from_row(row)

    def set_active_pointer(
        self,
        *,
        skill_name: str,
        package_id: str,
        package_hash: str,
        version: str,
        actor: str = "user",
    ) -> ActiveVersionRecord:
        """Atomically point a skill name at one package version (idempotent)."""
        _validate_actor(actor)
        if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name):
            raise IncidentError("invalid_identifier")
        if not _PACKAGE_ID_RE.fullmatch(package_id) or not _HASH_RE.fullmatch(package_hash):
            raise IncidentError("invalid_identifier")
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                    (skill_name,),
                ).fetchone()
                if existing is not None and str(existing["status"]) == "active":
                    if (
                        str(existing["package_id"]) == package_id
                        and str(existing["package_hash"]) == package_hash
                    ):
                        return _pointer_from_row(existing)
                    action = "switched"
                elif existing is not None:
                    action = "activated"
                else:
                    action = "activated"
                if existing is None:
                    connection.execute(
                        """
                        INSERT INTO skill_active_versions
                            (skill_name, package_id, package_hash, version, status,
                             created_at, updated_at)
                        VALUES (?, ?, ?, ?, 'active', ?, ?)
                        """,
                        (skill_name, package_id, package_hash, version, now, now),
                    )
                else:
                    connection.execute(
                        """
                        UPDATE skill_active_versions
                        SET package_id = ?, package_hash = ?, version = ?,
                            status = 'active', updated_at = ?
                        WHERE skill_name = ?
                        """,
                        (package_id, package_hash, version, now, skill_name),
                    )
                self._chain.append_in(
                    connection,
                    event_type="skill_version_activated"
                    if action == "activated"
                    else "skill_version_switched",
                    actor=actor,
                    subject_type="skill",
                    subject_id=skill_name,
                    decision=action,
                    occurred_at_ms=now,
                    payload={
                        "action": action,
                        "package_hash": package_hash,
                        "package_id": package_id,
                        "skill_name": skill_name,
                        "version": version,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                    (skill_name,),
                ).fetchone()
                assert row is not None
                return _pointer_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("activation_write_failed") from None

    def clear_pointer(
        self,
        skill_name: str,
        *,
        status: str,
        actor: str = "user",
    ) -> ActiveVersionRecord:
        """Atomically deactivate/revoke the pointer (effective next lookup)."""
        _validate_actor(actor)
        if status not in {"deactivated", "revoked"}:
            raise IncidentError("invalid_identifier")
        if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name):
            raise IncidentError("invalid_identifier")
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                    (skill_name,),
                ).fetchone()
                if existing is None:
                    raise IncidentError("skill_not_found")
                if str(existing["status"]) == status:
                    return _pointer_from_row(existing)
                if str(existing["status"]) != "active":
                    raise IncidentError("skill_not_found")
                connection.execute(
                    """
                    UPDATE skill_active_versions
                    SET status = ?, updated_at = ? WHERE skill_name = ?
                    """,
                    (status, now, skill_name),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_version_deactivated"
                    if status == "deactivated"
                    else "skill_version_revoked",
                    actor=actor,
                    subject_type="skill",
                    subject_id=skill_name,
                    decision=status,
                    occurred_at_ms=now,
                    payload={
                        "action": status,
                        "package_hash": str(existing["package_hash"]),
                        "package_id": str(existing["package_id"]),
                        "previous_status": "active",
                        "skill_name": skill_name,
                        "version": str(existing["version"]),
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                    (skill_name,),
                ).fetchone()
                assert row is not None
                return _pointer_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("activation_write_failed") from None

    def get_active_pointer(self, skill_name: str) -> ActiveVersionRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT * FROM skill_active_versions
                WHERE skill_name = ? AND status = 'active'
                """,
                (skill_name,),
            ).fetchone()
        return _pointer_from_row(row) if row is not None else None

    def get_pointer(self, skill_name: str) -> ActiveVersionRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                (skill_name,),
            ).fetchone()
        return _pointer_from_row(row) if row is not None else None

    def list_pointers(self, *, limit: int = 100) -> tuple[ActiveVersionRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM skill_active_versions
                ORDER BY skill_name, rowid LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return tuple(_pointer_from_row(row) for row in rows)

    def require_audit_intact(self) -> None:
        """Fail closed before starting an evaluation when the chain is broken."""
        self._chain.require_intact()

    def grant_state_sha256(self, *, skill_name: str, package_hash: str) -> str:
        """Hash all grant rows bound to one skill package (empty when none exist)."""
        if not isinstance(skill_name, str) or not re.fullmatch(
            r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name
        ):
            raise IncidentError("invalid_identifier")
        if not isinstance(package_hash, str) or not _HASH_RE.fullmatch(package_hash):
            raise IncidentError("invalid_identifier")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT id, skill_name, package_id, package_hash, version, principal,
                       capabilities_json, status, expires_at, policy_version,
                       policy_hash, created_at, updated_at, revoked_at
                FROM skill_grants
                WHERE skill_name = ? AND package_hash = ?
                ORDER BY id
                """,
                (skill_name, package_hash),
            ).fetchall()
        return canonical_grant_state_sha256([dict(row) for row in rows])

    def get_consumed_skill_activation_approval(
        self,
        *,
        skill_name: str,
        package_id: str,
        package_hash: str,
        version: str,
    ) -> ApprovalRecord | None:
        """Return the latest consumed A5 activation approval for one active package."""
        if (
            not isinstance(skill_name, str)
            or not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name)
            or not _PACKAGE_ID_RE.fullmatch(package_id)
            or not _HASH_RE.fullmatch(package_hash)
            or not isinstance(version, str)
            or not re.fullmatch(r"^\d+\.\d+\.\d+$", version)
        ):
            raise IncidentError("invalid_identifier")
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT * FROM approvals
                WHERE action = 'skill.install' AND risk_class = 'A5'
                  AND status = 'consumed' AND skill_package_id = ?
                  AND skill_package_hash = ? AND skill_name = ? AND skill_version = ?
                ORDER BY consumed_at DESC, rowid DESC LIMIT 1
                """,
                (package_id, package_hash, skill_name, version),
            ).fetchone()
        if row is None:
            return None
        from eis.storage.approvals import _from_row

        return _from_row(row)

    def record_skill_execution_start(
        self, draft: SkillExecutionStart, *, actor: str = "user"
    ) -> SkillExecutionRecord:
        """Append one content-free execution start event atomically with audit."""
        _validate_actor(actor)
        validate_execution_start(draft)
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    """
                    SELECT 1 FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'started'
                    """,
                    (draft.invocation_id,),
                ).fetchone()
                if existing is not None:
                    raise SkillRuntimeError("execution_write_failed")
                connection.execute(
                    """
                    INSERT INTO skill_execution_events
                        (id, invocation_id, phase, skill_name, version, package_id,
                         package_hash, evaluation_id, approval_id, principal, project_id,
                         effective_capability_hash, policy_decision_id, policy_version,
                         policy_hash, harness_version, validator_version, image_digest,
                         seccomp_profile_hash, sandbox_profile_version, entrypoint_sha256,
                         status, reason_code, started_at, ended_at, duration_ms, exit_code,
                         stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes)
                    VALUES (?, ?, 'started', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            ?, 'running', NULL, ?, NULL, NULL, NULL, NULL, NULL, 0, 0)
                    """,
                    (
                        f"sxe_{uuid.uuid4().hex}",
                        draft.invocation_id,
                        draft.skill_name,
                        draft.version,
                        draft.package_id,
                        draft.package_hash,
                        draft.evaluation_id,
                        draft.approval_id,
                        draft.principal,
                        draft.project_id,
                        draft.effective_capability_hash,
                        draft.policy_decision_id,
                        draft.policy_version,
                        draft.policy_hash,
                        draft.harness_version,
                        draft.validator_version,
                        draft.image_digest,
                        draft.seccomp_profile_hash,
                        draft.sandbox_profile_version,
                        draft.entrypoint_sha256,
                        draft.started_at_ms,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_execution_started",
                    actor=actor,
                    subject_type="skill_execution",
                    subject_id=draft.invocation_id,
                    decision="running",
                    occurred_at_ms=draft.started_at_ms,
                    payload={
                        "approval_id": draft.approval_id,
                        "effective_capability_hash": draft.effective_capability_hash,
                        "entrypoint_sha256": draft.entrypoint_sha256,
                        "evaluation_id": draft.evaluation_id,
                        "harness_version": draft.harness_version,
                        "image_digest": draft.image_digest,
                        "package_hash": draft.package_hash,
                        "package_id": draft.package_id,
                        "policy_decision_id": draft.policy_decision_id,
                        "policy_hash": draft.policy_hash,
                        "policy_version": draft.policy_version,
                        "principal": draft.principal,
                        "project_id": draft.project_id,
                        "run_id": draft.invocation_id,
                        "sandbox_profile_version": draft.sandbox_profile_version,
                        "seccomp_profile_hash": draft.seccomp_profile_hash,
                        "skill_name": draft.skill_name,
                        "started_at_ms": draft.started_at_ms,
                        "status": "running",
                        "validator_version": draft.validator_version,
                        "version": draft.version,
                    },
                )
                row = connection.execute(
                    """
                    SELECT * FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'started'
                    """,
                    (draft.invocation_id,),
                ).fetchone()
                assert row is not None
                return _execution_record_from_rows(row, None)
        except SkillRuntimeError:
            raise
        except sqlite3.IntegrityError:
            raise SkillRuntimeError("execution_write_failed") from None

    def record_skill_execution_terminal(
        self, invocation_id: str, finish: SkillExecutionFinish, *, actor: str = "user"
    ) -> SkillExecutionRecord:
        """Append one terminal execution event atomically with audit."""
        _validate_actor(actor)
        if not isinstance(invocation_id, str) or not re.fullmatch(
            r"^run_[0-9a-f]{32}$", invocation_id
        ):
            raise SkillRuntimeError("execution_not_found")
        try:
            with self._database.session(immediate=True) as connection:
                start_row = connection.execute(
                    """
                    SELECT * FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'started'
                    """,
                    (invocation_id,),
                ).fetchone()
                if start_row is None:
                    raise SkillRuntimeError("execution_not_found")
                start_draft = _execution_start_from_row(start_row)
                validate_execution_finish(start_draft, finish)
                existing = connection.execute(
                    """
                    SELECT * FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'terminated'
                    """,
                    (invocation_id,),
                ).fetchone()
                if existing is not None:
                    if (
                        str(existing["status"]) == finish.status
                        and str(existing["reason_code"]) == finish.reason_code
                        and int(existing["ended_at"]) == finish.ended_at_ms
                        and int(existing["duration_ms"]) == finish.duration_ms
                        and existing["exit_code"] == finish.exit_code
                        and existing["stdout_sha256"] == finish.stdout_sha256
                        and existing["stderr_sha256"] == finish.stderr_sha256
                        and int(existing["stdout_bytes"]) == finish.stdout_bytes
                        and int(existing["stderr_bytes"]) == finish.stderr_bytes
                    ):
                        return _execution_record_from_rows(start_row, existing)
                    raise SkillRuntimeError("execution_already_terminated")
                terminal_id = f"sxe_{uuid.uuid4().hex}"
                connection.execute(
                    """
                    INSERT INTO skill_execution_events
                        (id, invocation_id, phase, skill_name, version, package_id,
                         package_hash, evaluation_id, approval_id, principal, project_id,
                         effective_capability_hash, policy_decision_id, policy_version,
                         policy_hash, harness_version, validator_version, image_digest,
                         seccomp_profile_hash, sandbox_profile_version, entrypoint_sha256,
                         status, reason_code, started_at, ended_at, duration_ms, exit_code,
                         stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes)
                    VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        terminal_id,
                        invocation_id,
                        str(start_row["skill_name"]),
                        str(start_row["version"]),
                        str(start_row["package_id"]),
                        str(start_row["package_hash"]),
                        str(start_row["evaluation_id"]),
                        str(start_row["approval_id"]),
                        str(start_row["principal"]),
                        start_row["project_id"],
                        str(start_row["effective_capability_hash"]),
                        str(start_row["policy_decision_id"]),
                        str(start_row["policy_version"]),
                        str(start_row["policy_hash"]),
                        str(start_row["harness_version"]),
                        str(start_row["validator_version"]),
                        str(start_row["image_digest"]),
                        str(start_row["seccomp_profile_hash"]),
                        str(start_row["sandbox_profile_version"]),
                        str(start_row["entrypoint_sha256"]),
                        finish.status,
                        finish.reason_code,
                        int(start_row["started_at"]),
                        finish.ended_at_ms,
                        finish.duration_ms,
                        finish.exit_code,
                        finish.stdout_sha256,
                        finish.stderr_sha256,
                        finish.stdout_bytes,
                        finish.stderr_bytes,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_execution_terminated",
                    actor=actor,
                    subject_type="skill_execution",
                    subject_id=invocation_id,
                    decision=finish.status,
                    occurred_at_ms=finish.ended_at_ms,
                    payload={
                        "approval_id": str(start_row["approval_id"]),
                        "duration_ms": finish.duration_ms,
                        "effective_capability_hash": str(start_row["effective_capability_hash"]),
                        "ended_at_ms": finish.ended_at_ms,
                        "entrypoint_sha256": str(start_row["entrypoint_sha256"]),
                        "evaluation_id": str(start_row["evaluation_id"]),
                        "exit_code": finish.exit_code,
                        "image_digest": str(start_row["image_digest"]),
                        "package_hash": str(start_row["package_hash"]),
                        "package_id": str(start_row["package_id"]),
                        "policy_decision_id": str(start_row["policy_decision_id"]),
                        "policy_hash": str(start_row["policy_hash"]),
                        "policy_version": str(start_row["policy_version"]),
                        "principal": str(start_row["principal"]),
                        "project_id": start_row["project_id"],
                        "reason_code": finish.reason_code,
                        "run_id": invocation_id,
                        "seccomp_profile_hash": str(start_row["seccomp_profile_hash"]),
                        "skill_name": str(start_row["skill_name"]),
                        "started_at_ms": int(start_row["started_at"]),
                        "status": finish.status,
                        "stderr_bytes": finish.stderr_bytes,
                        "stderr_sha256": finish.stderr_sha256,
                        "stdout_bytes": finish.stdout_bytes,
                        "stdout_sha256": finish.stdout_sha256,
                        "version": str(start_row["version"]),
                    },
                )
                terminal_row = connection.execute(
                    """
                    SELECT * FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'terminated'
                    """,
                    (invocation_id,),
                ).fetchone()
                assert terminal_row is not None
                return _execution_record_from_rows(start_row, terminal_row)
        except SkillRuntimeError:
            raise
        except sqlite3.IntegrityError:
            raise SkillRuntimeError("execution_write_failed") from None

    def get_skill_execution(self, invocation_id: str) -> SkillExecutionRecord | None:
        if not isinstance(invocation_id, str) or not re.fullmatch(
            r"^run_[0-9a-f]{32}$", invocation_id
        ):
            return None
        with self._database.session() as connection:
            return self._fetch_execution(connection, invocation_id)

    def _fetch_execution(
        self, connection: sqlite3.Connection, invocation_id: str
    ) -> SkillExecutionRecord | None:
        start = connection.execute(
            """
            SELECT * FROM skill_execution_events
            WHERE invocation_id = ? AND phase = 'started'
            """,
            (invocation_id,),
        ).fetchone()
        if start is None:
            return None
        terminal = connection.execute(
            """
            SELECT * FROM skill_execution_events
            WHERE invocation_id = ? AND phase = 'terminated'
            """,
            (invocation_id,),
        ).fetchone()
        return _execution_record_from_rows(start, terminal)

    def list_skill_executions(self, *, limit: int = 100) -> tuple[SkillExecutionRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM skill_execution_events
                WHERE phase = 'started'
                ORDER BY started_at DESC, id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            records: list[SkillExecutionRecord] = []
            for row in rows:
                terminal = connection.execute(
                    """
                    SELECT * FROM skill_execution_events
                    WHERE invocation_id = ? AND phase = 'terminated'
                    """,
                    (str(row["invocation_id"]),),
                ).fetchone()
                records.append(_execution_record_from_rows(row, terminal))
        return tuple(records)

    def reconcile_unverified_skill_executions(
        self, *, actor: str = "system", now_ms: int | None = None
    ) -> tuple[SkillExecutionRecord, ...]:
        """Mark orphan starts execution_unverified; never re-execute anything."""
        _validate_actor(actor)
        now = _now_ms() if now_ms is None else now_ms
        if isinstance(now, bool) or not isinstance(now, int) or now < 1:
            raise SkillRuntimeError("invalid_time")
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT s.* FROM skill_execution_events s
                WHERE s.phase = 'started'
                  AND NOT EXISTS (
                      SELECT 1 FROM skill_execution_events t
                      WHERE t.invocation_id = s.invocation_id AND t.phase = 'terminated'
                  )
                ORDER BY s.started_at, s.id
                """
            ).fetchall()
        reconciled: list[SkillExecutionRecord] = []
        for row in rows:
            started = int(row["started_at"])
            ended = max(started, now)
            duration = min(3600000, max(0, ended - started))
            finish = SkillExecutionFinish(
                status="execution_unverified",
                reason_code="execution_unverified",
                ended_at_ms=ended,
                duration_ms=duration,
            )
            reconciled.append(
                self.record_skill_execution_terminal(str(row["invocation_id"]), finish, actor=actor)
            )
        return tuple(reconciled)

    def activate_executable_with_approval(
        self,
        *,
        approval_id: str,
        confirmed_digest: str,
        package_id: str,
        package_hash: str,
        skill_name: str,
        version: str,
        evaluation_id: str,
        actor: str = "user",
    ) -> ActiveVersionRecord:
        """Atomically consume an approved A5 gate and activate the executable pointer."""
        from eis.storage.approvals import _from_row

        if not re.fullmatch(r"^apr_[0-9a-f]{32}$", approval_id):
            raise SkillActivationError("approval_not_found")
        if not _HASH_RE.fullmatch(confirmed_digest):
            raise SkillActivationError("approval_digest_mismatch")
        if (
            not _PACKAGE_ID_RE.fullmatch(package_id)
            or not _HASH_RE.fullmatch(package_hash)
            or not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name)
            or not re.fullmatch(r"^\d+\.\d+\.\d+$", version)
            or not 1 <= len(evaluation_id) <= 128
        ):
            raise SkillActivationError("invalid_identifier")
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE id = ?", (approval_id,)
                ).fetchone()
                if row is None:
                    raise SkillActivationError("approval_not_found")
                record = _from_row(row)
                if record.action != "skill.install" or record.risk_class != "A5":
                    raise SkillActivationError("approval_action_invalid")
                if record.status != "approved":
                    status_code = {
                        "pending": "approval_not_approved",
                        "rejected": "approval_rejected",
                        "revoked": "approval_revoked",
                        "expired": "approval_expired",
                        "consumed": "approval_already_consumed",
                    }.get(record.status, "approval_not_approved")
                    raise SkillActivationError(status_code)
                if record.expires_at_ms <= now:
                    raise SkillActivationError("approval_expired")
                try:
                    expected_digest = skill_activation_digest_from_record(record)
                except ApprovalError:
                    raise SkillActivationError("stored_approval_binding_invalid") from None
                if not hmac.compare_digest(
                    record.request_digest, expected_digest
                ) or not hmac.compare_digest(record.request_digest, confirmed_digest):
                    raise SkillActivationError("approval_digest_mismatch")
                if (
                    record.skill_package_id != package_id
                    or record.skill_package_hash != package_hash
                    or record.skill_name != skill_name
                    or record.skill_version != version
                    or record.evaluation_id != evaluation_id
                ):
                    raise SkillActivationError("stored_approval_binding_invalid")
                package = connection.execute(
                    "SELECT * FROM skill_packages WHERE id = ?", (package_id,)
                ).fetchone()
                requested_json = json.dumps(
                    {"capabilities": sorted(record.requested_capabilities)},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                if (
                    package is None
                    or str(package["package_hash"]) != package_hash
                    or str(package["name"]) != skill_name
                    or str(package["version"]) != version
                    or str(package["trust_class"]) != "quarantined-executable"
                    or str(package["status"]) != "quarantined"
                    or str(package["capabilities_json"]) != requested_json
                ):
                    raise SkillActivationError("approval_package_changed")
                evaluation = connection.execute(
                    "SELECT * FROM skill_evaluations WHERE id = ?", (evaluation_id,)
                ).fetchone()
                if (
                    evaluation is None
                    or str(evaluation["package_id"]) != package_id
                    or str(evaluation["package_hash"]) != package_hash
                    or str(evaluation["skill_name"]) != skill_name
                    or str(evaluation["version"]) != version
                    or str(evaluation["entrypoint_sha256"]) != record.entrypoint_sha256
                    or str(evaluation["harness_version"]) != record.harness_version
                    or str(evaluation["validator_version"]) != record.validator_version
                    or str(evaluation["image_digest"]) != record.image_digest
                    or str(evaluation["seccomp_profile_hash"]) != record.seccomp_profile_hash
                    or str(evaluation["sandbox_profile_version"]) != record.sandbox_profile_version
                    or str(evaluation["result"]) != "passed"
                    or evaluation["reason_code"] is not None
                    or bool(evaluation["timed_out"])
                    or bool(evaluation["truncated"])
                ):
                    raise SkillActivationError("approval_evaluation_changed")
                grants = connection.execute(
                    """
                    SELECT id, skill_name, package_id, package_hash, version, principal,
                           capabilities_json, status, expires_at, policy_version,
                           policy_hash, created_at, updated_at, revoked_at
                    FROM skill_grants
                    WHERE skill_name = ? AND package_hash = ?
                    ORDER BY id
                    """,
                    (skill_name, package_hash),
                ).fetchall()
                if not hmac.compare_digest(
                    record.grant_state_sha256 or "",
                    canonical_grant_state_sha256([dict(item) for item in grants]),
                ):
                    raise SkillActivationError("approval_grant_changed")
                cursor = connection.execute(
                    "UPDATE approvals SET status = 'consumed', consumed_at = ? "
                    "WHERE id = ? AND status = 'approved'",
                    (now, approval_id),
                )
                if cursor.rowcount != 1:
                    raise SkillActivationError("approval_state_changed")
                existing = connection.execute(
                    "SELECT * FROM skill_active_versions WHERE skill_name = ?",
                    (skill_name,),
                ).fetchone()
                if existing is None:
                    action = "activated"
                    connection.execute(
                        """
                        INSERT INTO skill_active_versions
                            (skill_name, package_id, package_hash, version, status,
                             created_at, updated_at)
                        VALUES (?, ?, ?, ?, 'active', ?, ?)
                        """,
                        (skill_name, package_id, package_hash, version, now, now),
                    )
                else:
                    same_active = (
                        str(existing["status"]) == "active"
                        and str(existing["package_id"]) == package_id
                        and str(existing["package_hash"]) == package_hash
                        and str(existing["version"]) == version
                    )
                    action = (
                        "activated"
                        if same_active or str(existing["status"]) != "active"
                        else "switched"
                    )
                    connection.execute(
                        """
                        UPDATE skill_active_versions
                        SET package_id = ?, package_hash = ?, version = ?,
                            status = 'active', updated_at = ?
                        WHERE skill_name = ?
                        """,
                        (package_id, package_hash, version, now, skill_name),
                    )
                self._chain.append_in(
                    connection,
                    event_type="approval_consumed",
                    actor=actor,
                    subject_type="approval",
                    subject_id=approval_id,
                    decision="consume",
                    occurred_at_ms=now,
                    payload={
                        "approval_id": approval_id,
                        "request_digest": record.request_digest,
                        "resource": record.resource,
                        "action": "skill.install",
                        "risk_class": "A5",
                        "package_id": package_id,
                        "package_hash": package_hash,
                        "skill_name": skill_name,
                        "version": version,
                        "evaluation_id": evaluation_id,
                        "image_digest": record.image_digest,
                        "seccomp_profile_hash": record.seccomp_profile_hash,
                    },
                )
                self._chain.append_in(
                    connection,
                    event_type=(
                        "skill_version_activated"
                        if action == "activated"
                        else "skill_version_switched"
                    ),
                    actor=actor,
                    subject_type="skill",
                    subject_id=skill_name,
                    decision=action,
                    occurred_at_ms=now,
                    payload={
                        "action": action,
                        "approval_id": approval_id,
                        "package_hash": package_hash,
                        "package_id": package_id,
                        "risk_class": "A5",
                        "skill_name": skill_name,
                        "version": version,
                    },
                )
        except SkillActivationError:
            raise
        except sqlite3.IntegrityError:
            raise SkillActivationError("activation_write_failed") from None
        pointer = self.get_active_pointer(skill_name)
        if pointer is None:
            raise SkillActivationError("activation_write_failed")
        return pointer

    def get_evaluation_for_binding(
        self,
        *,
        package_id: str,
        package_hash: str,
        harness_version: str,
        validator_version: str,
        image_digest: str,
        seccomp_profile_hash: str,
        sandbox_profile_version: str,
    ) -> EvaluationRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT * FROM skill_evaluations
                WHERE package_id = ? AND package_hash = ? AND harness_version = ?
                  AND validator_version = ? AND image_digest = ?
                  AND seccomp_profile_hash = ? AND sandbox_profile_version = ?
                """,
                (
                    package_id,
                    package_hash,
                    harness_version,
                    validator_version,
                    image_digest,
                    seccomp_profile_hash,
                    sandbox_profile_version,
                ),
            ).fetchone()
        return _evaluation_from_row(row) if row is not None else None

    def record_evaluation(self, draft: EvaluationDraft, *, actor: str = "user") -> EvaluationRecord:
        """Persist one evaluation atomically with its content-free audit event."""
        _validate_actor(actor)
        _validate_evaluation_draft(draft)
        now = _now_ms()
        try:
            with self._database.session(immediate=True) as connection:
                existing = connection.execute(
                    """
                    SELECT * FROM skill_evaluations
                    WHERE package_id = ? AND package_hash = ? AND harness_version = ?
                      AND validator_version = ? AND image_digest = ?
                      AND seccomp_profile_hash = ? AND sandbox_profile_version = ?
                    """,
                    (
                        draft.package_id,
                        draft.package_hash,
                        draft.harness_version,
                        draft.validator_version,
                        draft.image_digest,
                        draft.seccomp_profile_hash,
                        draft.sandbox_profile_version,
                    ),
                ).fetchone()
                if existing is not None:
                    return _evaluation_from_row(existing)
                evaluation_id = f"evl_{uuid.uuid4().hex}"
                connection.execute(
                    """
                    INSERT INTO skill_evaluations
                        (id, package_id, package_hash, skill_name, version,
                         entrypoint_sha256, harness_version, validator_version,
                         image_digest, seccomp_profile_hash, sandbox_profile_version,
                         result, reason_code, exit_code, timed_out, truncated,
                         duration_ms, stdout_sha256, stderr_sha256, stdout_bytes,
                         stderr_bytes, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evaluation_id,
                        draft.package_id,
                        draft.package_hash,
                        draft.skill_name,
                        draft.version,
                        draft.entrypoint_sha256,
                        draft.harness_version,
                        draft.validator_version,
                        draft.image_digest,
                        draft.seccomp_profile_hash,
                        draft.sandbox_profile_version,
                        draft.result,
                        draft.reason_code,
                        draft.exit_code,
                        1 if draft.timed_out else 0,
                        1 if draft.truncated else 0,
                        draft.duration_ms,
                        draft.stdout_sha256,
                        draft.stderr_sha256,
                        draft.stdout_bytes,
                        draft.stderr_bytes,
                        now,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="skill_t2_evaluation_recorded",
                    actor=actor,
                    subject_type="skill_evaluation",
                    subject_id=evaluation_id,
                    decision=draft.result,
                    occurred_at_ms=now,
                    payload={
                        "duration_ms": draft.duration_ms,
                        "entrypoint_sha256": draft.entrypoint_sha256,
                        "evaluation_id": evaluation_id,
                        "exit_code": draft.exit_code,
                        "harness_version": draft.harness_version,
                        "image_digest": draft.image_digest,
                        "package_hash": draft.package_hash,
                        "package_id": draft.package_id,
                        "reason_code": draft.reason_code,
                        "result": draft.result,
                        "sandbox_profile_version": draft.sandbox_profile_version,
                        "seccomp_profile_hash": draft.seccomp_profile_hash,
                        "skill_name": draft.skill_name,
                        "stderr_sha256": draft.stderr_sha256,
                        "stdout_sha256": draft.stdout_sha256,
                        "timed_out": draft.timed_out,
                        "truncated": draft.truncated,
                        "validator_version": draft.validator_version,
                        "version": draft.version,
                    },
                )
                row = connection.execute(
                    "SELECT * FROM skill_evaluations WHERE id = ?", (evaluation_id,)
                ).fetchone()
                assert row is not None
                return _evaluation_from_row(row)
        except IncidentError:
            raise
        except sqlite3.IntegrityError:
            raise IncidentError("evaluation_write_failed") from None

    def get_evaluation(self, evaluation_id: str) -> EvaluationRecord:
        if not isinstance(evaluation_id, str) or not _EVALUATION_ID_RE.fullmatch(evaluation_id):
            raise IncidentError("evaluation_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_evaluations WHERE id = ?", (evaluation_id,)
            ).fetchone()
        if row is None:
            raise IncidentError("evaluation_not_found")
        return _evaluation_from_row(row)

    def list_evaluations(
        self, *, package_id: str | None = None, limit: int = 20
    ) -> tuple[EvaluationRecord, ...]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise IncidentError("invalid_limit")
        if package_id is not None and (
            not isinstance(package_id, str) or not _PACKAGE_ID_RE.fullmatch(package_id)
        ):
            raise IncidentError("invalid_identifier")
        with self._database.session() as connection:
            if package_id is None:
                rows = connection.execute(
                    """
                    SELECT * FROM skill_evaluations
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM skill_evaluations WHERE package_id = ?
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                    """,
                    (package_id, limit),
                ).fetchall()
        return tuple(_evaluation_from_row(row) for row in rows)


def _validate_evaluation_draft(draft: EvaluationDraft) -> None:
    if not _PACKAGE_ID_RE.fullmatch(draft.package_id):
        raise IncidentError("invalid_evaluation")
    if not _HASH_RE.fullmatch(draft.package_hash):
        raise IncidentError("invalid_evaluation")
    if not _HASH_RE.fullmatch(draft.entrypoint_sha256):
        raise IncidentError("invalid_evaluation")
    for value in (
        draft.harness_version,
        draft.validator_version,
        draft.sandbox_profile_version,
    ):
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 64
            or any(character in value for character in "\x00\r\n")
        ):
            raise IncidentError("invalid_evaluation")
    if draft.skill_name is not None and (
        not isinstance(draft.skill_name, str) or len(draft.skill_name) > 64
    ):
        raise IncidentError("invalid_evaluation")
    if draft.version is not None and (
        not isinstance(draft.version, str) or len(draft.version) > 32
    ):
        raise IncidentError("invalid_evaluation")
    if not _HASH_PREFIXED_RE.fullmatch(draft.image_digest) or not _HASH_PREFIXED_RE.fullmatch(
        draft.seccomp_profile_hash
    ):
        raise IncidentError("invalid_evaluation")
    if draft.result not in {"passed", "failed"}:
        raise IncidentError("invalid_evaluation")
    if draft.reason_code is not None and draft.reason_code not in REASON_CODES:
        raise IncidentError("invalid_evaluation")
    if (draft.result == "passed") != (draft.reason_code is None):
        raise IncidentError("invalid_evaluation")
    if draft.exit_code is not None and (
        isinstance(draft.exit_code, bool)
        or not isinstance(draft.exit_code, int)
        or not -256 <= draft.exit_code <= 65535
    ):
        raise IncidentError("invalid_evaluation")
    if not isinstance(draft.timed_out, bool) or not isinstance(draft.truncated, bool):
        raise IncidentError("invalid_evaluation")
    if (
        isinstance(draft.duration_ms, bool)
        or not isinstance(draft.duration_ms, int)
        or not 0 <= draft.duration_ms <= 3_600_000
    ):
        raise IncidentError("invalid_evaluation")
    if not _HASH_RE.fullmatch(draft.stdout_sha256) or not _HASH_RE.fullmatch(draft.stderr_sha256):
        raise IncidentError("invalid_evaluation")
    for size in (draft.stdout_bytes, draft.stderr_bytes):
        if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= 65_536:
            raise IncidentError("invalid_evaluation")


def _evaluation_from_row(row: sqlite3.Row) -> EvaluationRecord:
    return EvaluationRecord(
        evaluation_id=str(row["id"]),
        package_id=str(row["package_id"]),
        package_hash=str(row["package_hash"]),
        skill_name=str(row["skill_name"]) if row["skill_name"] is not None else None,
        version=str(row["version"]) if row["version"] is not None else None,
        entrypoint_sha256=str(row["entrypoint_sha256"]),
        harness_version=str(row["harness_version"]),
        validator_version=str(row["validator_version"]),
        image_digest=str(row["image_digest"]),
        seccomp_profile_hash=str(row["seccomp_profile_hash"]),
        sandbox_profile_version=str(row["sandbox_profile_version"]),
        result=cast(Literal["passed", "failed"], str(row["result"])),
        reason_code=(
            cast(ReasonCode, str(row["reason_code"])) if row["reason_code"] is not None else None
        ),
        exit_code=int(row["exit_code"]) if row["exit_code"] is not None else None,
        timed_out=bool(row["timed_out"]),
        truncated=bool(row["truncated"]),
        duration_ms=int(row["duration_ms"]),
        stdout_sha256=str(row["stdout_sha256"]),
        stderr_sha256=str(row["stderr_sha256"]),
        stdout_bytes=int(row["stdout_bytes"]),
        stderr_bytes=int(row["stderr_bytes"]),
        created_at_ms=int(row["created_at"]),
    )


def _validate_grant_draft(draft: GrantDraft) -> None:
    if not _HASH_RE.fullmatch(draft.package_hash) or not _HASH_RE.fullmatch(draft.policy_hash):
        raise IncidentError("invalid_grant")
    if not draft.capabilities or len(draft.capabilities) > 20:
        raise IncidentError("invalid_grant")
    if len(set(draft.capabilities)) != len(draft.capabilities):
        raise IncidentError("invalid_grant")


def _grant_from_row(row: sqlite3.Row) -> GrantRecord:
    try:
        parsed = json.loads(str(row["capabilities_json"]))
    except (TypeError, json.JSONDecodeError):
        raise IncidentError("grant_invalid") from None
    capabilities = parsed.get("capabilities") if isinstance(parsed, dict) else None
    if not isinstance(capabilities, list) or any(not isinstance(c, str) for c in capabilities):
        raise IncidentError("grant_invalid")
    return GrantRecord(
        grant_id=str(row["id"]),
        skill_name=str(row["skill_name"]),
        package_id=str(row["package_id"]),
        package_hash=str(row["package_hash"]),
        version=str(row["version"]),
        principal=str(row["principal"]),
        capabilities=tuple(capabilities),
        status=cast(Literal["active", "revoked"], str(row["status"])),
        expires_at_ms=int(row["expires_at"]),
        policy_version=str(row["policy_version"]),
        policy_hash=str(row["policy_hash"]),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
        revoked_at_ms=int(row["revoked_at"]) if row["revoked_at"] is not None else None,
    )


def _pointer_from_row(row: sqlite3.Row) -> ActiveVersionRecord:
    return ActiveVersionRecord(
        skill_name=str(row["skill_name"]),
        package_id=str(row["package_id"]),
        package_hash=str(row["package_hash"]),
        version=str(row["version"]),
        status=cast(Literal["active", "deactivated", "revoked"], str(row["status"])),
        created_at_ms=int(row["created_at"]),
        updated_at_ms=int(row["updated_at"]),
    )


def _execution_start_from_row(row: sqlite3.Row) -> SkillExecutionStart:
    return SkillExecutionStart(
        invocation_id=str(row["invocation_id"]),
        skill_name=str(row["skill_name"]),
        version=str(row["version"]),
        package_id=str(row["package_id"]),
        package_hash=str(row["package_hash"]),
        evaluation_id=str(row["evaluation_id"]),
        approval_id=str(row["approval_id"]),
        principal=str(row["principal"]),
        project_id=(str(row["project_id"]) if row["project_id"] is not None else None),
        effective_capability_hash=str(row["effective_capability_hash"]),
        policy_decision_id=str(row["policy_decision_id"]),
        policy_version=str(row["policy_version"]),
        policy_hash=str(row["policy_hash"]),
        harness_version=str(row["harness_version"]),
        validator_version=str(row["validator_version"]),
        image_digest=str(row["image_digest"]),
        seccomp_profile_hash=str(row["seccomp_profile_hash"]),
        sandbox_profile_version=str(row["sandbox_profile_version"]),
        entrypoint_sha256=str(row["entrypoint_sha256"]),
        started_at_ms=int(row["started_at"]),
    )


def _execution_record_from_rows(
    start: sqlite3.Row, terminal: sqlite3.Row | None
) -> SkillExecutionRecord:
    status: ExecutionStatus = (
        cast(ExecutionStatus, str(terminal["status"])) if terminal is not None else "running"
    )
    return SkillExecutionRecord(
        invocation_id=str(start["invocation_id"]),
        skill_name=str(start["skill_name"]),
        version=str(start["version"]),
        package_id=str(start["package_id"]),
        package_hash=str(start["package_hash"]),
        evaluation_id=str(start["evaluation_id"]),
        approval_id=str(start["approval_id"]),
        principal=str(start["principal"]),
        project_id=str(start["project_id"]) if start["project_id"] is not None else None,
        effective_capability_hash=str(start["effective_capability_hash"]),
        policy_decision_id=str(start["policy_decision_id"]),
        policy_version=str(start["policy_version"]),
        policy_hash=str(start["policy_hash"]),
        harness_version=str(start["harness_version"]),
        validator_version=str(start["validator_version"]),
        image_digest=str(start["image_digest"]),
        seccomp_profile_hash=str(start["seccomp_profile_hash"]),
        sandbox_profile_version=str(start["sandbox_profile_version"]),
        entrypoint_sha256=str(start["entrypoint_sha256"]),
        status=status,
        reason_code=(
            str(terminal["reason_code"])
            if terminal is not None and terminal["reason_code"] is not None
            else None
        ),
        started_at_ms=int(start["started_at"]),
        ended_at_ms=int(terminal["ended_at"]) if terminal is not None else None,
        duration_ms=int(terminal["duration_ms"]) if terminal is not None else None,
        exit_code=int(terminal["exit_code"])
        if terminal and terminal["exit_code"] is not None
        else None,
        stdout_sha256=str(terminal["stdout_sha256"])
        if terminal and terminal["stdout_sha256"] is not None
        else None,
        stderr_sha256=str(terminal["stderr_sha256"])
        if terminal and terminal["stderr_sha256"] is not None
        else None,
        stdout_bytes=int(terminal["stdout_bytes"]) if terminal is not None else 0,
        stderr_bytes=int(terminal["stderr_bytes"]) if terminal is not None else 0,
    )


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
