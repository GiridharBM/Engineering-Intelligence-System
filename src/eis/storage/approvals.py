# SPDX-License-Identifier: Apache-2.0

"""Durable approval lifecycle with hash-bound, single-use consumption."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast

from eis.core.approvals import (
    ApprovalError,
    ApprovalRecord,
    ApprovalStatus,
    approval_digest,
    content_hash,
    skill_activation_digest,
    skill_activation_digest_from_record,
)
from eis.core.skill_activation import grant_state_sha256
from eis.policy import PolicyDecision
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

_SKILL_ACTIVATION_ACTION = "skill.install"
_SKILL_ACTIVATION_RISK_CLASS = "A5"
_SKILL_ACTIVATION_TTL_MAX_SECONDS = 600
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,2}$")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PREFIXED_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AGENT_PRINCIPAL_RE = re.compile(r"^agent:[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


@dataclass(frozen=True)
class ExecutionRun:
    run_id: str
    exit_code: int | None
    backup_id: str | None


class ApprovalStore:
    """Persist private approval material and chain only content-free metadata."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        self._chain = AuditChainStore(database)

    def request_write(
        self,
        *,
        decision: PolicyDecision,
        task_id: str | None = None,
        on_behalf_of: str,
        resource: str,
        project_root_hash: str,
        expected_sha256: str | None,
        new_sha256: str,
        diff_text: str,
        new_content: str,
        summary: str,
        ttl_seconds: int = 1800,
    ) -> ApprovalRecord:
        if decision.effect != "allow" or decision.principal.canonical != "user":
            raise ApprovalError("an allowed user policy decision is required")
        if decision.action.name != "project.write" or decision.resource.canonical != resource:
            raise ApprovalError("policy decision does not match the requested write")
        if not on_behalf_of.startswith("agent:") or not on_behalf_of[6:]:
            raise ApprovalError("delegated write requires an agent principal")
        if len(new_sha256) != 64 or (expected_sha256 is not None and len(expected_sha256) != 64):
            raise ApprovalError("invalid content digest")
        if len(project_root_hash) != 64:
            raise ApprovalError("invalid project-root binding")
        if not 1 <= ttl_seconds <= 1800:
            raise ApprovalError("approval expiry must be between 1 and 1800 seconds")
        if not summary.strip() or len(summary) > 500:
            raise ApprovalError("summary must contain 1 to 500 characters")
        if (
            len(diff_text.encode("utf-8")) > 2_000_000
            or len(new_content.encode("utf-8")) > 1_000_000
        ):
            raise ApprovalError("proposed write exceeds size limits")
        actual_new_hash = content_hash(new_content.encode("utf-8"))
        if not hmac.compare_digest(actual_new_hash, new_sha256):
            raise ApprovalError("proposed content digest does not match")

        now_ms = _now_ms()
        expires_at_ms = now_ms + ttl_seconds * 1000
        approval_id = f"apr_{uuid.uuid4().hex}"
        diff_sha256 = content_hash(diff_text.encode("utf-8"))
        digest = approval_digest(
            on_behalf_of=on_behalf_of,
            resource=resource,
            project_root_hash=project_root_hash,
            expected_sha256=expected_sha256,
            new_sha256=new_sha256,
            policy_decision_id=decision.decision_id,
            policy_version=decision.policy_version,
            expires_at_ms=expires_at_ms,
            summary=summary.strip(),
            diff_text=diff_text,
            task_id=task_id,
        )
        with self._database.session(immediate=True) as connection:
            if task_id is not None:
                task = connection.execute(
                    "SELECT t.state, t.principal, s.project_id FROM tasks t "
                    "JOIN sessions s ON s.id = t.session_id WHERE t.id = ?",
                    (task_id,),
                ).fetchone()
                resource_project = resource.partition(":")[2].partition("/")[0]
                if (
                    task is None
                    or task["state"] != "running"
                    or task["principal"] != on_behalf_of
                    or task["project_id"] != resource_project
                ):
                    raise ApprovalError("task binding does not match the write proposal")
            connection.execute(
                """INSERT INTO approvals
                   (id, task_id, action, on_behalf_of, resource, project_root_hash,
                    policy_decision_id, policy_version, policy_hash, expected_sha256,
                    new_sha256, diff_sha256, diff_text, new_content, summary, risk_class,
                    request_digest, status, requested_at, expires_at)
                   VALUES (?, ?, 'project.write', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                           'A3', ?, 'pending', ?, ?)""",
                (
                    approval_id,
                    task_id,
                    on_behalf_of,
                    resource,
                    project_root_hash,
                    decision.decision_id,
                    decision.policy_version,
                    decision.policy_hash,
                    expected_sha256,
                    new_sha256,
                    diff_sha256,
                    diff_text,
                    new_content,
                    summary.strip(),
                    digest,
                    now_ms,
                    expires_at_ms,
                ),
            )
            self._chain.append_in(
                connection,
                event_type="approval_requested",
                actor=on_behalf_of,
                subject_type="approval",
                subject_id=approval_id,
                decision="pending",
                occurred_at_ms=now_ms,
                payload={
                    "approval_id": approval_id,
                    "task_id": task_id,
                    "action": "project.write",
                    "resource": resource,
                    "project_root_hash": project_root_hash,
                    "policy_decision_id": decision.decision_id,
                    "risk_class": "A3",
                    "request_digest": digest,
                    "diff_sha256": diff_sha256,
                    "summary_sha256": content_hash(summary.strip().encode("utf-8")),
                    "expires_at_ms": expires_at_ms,
                },
            )
        return self.get(approval_id)  # type: ignore[return-value]

    def request_skill_activation(
        self,
        *,
        decision: PolicyDecision,
        on_behalf_of: str,
        resource: str,
        package_id: str,
        package_hash: str,
        skill_name: str,
        version: str,
        requested_capabilities: tuple[str, ...],
        effective_capabilities: tuple[str, ...],
        evaluation_id: str,
        entrypoint_sha256: str,
        harness_version: str,
        validator_version: str,
        image_digest: str,
        seccomp_profile_hash: str,
        sandbox_profile_version: str,
        ttl_seconds: int = _SKILL_ACTIVATION_TTL_MAX_SECONDS,
    ) -> ApprovalRecord:
        """Create a pending digest-bound A5 executable skill activation proposal."""
        if decision.effect != "allow" or decision.principal.canonical != "user":
            raise ApprovalError("an allowed user policy decision is required")
        if (
            decision.action.name != _SKILL_ACTIVATION_ACTION
            or decision.resource.canonical != resource
        ):
            raise ApprovalError("policy decision does not match the requested activation")
        if not isinstance(on_behalf_of, str) or not _AGENT_PRINCIPAL_RE.fullmatch(on_behalf_of):
            raise ApprovalError("activation approval requires an agent requester")
        if not _PACKAGE_ID_RE.fullmatch(package_id) or not _HASH_RE.fullmatch(package_hash):
            raise ApprovalError("invalid package binding")
        if not _SKILL_NAME_RE.fullmatch(skill_name) or not _VERSION_RE.fullmatch(version):
            raise ApprovalError("invalid skill binding")
        if resource != f"skill:{skill_name}@{version}":
            raise ApprovalError("activation resource does not match the skill version")
        if ttl_seconds < 1 or ttl_seconds > _SKILL_ACTIVATION_TTL_MAX_SECONDS:
            raise ApprovalError("approval expiry must be between 1 and 600 seconds")
        for capabilities in (requested_capabilities, effective_capabilities):
            if len(capabilities) > 20 or len(set(capabilities)) != len(capabilities):
                raise ApprovalError("invalid capability set")
            if any(not _CAPABILITY_RE.fullmatch(item) for item in capabilities):
                raise ApprovalError("invalid capability set")
        requested = tuple(sorted(requested_capabilities))
        effective = tuple(sorted(effective_capabilities))
        if not set(effective) <= set(requested):
            raise ApprovalError("effective capabilities must be a subset of requested")
        if (
            not _HASH_RE.fullmatch(entrypoint_sha256)
            or not _PREFIXED_HASH_RE.fullmatch(image_digest)
            or not _PREFIXED_HASH_RE.fullmatch(seccomp_profile_hash)
            or not 1 <= len(harness_version) <= 64
            or not 1 <= len(validator_version) <= 64
            or not 1 <= len(sandbox_profile_version) <= 64
            or not 1 <= len(evaluation_id) <= 128
        ):
            raise ApprovalError("invalid evaluation binding")
        summary = f"A5 skill activation {skill_name}@{version}"
        now_ms = _now_ms()
        expires_at_ms = now_ms + ttl_seconds * 1000
        approval_id = f"apr_{uuid.uuid4().hex}"
        requested_json = _capabilities_json(requested)
        effective_json = _capabilities_json(effective)
        try:
            with self._database.session(immediate=True) as connection:
                package = connection.execute(
                    "SELECT * FROM skill_packages WHERE id = ?", (package_id,)
                ).fetchone()
                if (
                    package is None
                    or str(package["package_hash"]) != package_hash
                    or str(package["name"]) != skill_name
                    or str(package["version"]) != version
                    or str(package["trust_class"]) != "quarantined-executable"
                    or str(package["status"]) != "quarantined"
                    or str(package["capabilities_json"]) != requested_json
                ):
                    raise ApprovalError("package binding is not eligible for activation")
                evaluation = connection.execute(
                    "SELECT * FROM skill_evaluations WHERE id = ?", (evaluation_id,)
                ).fetchone()
                if (
                    evaluation is None
                    or str(evaluation["package_id"]) != package_id
                    or str(evaluation["package_hash"]) != package_hash
                    or str(evaluation["skill_name"]) != skill_name
                    or str(evaluation["version"]) != version
                    or str(evaluation["entrypoint_sha256"]) != entrypoint_sha256
                    or str(evaluation["harness_version"]) != harness_version
                    or str(evaluation["validator_version"]) != validator_version
                    or str(evaluation["image_digest"]) != image_digest
                    or str(evaluation["seccomp_profile_hash"]) != seccomp_profile_hash
                    or str(evaluation["sandbox_profile_version"]) != sandbox_profile_version
                    or str(evaluation["result"]) != "passed"
                    or evaluation["reason_code"] is not None
                    or bool(evaluation["timed_out"])
                    or bool(evaluation["truncated"])
                ):
                    raise ApprovalError("evaluation binding is not a passed evaluation")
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
                grant_state = grant_state_sha256([dict(row) for row in grants])
                digest = skill_activation_digest(
                    on_behalf_of=on_behalf_of,
                    resource=resource,
                    package_id=package_id,
                    package_hash=package_hash,
                    skill_name=skill_name,
                    version=version,
                    requested_capabilities=requested,
                    effective_capabilities=effective,
                    grant_state_sha256=grant_state,
                    evaluation_id=evaluation_id,
                    entrypoint_sha256=entrypoint_sha256,
                    harness_version=harness_version,
                    validator_version=validator_version,
                    image_digest=image_digest,
                    seccomp_profile_hash=seccomp_profile_hash,
                    sandbox_profile_version=sandbox_profile_version,
                    policy_decision_id=decision.decision_id,
                    policy_version=decision.policy_version,
                    policy_hash=decision.policy_hash,
                    expires_at_ms=expires_at_ms,
                    summary=summary,
                )
                connection.execute(
                    """
                    INSERT INTO approvals
                        (id, task_id, action, on_behalf_of, resource, project_root_hash,
                         policy_decision_id, policy_version, policy_hash, expected_sha256,
                         new_sha256, diff_sha256, diff_text, new_content, summary, risk_class,
                         request_digest, status, requested_at, expires_at, decided_at,
                         consumed_at, decision_note, revoked_at, revoke_reason_code,
                         skill_package_id, skill_package_hash, skill_name, skill_version,
                         requested_capabilities_json, effective_capabilities_json,
                         grant_state_sha256, evaluation_id, entrypoint_sha256,
                         harness_version, validator_version, image_digest,
                         seccomp_profile_hash, sandbox_profile_version)
                    VALUES (?,
                            NULL,
                            'skill.install',
                            ?,
                            ?,
                            NULL,
                            ?,
                            ?,
                            ?,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            ?,
                            'A5',
                            ?,
                            'pending',
                            ?,
                            ?,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?,
                            ?)
                    """,
                    (
                        approval_id,
                        on_behalf_of,
                        resource,
                        decision.decision_id,
                        decision.policy_version,
                        decision.policy_hash,
                        summary,
                        digest,
                        now_ms,
                        expires_at_ms,
                        package_id,
                        package_hash,
                        skill_name,
                        version,
                        requested_json,
                        effective_json,
                        grant_state,
                        evaluation_id,
                        entrypoint_sha256,
                        harness_version,
                        validator_version,
                        image_digest,
                        seccomp_profile_hash,
                        sandbox_profile_version,
                    ),
                )
                self._chain.append_in(
                    connection,
                    event_type="approval_requested",
                    actor=on_behalf_of,
                    subject_type="approval",
                    subject_id=approval_id,
                    decision="pending",
                    occurred_at_ms=now_ms,
                    payload={
                        "approval_id": approval_id,
                        "action": _SKILL_ACTIVATION_ACTION,
                        "risk_class": _SKILL_ACTIVATION_RISK_CLASS,
                        "resource": resource,
                        "package_id": package_id,
                        "package_hash": package_hash,
                        "skill_name": skill_name,
                        "version": version,
                        "requested_capabilities": list(requested),
                        "effective_capabilities": list(effective),
                        "grant_state_sha256": grant_state,
                        "evaluation_id": evaluation_id,
                        "entrypoint_sha256": entrypoint_sha256,
                        "harness_version": harness_version,
                        "validator_version": validator_version,
                        "image_digest": image_digest,
                        "seccomp_profile_hash": seccomp_profile_hash,
                        "sandbox_profile_version": sandbox_profile_version,
                        "policy_decision_id": decision.decision_id,
                        "policy_version": decision.policy_version,
                        "policy_hash": decision.policy_hash,
                        "request_digest": digest,
                        "summary_sha256": content_hash(summary.encode("utf-8")),
                        "expires_at_ms": expires_at_ms,
                    },
                )
        except ApprovalError:
            raise
        except sqlite3.IntegrityError:
            raise ApprovalError("approval_write_failed") from None
        return self.get(approval_id)  # type: ignore[return-value]

    def get(self, approval_id: str) -> ApprovalRecord | None:
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return _from_row(row) if row is not None else None

    def get_for_task(self, task_id: str) -> ApprovalRecord | None:
        """Return the unique approval bound to a task, if one exists."""
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE task_id = ?", (task_id,)
            ).fetchone()
        return _from_row(row) if row is not None else None

    def list_pending(self, *, limit: int = 100) -> tuple[ApprovalRecord, ...]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT * FROM approvals WHERE status = 'pending' AND expires_at > ? "
                "ORDER BY requested_at LIMIT ?",
                (_now_ms(), limit),
            ).fetchall()
        return tuple(_from_row(row) for row in rows)

    def decide(
        self,
        approval_id: str,
        *,
        grant: bool,
        confirmed_digest: str,
        reason: str = "",
        skill_activation_verified: bool = False,
    ) -> ApprovalRecord:
        if len(reason) > 500:
            raise ApprovalError("decision reason is too long")
        now_ms = _now_ms()
        expired_skill = False
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            record = _from_row(row)
            if record.action == "skill.install":
                if record.status != "pending":
                    raise ApprovalError("approval is not pending")
                if not hmac.compare_digest(
                    skill_activation_digest_from_record(record), record.request_digest
                ):
                    raise ApprovalError("stored approval binding is invalid")
                if record.expires_at_ms <= now_ms:
                    cursor = connection.execute(
                        "UPDATE approvals SET status = 'expired' "
                        "WHERE id = ? AND status = 'pending'",
                        (approval_id,),
                    )
                    if cursor.rowcount != 1:
                        raise ApprovalError("approval state changed; reload and review it")
                    self._append_skill_approval_event(
                        connection,
                        record,
                        event_type="skill_activation_approval_expired",
                        actor="system",
                        decision="expired",
                        payload={
                            "action": _SKILL_ACTIVATION_ACTION,
                            "approval_id": approval_id,
                            "evaluation_id": record.evaluation_id,
                            "expires_at_ms": record.expires_at_ms,
                            "package_hash": record.skill_package_hash,
                            "package_id": record.skill_package_id,
                            "request_digest": record.request_digest,
                            "risk_class": _SKILL_ACTIVATION_RISK_CLASS,
                            "skill_name": record.skill_name,
                            "status": "expired",
                            "version": record.skill_version,
                        },
                        now_ms=now_ms,
                    )
                    expired_skill = True
                else:
                    if not hmac.compare_digest(record.request_digest, confirmed_digest):
                        raise ApprovalError("approval digest does not match")
                    if grant and not skill_activation_verified:
                        raise ApprovalError("skill activation gate verification required")
                    status: ApprovalStatus = "approved" if grant else "rejected"
                    clean_reason = reason.strip() or None
                    note = clean_reason if (not grant or clean_reason) else None
                    cursor = connection.execute(
                        "UPDATE approvals SET status = ?, decided_at = ?, decision_note = ? "
                        "WHERE id = ? AND status = 'pending'",
                        (status, now_ms, note, approval_id),
                    )
                    if cursor.rowcount != 1:
                        raise ApprovalError("approval state changed; reload and review it")
                    self._append_skill_approval_event(
                        connection,
                        record,
                        event_type="approval_granted" if grant else "approval_rejected",
                        actor="user",
                        decision=status,
                        payload={
                            "action": _SKILL_ACTIVATION_ACTION,
                            "approval_id": approval_id,
                            "evaluation_id": record.evaluation_id,
                            "package_hash": record.skill_package_hash,
                            "package_id": record.skill_package_id,
                            "reason_sha256": (
                                hashlib.sha256(note.encode("utf-8")).hexdigest() if note else None
                            ),
                            "request_digest": record.request_digest,
                            "risk_class": _SKILL_ACTIVATION_RISK_CLASS,
                            "skill_name": record.skill_name,
                            "version": record.skill_version,
                        },
                        now_ms=now_ms,
                    )
                    row = connection.execute(
                        "SELECT * FROM approvals WHERE id = ?", (approval_id,)
                    ).fetchone()
            else:
                if record.status != "pending":
                    raise ApprovalError("approval is not pending")
                if record.expires_at_ms <= now_ms:
                    raise ApprovalError("approval has expired")
                if not hmac.compare_digest(record.request_digest, confirmed_digest):
                    raise ApprovalError("approval digest does not match")
                status = "approved" if grant else "rejected"
                note = None if grant else (reason.strip() or None)
                cursor = connection.execute(
                    "UPDATE approvals SET status = ?, decided_at = ?, decision_note = ? "
                    "WHERE id = ? AND status = 'pending'",
                    (status, now_ms, note, approval_id),
                )
                if cursor.rowcount != 1:
                    raise ApprovalError("approval state changed; reload and review it")
                self._chain.append_in(
                    connection,
                    event_type="approval_granted" if grant else "approval_rejected",
                    actor="user",
                    subject_type="approval",
                    subject_id=approval_id,
                    decision=status,
                    occurred_at_ms=now_ms,
                    payload={
                        "approval_id": approval_id,
                        "request_digest": record.request_digest,
                        "risk_class": record.risk_class,
                        "reason_sha256": (
                            hashlib.sha256(note.encode("utf-8")).hexdigest() if note else None
                        ),
                    },
                )
                row = connection.execute(
                    "SELECT * FROM approvals WHERE id = ?", (approval_id,)
                ).fetchone()
        if expired_skill:
            raise ApprovalError("approval has expired")
        return _from_row(row)

    def expire_skill_activation_if_due(self, approval_id: str) -> ApprovalRecord | None:
        """Transition a due pending/approved A5 skill approval to expired atomically."""
        now_ms = _now_ms()
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            record = _from_row(row)
            if record.action != "skill.install":
                return None
            if record.status not in {"pending", "approved"}:
                return None
            if record.expires_at_ms > now_ms:
                return None
            if not hmac.compare_digest(
                skill_activation_digest_from_record(record), record.request_digest
            ):
                raise ApprovalError("stored approval binding is invalid")
            cursor = connection.execute(
                "UPDATE approvals SET status = 'expired' WHERE id = ? AND status = ?",
                (approval_id, record.status),
            )
            if cursor.rowcount != 1:
                raise ApprovalError("approval state changed; reload and review it")
            self._append_skill_approval_event(
                connection,
                record,
                event_type="skill_activation_approval_expired",
                actor="system",
                decision="expired",
                payload={
                    "action": _SKILL_ACTIVATION_ACTION,
                    "approval_id": approval_id,
                    "evaluation_id": record.evaluation_id,
                    "expires_at_ms": record.expires_at_ms,
                    "package_hash": record.skill_package_hash,
                    "package_id": record.skill_package_id,
                    "request_digest": record.request_digest,
                    "risk_class": _SKILL_ACTIVATION_RISK_CLASS,
                    "skill_name": record.skill_name,
                    "status": "expired",
                    "version": record.skill_version,
                },
                now_ms=now_ms,
            )
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            return _from_row(row)

    def revoke_skill_activation_approval(
        self,
        approval_id: str,
        *,
        actor: str = "user",
        reason_code: str = "operator_revoked",
    ) -> ApprovalRecord:
        """Revoke a pending or approved A5 skill approval; consumed history is immutable."""
        return self._transition_skill_activation_terminal(
            approval_id,
            status="revoked",
            reason_code=reason_code,
            event_type="skill_activation_approval_revoked",
            actor=actor,
        )

    def invalidate_skill_activation_approval(
        self,
        approval_id: str,
        *,
        reason_code: str,
        actor: str = "system",
    ) -> ApprovalRecord:
        """Invalidate an A5 skill approval when its bound context changed."""
        return self._transition_skill_activation_terminal(
            approval_id,
            status="revoked",
            reason_code=reason_code,
            event_type="skill_activation_approval_invalidated",
            actor=actor,
        )

    def _transition_skill_activation_terminal(
        self,
        approval_id: str,
        *,
        status: str,
        reason_code: str,
        event_type: str,
        actor: str,
    ) -> ApprovalRecord:
        if status != "revoked":
            raise ApprovalError("unsupported skill approval transition")
        if not isinstance(reason_code, str) or not _REASON_CODE_RE.fullmatch(reason_code):
            raise ApprovalError("invalid revocation reason")
        now_ms = _now_ms()
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            record = _from_row(row)
            if record.action != "skill.install":
                raise ApprovalError("approval action is not skill.install")
            if record.status == "revoked" and record.revoke_reason_code == reason_code:
                return record
            if record.status not in {"pending", "approved"}:
                raise ApprovalError("approval is not revocable")
            if not hmac.compare_digest(
                skill_activation_digest_from_record(record), record.request_digest
            ):
                raise ApprovalError("stored approval binding is invalid")
            cursor = connection.execute(
                "UPDATE approvals SET status = 'revoked', revoked_at = ?, "
                "revoke_reason_code = ? WHERE id = ? AND status = ?",
                (now_ms, reason_code, approval_id, record.status),
            )
            if cursor.rowcount != 1:
                raise ApprovalError("approval state changed; reload and review it")
            self._append_skill_approval_event(
                connection,
                record,
                event_type=event_type,
                actor=actor,
                decision="revoked",
                payload={
                    "action": _SKILL_ACTIVATION_ACTION,
                    "approval_id": approval_id,
                    "evaluation_id": record.evaluation_id,
                    "package_hash": record.skill_package_hash,
                    "package_id": record.skill_package_id,
                    "reason_code": reason_code,
                    "request_digest": record.request_digest,
                    "risk_class": _SKILL_ACTIVATION_RISK_CLASS,
                    "skill_name": record.skill_name,
                    "status": "revoked",
                    "version": record.skill_version,
                },
                now_ms=now_ms,
            )
            updated = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            return _from_row(updated)

    def _append_skill_approval_event(
        self,
        connection: sqlite3.Connection,
        record: ApprovalRecord,
        *,
        event_type: str,
        actor: str,
        decision: str,
        payload: dict[str, object],
        now_ms: int,
    ) -> None:
        self._chain.append_in(
            connection,
            event_type=event_type,
            actor=actor,
            subject_type="approval",
            subject_id=record.approval_id,
            decision=decision,
            occurred_at_ms=now_ms,
            payload=payload,
        )

    def consume(self, approval_id: str, *, confirmed_digest: str) -> ApprovalRecord:
        now_ms = _now_ms()
        with self._database.session(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            record = _from_row(row)
            if record.action != "project.write":
                raise ApprovalError("skill activation approvals are consumed by the gate")
            if record.status != "approved":
                raise ApprovalError("approval is not approved or has already been used")
            if record.expires_at_ms <= now_ms:
                raise ApprovalError("approval has expired")
            project_root_hash = record.project_root_hash
            new_sha256 = record.new_sha256
            diff_sha256 = record.diff_sha256
            diff_text = record.diff_text
            new_content = record.new_content
            if (
                project_root_hash is None
                or new_sha256 is None
                or diff_sha256 is None
                or diff_text is None
                or new_content is None
            ):
                raise ApprovalError("stored approval binding is invalid")
            expected = approval_digest(
                on_behalf_of=record.on_behalf_of,
                resource=record.resource,
                project_root_hash=project_root_hash,
                expected_sha256=record.expected_sha256,
                new_sha256=new_sha256,
                policy_decision_id=record.policy_decision_id,
                policy_version=record.policy_version,
                expires_at_ms=record.expires_at_ms,
                summary=record.summary,
                diff_text=diff_text,
                task_id=record.task_id,
            )
            if (
                not hmac.compare_digest(record.request_digest, expected)
                or not hmac.compare_digest(content_hash(new_content.encode("utf-8")), new_sha256)
                or not hmac.compare_digest(content_hash(diff_text.encode("utf-8")), diff_sha256)
            ):
                raise ApprovalError("stored approval binding is invalid")
            if not hmac.compare_digest(record.request_digest, confirmed_digest):
                raise ApprovalError("approval digest does not match")
            cursor = connection.execute(
                "UPDATE approvals SET status = 'consumed', consumed_at = ? "
                "WHERE id = ? AND status = 'approved'",
                (now_ms, approval_id),
            )
            if cursor.rowcount != 1:
                raise ApprovalError("approval was already consumed")
            self._chain.append_in(
                connection,
                event_type="approval_consumed",
                actor="user",
                subject_type="approval",
                subject_id=approval_id,
                decision="consume",
                occurred_at_ms=now_ms,
                payload={
                    "approval_id": approval_id,
                    "request_digest": record.request_digest,
                    "resource": record.resource,
                    "diff_sha256": diff_sha256,
                },
            )
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return _from_row(row)

    def record_execution(
        self,
        *,
        run_id: str,
        approval_id: str | None,
        action: str,
        resource: str,
        profile_id: str | None,
        status: str,
        started_at_ms: int,
        completed_at_ms: int,
        exit_code: int | None = None,
        output_sha256: str | None = None,
        error_code: str | None = None,
        backup_id: str | None = None,
    ) -> None:
        event_id = f"execution_{run_id}"
        event_type = "execution_completed" if status == "success" else "execution_failed"
        with self._database.session(immediate=True) as connection:
            connection.execute(
                """INSERT INTO execution_runs
                   (id, approval_id, action, resource, profile_id, status, started_at,
                    completed_at, exit_code, output_sha256, error_code, backup_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    approval_id,
                    action,
                    resource,
                    profile_id,
                    status,
                    started_at_ms,
                    completed_at_ms,
                    exit_code,
                    output_sha256,
                    error_code,
                    backup_id,
                ),
            )
            self._chain.append_in(
                connection,
                event_id=event_id,
                event_type=event_type,
                actor="execution_gateway",
                subject_type="execution_run",
                subject_id=run_id,
                decision=status,
                occurred_at_ms=completed_at_ms,
                payload={
                    "run_id": run_id,
                    "approval_id": approval_id,
                    "action": action,
                    "resource": resource,
                    "profile_id": profile_id,
                    "status": status,
                    "exit_code": exit_code,
                    "output_sha256": output_sha256,
                    "error_code": error_code,
                    "backup_id": backup_id,
                    "started_at_ms": started_at_ms,
                },
            )

    def task_is_terminal(self, task_id: str) -> bool:
        with self._database.session() as connection:
            row = connection.execute("SELECT state FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return row is None or row["state"] in {"completed", "failed", "cancelled"}

    def successful_execution(self, approval_id: str) -> ExecutionRun | None:
        """Durable successful execution evidence for retry recovery."""
        with self._database.session() as connection:
            row = connection.execute(
                """
                SELECT id, exit_code, backup_id FROM execution_runs
                WHERE approval_id = ? AND status = 'success'
                ORDER BY completed_at DESC LIMIT 1
                """,
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return ExecutionRun(
            run_id=row["id"], exit_code=row["exit_code"], backup_id=row["backup_id"]
        )

    def record_execution_start(
        self,
        *,
        run_id: str,
        approval_id: str | None,
        action: str,
        resource: str,
        profile_id: str | None,
        started_at_ms: int,
    ) -> None:
        with self._database.session(immediate=True) as connection:
            self._chain.append_in(
                connection,
                event_id=f"execution_start_{run_id}",
                event_type="execution_started",
                actor="execution_gateway",
                subject_type="execution_run",
                subject_id=run_id,
                decision="start",
                occurred_at_ms=started_at_ms,
                payload={
                    "run_id": run_id,
                    "approval_id": approval_id,
                    "action": action,
                    "resource": resource,
                    "profile_id": profile_id,
                },
            )


def _now_ms() -> int:
    return int(datetime.now(UTC).timestamp() * 1000)


def _capabilities_json(capabilities: tuple[str, ...]) -> str:
    return json.dumps(
        {"capabilities": list(capabilities)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _capabilities_from_json(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    try:
        parsed = json.loads(str(raw))
    except (TypeError, json.JSONDecodeError):
        raise ApprovalError("stored approval binding is invalid") from None
    values = parsed.get("capabilities") if isinstance(parsed, dict) else None
    if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
        raise ApprovalError("stored approval binding is invalid")
    return tuple(values)


def _from_row(row: sqlite3.Row) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=row["id"],
        task_id=row["task_id"],
        action=row["action"],
        on_behalf_of=row["on_behalf_of"],
        resource=row["resource"],
        project_root_hash=row["project_root_hash"],
        policy_decision_id=row["policy_decision_id"],
        policy_version=row["policy_version"],
        policy_hash=row["policy_hash"],
        expected_sha256=row["expected_sha256"],
        new_sha256=row["new_sha256"],
        diff_sha256=row["diff_sha256"],
        diff_text=row["diff_text"],
        new_content=row["new_content"],
        summary=row["summary"],
        risk_class=row["risk_class"],
        request_digest=row["request_digest"],
        status=cast(ApprovalStatus, row["status"]),
        requested_at_ms=row["requested_at"],
        expires_at_ms=row["expires_at"],
        decided_at_ms=row["decided_at"],
        consumed_at_ms=row["consumed_at"],
        decision_note=row["decision_note"],
        revoked_at_ms=row["revoked_at"],
        revoke_reason_code=row["revoke_reason_code"],
        skill_package_id=row["skill_package_id"],
        skill_package_hash=row["skill_package_hash"],
        skill_name=row["skill_name"],
        skill_version=row["skill_version"],
        requested_capabilities=_capabilities_from_json(row["requested_capabilities_json"]),
        effective_capabilities=_capabilities_from_json(row["effective_capabilities_json"]),
        grant_state_sha256=row["grant_state_sha256"],
        evaluation_id=row["evaluation_id"],
        entrypoint_sha256=row["entrypoint_sha256"],
        harness_version=row["harness_version"],
        validator_version=row["validator_version"],
        image_digest=row["image_digest"],
        seccomp_profile_hash=row["seccomp_profile_hash"],
        sandbox_profile_version=row["sandbox_profile_version"],
    )
