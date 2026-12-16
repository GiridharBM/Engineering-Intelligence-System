# SPDX-License-Identifier: Apache-2.0

"""M4 A5 approval gate for executable-trust skill activation (ADR-073)."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.approvals import ApprovalError, skill_activation_digest_from_record
from eis.core.audit_chain import AuditIntegrityError
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.skill_activation import (
    DEFAULT_SKILL_ACTIVATION_TTL_SECONDS,
    SkillActivationError,
    activate_executable_skill_approval,
    approve_skill_activation_approval,
    request_executable_activation_approval,
    revoke_executable_activation_approval,
)
from eis.core.skill_evaluation import (
    EVALUATION_HARNESS_VERSION,
    SANDBOX_PROFILE_VERSION,
    EvaluationDraft,
    EvaluationProfile,
    evaluation_profile_from_config,
)
from eis.core.skill_grants import (
    GrantDraft,
    effective_capabilities,
    grant_skill_capabilities,
)
from eis.core.skill_packages import (
    VALIDATOR_VERSION,
    SkillPackageError,
    SkillPackageRecord,
    activate_skill,
    quarantine_and_validate,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.skills import SkillPackageStore

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()
IMAGE = "docker.io/library/alpine@sha256:" + "a" * 64
NAME = "demo-skill"
VERSION = "1.0.0"
PACKAGE_TEXT_SENTINEL = "PACKAGE-TEXT-SENTINEL-DO-NOT-PERSIST"
SCRIPT_SENTINEL = "SCRIPT-OUTPUT-SENTINEL-DO-NOT-PERSIST"
DAY_MS = 86_400_000


@dataclass
class Fixture:
    database: SqliteDatabase
    store: SkillPackageStore
    approvals: ApprovalStore
    policy: PolicyService
    engine: PolicyEngine
    package: SkillPackageRecord
    profile: EvaluationProfile
    seccomp: Path
    evaluation: object


def _policy_document(
    *,
    version: str = "a5-test-v1",
    allow_install: bool = True,
    allow_capability: bool = True,
) -> dict[str, object]:
    rules: list[dict[str, str]] = []
    if allow_install:
        rules.append(
            {
                "id": "user-install",
                "principal": "user",
                "action": "skill.install",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    if allow_capability:
        rules.append(
            {
                "id": "skill-read",
                "principal": f"skill:{NAME}@{VERSION}",
                "action": "project.read",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    return {"version": version, "default": "deny", "rules": rules}


def _write_package(
    tmp_path: Path,
    label: str,
    *,
    entrypoint: str | None = "scripts/run.sh",
    capabilities: list[str] | None = None,
) -> Path:
    skill_md = (
        f"---\nname: {NAME}\ndescription: Demo skill\n---\n# Demo\n{PACKAGE_TEXT_SENTINEL}\n"
    ).encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": NAME,
            "version": VERSION,
            "capabilities": capabilities if capabilities is not None else ["project.read"],
            "entrypoint": entrypoint,
        }
    ).encode()
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
        if entrypoint is not None:
            archive.writestr(entrypoint, f"#!/bin/sh\necho {SCRIPT_SENTINEL}\n".encode())
    return path


def _evaluation_draft(
    package: SkillPackageRecord,
    profile: EvaluationProfile,
    *,
    result: str = "passed",
    reason: str | None = None,
) -> EvaluationDraft:
    entrypoint_sha256 = hashlib.sha256(b"scripts/run.sh").hexdigest()
    return EvaluationDraft(
        package_id=package.package_id,
        package_hash=package.package_hash,
        skill_name=NAME,
        version=VERSION,
        entrypoint_sha256=entrypoint_sha256,
        harness_version=EVALUATION_HARNESS_VERSION,
        validator_version=VALIDATOR_VERSION,
        image_digest=profile.image_digest,
        seccomp_profile_hash=profile.seccomp_profile_hash,
        sandbox_profile_version=profile.sandbox_profile_version,
        result="passed" if result == "passed" else "failed",  # type: ignore[arg-type]
        reason_code=None if result == "passed" else reason,  # type: ignore[arg-type]
        exit_code=0 if result == "passed" else 1,
        timed_out=False,
        truncated=False,
        duration_ms=1,
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        stdout_bytes=0,
        stderr_bytes=0,
    )


def _setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    policy_document: dict[str, object] | None = None,
    record_eval: bool = True,
    entrypoint: str | None = "scripts/run.sh",
    capabilities: list[str] | None = None,
) -> Fixture:
    tmp_path.mkdir(parents=True, exist_ok=True)
    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)
    monkeypatch.setenv("EIS_T2_SECCOMP", str(seccomp))
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SkillPackageStore(database)
    approvals = ApprovalStore(database)
    profile = evaluation_profile_from_config(IMAGE, seccomp)
    package_path = _write_package(
        tmp_path, "package", entrypoint=entrypoint, capabilities=capabilities
    )
    package, _report = quarantine_and_validate(
        package_path, tmp_path / "quarantine", store, actor="test"
    )
    document = policy_document or _policy_document()
    engine = PolicyEngine(Policy.from_dict(document))
    policy = PolicyService(engine, SqlitePolicyDecisionSink(database))
    evaluation: object = None
    if record_eval:
        evaluation = store.record_evaluation(_evaluation_draft(package, profile), actor="test")
    return Fixture(
        database, store, approvals, policy, engine, package, profile, seccomp, evaluation
    )


def _request(fx: Fixture, **kwargs: object):
    options: dict[str, object] = {
        "approved_capabilities": ("project.read",),
        "requester": "agent:operator",
        "ttl_seconds": DEFAULT_SKILL_ACTIVATION_TTL_SECONDS,
    }
    options.update(kwargs)
    return request_executable_activation_approval(
        fx.store,
        fx.approvals,
        fx.policy,
        fx.engine,
        fx.package.package_id,
        **options,  # type: ignore[arg-type]
    )


def _approve(fx: Fixture, record: object, **kwargs: object):
    return approve_skill_activation_approval(
        fx.store,
        fx.approvals,
        fx.policy,
        fx.engine,
        record.approval_id,  # type: ignore[attr-defined]
        record.request_digest,  # type: ignore[attr-defined]
        **kwargs,  # type: ignore[arg-type]
    )


def _activate(fx: Fixture, record: object, **kwargs: object):
    options: dict[str, object] = {"requester": "agent:operator"}
    options.update(kwargs)
    return activate_executable_skill_approval(
        fx.store,
        fx.approvals,
        fx.policy,
        fx.engine,
        record.approval_id,  # type: ignore[attr-defined]
        record.request_digest,  # type: ignore[attr-defined]
        **options,  # type: ignore[arg-type]
    )


def _rows(database: SqliteDatabase, table: str) -> list[dict[str, object]]:
    with database.connect() as connection:
        return [dict(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")]


def _database_text(database: SqliteDatabase) -> str:
    parts: list[str] = []
    with database.connect() as connection:
        tables = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        for table in tables:
            try:
                rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
            except sqlite3.DatabaseError:
                continue
            parts.append(f"{table}:{repr([tuple(row) for row in rows])}")
    return "\n".join(parts)


def _audit_events(database: SqliteDatabase) -> list[tuple[str, dict[str, object]]]:
    return [
        (str(row["event_type"]), json.loads(str(row["payload_json"])))
        for row in _rows(database, "audit_events")
    ]


def _assert_safe_text(text: str, tmp_path: Path) -> None:
    for marker in (PACKAGE_TEXT_SENTINEL, SCRIPT_SENTINEL, "scripts/run.sh", str(tmp_path)):
        assert marker not in text


def test_proposal_requires_passed_current_t2_and_records_safe_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "no-eval", monkeypatch, record_eval=False)
    with pytest.raises(SkillActivationError) as excinfo:
        _request(fx)
    assert excinfo.value.code == "evaluation_required"
    assert _rows(fx.database, "approvals") == []

    failed = _setup(tmp_path / "failed-eval", monkeypatch, record_eval=False)
    failed.store.record_evaluation(
        _evaluation_draft(failed.package, failed.profile, result="failed", reason="nonzero_exit"),
        actor="test",
    )
    with pytest.raises(SkillActivationError) as excinfo:
        _request(failed)
    assert excinfo.value.code == "evaluation_not_passed"
    assert _rows(failed.database, "approvals") == []

    stale_profile = _setup(tmp_path / "stale-profile", monkeypatch)
    stale_profile.seccomp.write_text('{"changed":true}', encoding="utf-8")
    with pytest.raises(SkillActivationError) as excinfo:
        _request(stale_profile)
    assert excinfo.value.code == "evaluation_required"

    no_t2 = _setup(tmp_path / "no-t2", monkeypatch)
    monkeypatch.delenv("EIS_T2_IMAGE")
    with pytest.raises(SkillActivationError) as excinfo:
        _request(no_t2)
    assert excinfo.value.code == "t2_unavailable"

    declarative = _setup(tmp_path / "declarative", monkeypatch, entrypoint=None, capabilities=[])
    assert declarative.package.trust_class == "quarantined-declarative"
    with pytest.raises(SkillActivationError) as excinfo:
        _request(declarative)
    assert excinfo.value.code == "activation_approval_denied_not_executable"

    revoked = _setup(tmp_path / "revoked", monkeypatch)
    with revoked.database.connect() as connection:
        connection.execute(
            "UPDATE skill_packages SET status = 'revoked' WHERE id = ?",
            (revoked.package.package_id,),
        )
    with pytest.raises(SkillActivationError) as excinfo:
        _request(revoked)
    assert excinfo.value.code == "activation_approval_denied_invalid"

    fx = _setup(tmp_path / "ok", monkeypatch)
    record = _request(fx)
    assert record.status == "pending"
    assert record.action == "skill.install"
    assert record.risk_class == "A5"
    assert record.resource == f"skill:{NAME}@{VERSION}"
    assert record.on_behalf_of == "agent:operator"
    assert record.skill_package_id == fx.package.package_id
    assert record.skill_package_hash == fx.package.package_hash
    assert record.skill_name == NAME and record.skill_version == VERSION
    assert record.requested_capabilities == ("project.read",)
    assert record.effective_capabilities == ("project.read",)
    assert record.grant_state_sha256 == fx.store.grant_state_sha256(
        skill_name=NAME, package_hash=record.skill_package_hash or ""
    )
    assert record.evaluation_id == fx.evaluation.evaluation_id
    assert record.entrypoint_sha256 == hashlib.sha256(b"scripts/run.sh").hexdigest()
    assert record.harness_version == EVALUATION_HARNESS_VERSION
    assert record.validator_version == VALIDATOR_VERSION
    assert record.image_digest == fx.profile.image_digest
    assert record.seccomp_profile_hash == fx.profile.seccomp_profile_hash
    assert record.sandbox_profile_version == SANDBOX_PROFILE_VERSION
    assert record.policy_decision_id
    assert record.policy_version == fx.engine.policy_version
    assert record.policy_hash == fx.engine.policy_hash
    assert record.expires_at_ms > record.requested_at_ms
    assert record.request_digest == skill_activation_digest_from_record(record)
    assert any(
        item["action"] == "skill.install"
        and item["principal"] == "user"
        and item["effect"] == "allow"
        for item in _rows(fx.database, "policy_decisions")
    )
    events = _audit_events(fx.database)
    requested = [payload for name, payload in events if name == "approval_requested"]
    assert requested and requested[-1]["action"] == "skill.install"
    assert requested[-1]["risk_class"] == "A5"
    assert requested[-1]["request_digest"] == record.request_digest
    assert requested[-1]["effective_capabilities"] == ["project.read"]
    _assert_safe_text(_database_text(fx.database), tmp_path)
    assert _rows(fx.database, "skill_active_versions") == []
    assert fx.store.get_active_pointer(NAME) is None


def test_binding_tampering_wrong_principal_replay_and_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "main", monkeypatch)
    record = _request(fx)
    with pytest.raises(ApprovalError, match="verification required"):
        fx.approvals.decide(record.approval_id, grant=True, confirmed_digest=record.request_digest)
    stored = fx.approvals.get(record.approval_id)
    assert stored is not None and stored.status == "pending"
    with pytest.raises(SkillActivationError) as excinfo:
        approve_skill_activation_approval(
            fx.store,
            fx.approvals,
            fx.policy,
            fx.engine,
            record.approval_id,
            "0" * 64,
        )
    assert excinfo.value.code == "approval_digest_mismatch"
    assert fx.approvals.get(record.approval_id).status == "pending"  # type: ignore[union-attr]
    approved = _approve(fx, record, reason="reviewed")
    assert approved.status == "approved"
    assert approved.decision_note == "reviewed"
    granted = [
        payload for name, payload in _audit_events(fx.database) if name == "approval_granted"
    ]
    assert granted and "reviewed" not in json.dumps(granted[-1])
    assert granted[-1]["reason_sha256"] == hashlib.sha256(b"reviewed").hexdigest()
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(fx, record, requester="agent:other")
    assert excinfo.value.code == "approval_principal_mismatch"
    assert fx.store.get_active_pointer(NAME) is None
    with pytest.raises(SkillActivationError) as excinfo:
        activate_executable_skill_approval(
            fx.store,
            fx.approvals,
            fx.policy,
            fx.engine,
            record.approval_id,
            "f" * 64,
            requester="agent:operator",
        )
    assert excinfo.value.code == "approval_digest_mismatch"
    assert fx.store.get_active_pointer(NAME) is None
    pointer = _activate(fx, record)
    assert pointer.status == "active"
    assert pointer.package_hash == fx.package.package_hash
    assert fx.approvals.get(record.approval_id).status == "consumed"  # type: ignore[union-attr]
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(fx, record)
    assert excinfo.value.code == "approval_already_consumed"
    assert len(_rows(fx.database, "skill_active_versions")) == 1
    assert fx.package.status == "quarantined"

    tampered = _setup(tmp_path / "tampered", monkeypatch)
    t_record = _request(tampered)
    _approve(tampered, t_record)
    with tampered.database.connect() as connection:
        connection.execute("DROP TRIGGER approvals_binding_immutable")
        connection.execute(
            "UPDATE approvals SET requested_capabilities_json = ? WHERE id = ?",
            ('{"capabilities":["audit.read"]}', t_record.approval_id),
        )
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(tampered, t_record)
    assert excinfo.value.code == "approval_digest_mismatch"
    assert tampered.store.get_active_pointer(NAME) is None
    stored_tampered = tampered.approvals.get(t_record.approval_id)
    assert stored_tampered is not None and stored_tampered.status == "approved"

    clock = [1_000_000]
    monkeypatch.setattr("eis.storage.approvals._now_ms", lambda: clock[0])
    monkeypatch.setattr("eis.storage.skills._now_ms", lambda: clock[0])
    expired = _setup(tmp_path / "expired", monkeypatch)
    e_record = _request(expired, ttl_seconds=1)
    clock[0] += 1001
    with pytest.raises(SkillActivationError) as excinfo:
        _approve(expired, e_record)
    assert excinfo.value.code == "approval_expired"
    expired_row = expired.approvals.get(e_record.approval_id)
    assert expired_row is not None and expired_row.status == "expired"
    assert any(
        name == "skill_activation_approval_expired"
        for name, _payload in _audit_events(expired.database)
    )
    assert expired.store.get_active_pointer(NAME) is None

    expired_after_approval = _setup(tmp_path / "expired-after", monkeypatch)
    ea_record = _request(expired_after_approval, ttl_seconds=10)
    _approve(expired_after_approval, ea_record)
    clock[0] += 10001
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(expired_after_approval, ea_record)
    assert excinfo.value.code == "approval_expired"
    ea_row = expired_after_approval.approvals.get(ea_record.approval_id)
    assert ea_row is not None and ea_row.status == "expired"
    assert expired_after_approval.store.get_active_pointer(NAME) is None
    assert any(
        name == "skill_activation_approval_expired"
        for name, _payload in _audit_events(expired_after_approval.database)
    )


@pytest.mark.parametrize(
    "change",
    [
        "package_status",
        "capabilities",
        "grant",
        "policy",
        "t2_profile",
        "evaluation",
        "post_approval_policy",
        "post_approval_evaluation",
    ],
)
def test_bound_context_changes_invalidate_approval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    fx = _setup(tmp_path / change, monkeypatch)
    record = _request(fx)
    post_approval = change.startswith("post_approval_")
    if post_approval:
        _approve(fx, record)
    service = fx.policy
    engine = fx.engine
    if change == "package_status":
        with fx.database.connect() as connection:
            connection.execute(
                "UPDATE skill_packages SET status = 'revoked' WHERE id = ?",
                (fx.package.package_id,),
            )
    elif change == "capabilities":
        with fx.database.connect() as connection:
            connection.execute("DROP TRIGGER skill_packages_lifecycle")
            connection.execute(
                "UPDATE skill_packages SET capabilities_json = ? WHERE id = ?",
                ('{"capabilities":["project.read","audit.read"]}', fx.package.package_id),
            )
    elif change == "grant":
        fx.store.record_grant(
            GrantDraft(
                skill_name=NAME,
                package_id=fx.package.package_id,
                package_hash=fx.package.package_hash,
                version=VERSION,
                principal="agent:operator",
                capabilities=("project.read",),
                expires_at_ms=int(time.time() * 1000) + DAY_MS,
                policy_version=fx.engine.policy_version,
                policy_hash=fx.engine.policy_hash,
            ),
            actor="test",
        )
    elif change in {"policy", "post_approval_policy"}:
        engine = PolicyEngine(Policy.from_dict(_policy_document(version="a5-test-v2")))
        service = PolicyService(engine, SqlitePolicyDecisionSink(fx.database))
    elif change == "t2_profile":
        fx.seccomp.write_text('{"changed":true}', encoding="utf-8")
    elif change in {"evaluation", "post_approval_evaluation"}:
        with fx.database.connect() as connection:
            connection.execute("DROP TRIGGER skill_evaluations_no_delete")
            connection.execute(
                "DELETE FROM skill_evaluations WHERE id = ?", (record.evaluation_id,)
            )
    expected_code = {
        "package_status": "approval_package_changed",
        "capabilities": "approval_package_changed",
        "grant": "approval_grant_changed",
        "policy": "approval_policy_changed",
        "post_approval_policy": "approval_policy_changed",
        "t2_profile": "approval_t2_profile_changed",
        "evaluation": "approval_evaluation_changed",
        "post_approval_evaluation": "approval_evaluation_changed",
    }[change]
    with pytest.raises(SkillActivationError) as excinfo:
        if post_approval:
            activate_executable_skill_approval(
                fx.store,
                fx.approvals,
                service,
                engine,
                record.approval_id,
                record.request_digest,
                requester="agent:operator",
            )
        else:
            approve_skill_activation_approval(
                fx.store,
                fx.approvals,
                service,
                engine,
                record.approval_id,
                record.request_digest,
            )
    assert excinfo.value.code == expected_code
    stored = fx.approvals.get(record.approval_id)
    assert stored is not None and stored.status == "revoked"
    assert stored.revoke_reason_code == expected_code
    assert fx.store.get_active_pointer(NAME) is None
    invalidated = [
        payload
        for name, payload in _audit_events(fx.database)
        if name == "skill_activation_approval_invalidated"
    ]
    assert invalidated and invalidated[-1]["reason_code"] == expected_code
    with pytest.raises(SkillActivationError) as excinfo2:
        activate_executable_skill_approval(
            fx.store,
            fx.approvals,
            fx.policy,
            fx.engine,
            record.approval_id,
            record.request_digest,
            requester="agent:operator",
        )
    assert excinfo2.value.code == "approval_revoked"
    _assert_safe_text(_database_text(fx.database), tmp_path)


def test_human_decision_rejection_revocation_and_requester_policy_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "reject", monkeypatch)
    record = _request(fx)
    rejected = fx.approvals.decide(
        record.approval_id,
        grant=False,
        confirmed_digest=record.request_digest,
        reason="operator declined",
    )
    assert rejected.status == "rejected"
    assert rejected.decision_note == "operator declined"
    rejected_payload = [
        payload for name, payload in _audit_events(fx.database) if name == "approval_rejected"
    ][-1]
    assert "operator declined" not in json.dumps(rejected_payload)
    assert rejected_payload["reason_sha256"] == hashlib.sha256(b"operator declined").hexdigest()
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(fx, record)
    assert excinfo.value.code == "approval_rejected"
    assert fx.store.get_active_pointer(NAME) is None

    revoked_fx = _setup(tmp_path / "revoke", monkeypatch)
    r_record = _request(revoked_fx)
    _approve(revoked_fx, r_record)
    revoked = revoke_executable_activation_approval(
        revoked_fx.approvals, r_record.approval_id, reason_code="operator_revoked"
    )
    assert revoked.status == "revoked"
    assert revoked.revoked_at_ms is not None
    assert revoked.revoke_reason_code == "operator_revoked"
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(revoked_fx, r_record)
    assert excinfo.value.code == "approval_revoked"
    assert revoked_fx.store.get_active_pointer(NAME) is None
    assert any(
        name == "skill_activation_approval_revoked"
        for name, _payload in _audit_events(revoked_fx.database)
    )

    self_request = _setup(tmp_path / "self", monkeypatch)
    with pytest.raises(SkillActivationError) as excinfo:
        _request(self_request, requester=f"skill:{NAME}@{VERSION}")
    assert excinfo.value.code == "invalid_requester"
    assert _rows(self_request.database, "approvals") == []

    denied = _setup(
        tmp_path / "policy-denied",
        monkeypatch,
        policy_document=_policy_document(allow_install=False),
    )
    with pytest.raises(SkillActivationError) as excinfo:
        _request(denied)
    assert excinfo.value.code == "activation_approval_denied_policy"
    assert _rows(denied.database, "approvals") == []
    assert any(
        item["action"] == "skill.install" and item["effect"] == "deny"
        for item in _rows(denied.database, "policy_decisions")
    )


def test_activation_atomic_audit_failure_broken_chain_and_no_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "atomic", monkeypatch)
    record = _request(fx)
    _approve(fx, record)
    original_append = fx.store._chain.append_in

    def fail_activation(connection, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get("event_type") in {"approval_consumed", "skill_version_activated"}:
            raise AuditIntegrityError("audit unavailable")
        return original_append(connection, **kwargs)

    monkeypatch.setattr(fx.store._chain, "append_in", fail_activation)
    with pytest.raises(AuditIntegrityError):
        _activate(fx, record)
    assert fx.approvals.get(record.approval_id).status == "approved"  # type: ignore[union-attr]
    assert fx.store.get_active_pointer(NAME) is None
    monkeypatch.setattr(fx.store._chain, "append_in", original_append)
    pointer = _activate(fx, record)
    assert pointer.status == "active"
    assert fx.approvals.get(record.approval_id).status == "consumed"  # type: ignore[union-attr]
    assert AuditChainStore(fx.database).status().ok
    assert fx.package.status == "quarantined"
    assert _rows(fx.database, "execution_runs") == []
    assert _rows(fx.database, "skill_grants") == []
    with pytest.raises(SkillPackageError) as excinfo:
        activate_skill(fx.store, fx.package.package_id, actor="test")
    assert excinfo.value.code == "activation_denied_executable"
    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            fx.store,
            fx.policy,
            fx.engine,
            fx.package.package_id,
            principal="agent:operator",
            approved=("project.read",),
            ttl_ms=DAY_MS,
        )
    assert excinfo.value.code == "activation_denied_executable"
    assert effective_capabilities(fx.store, fx.engine, NAME, "agent:operator") == frozenset()

    broken = _setup(tmp_path / "broken-activation", monkeypatch)
    b_record = _request(broken)
    _approve(broken, b_record)
    with broken.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        _activate(broken, b_record)
    stored_broken = broken.approvals.get(b_record.approval_id)
    assert stored_broken is not None and stored_broken.status == "approved"
    assert broken.store.get_active_pointer(NAME) is None

    broken_proposal = _setup(tmp_path / "broken-proposal", monkeypatch)
    with broken_proposal.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        _request(broken_proposal)
    assert _rows(broken_proposal.database, "approvals") == []


def test_restart_append_only_legacy_migration_and_wheel_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "run", monkeypatch)
    record = _request(fx)
    _approve(fx, record)
    _activate(fx, record)
    reopened_db = SqliteDatabase(fx.database.path)
    reopened_approvals = ApprovalStore(reopened_db)
    reopened_store = SkillPackageStore(reopened_db)
    stored = reopened_approvals.get(record.approval_id)
    assert stored is not None and stored.status == "consumed"
    assert stored.request_digest == record.request_digest
    pointer = reopened_store.get_active_pointer(NAME)
    assert pointer is not None and pointer.package_id == fx.package.package_id
    assert AuditChainStore(reopened_db).status().ok

    with reopened_db.connect() as connection:
        with pytest.raises(sqlite3.DatabaseError, match="approval binding is immutable"):
            connection.execute(
                "UPDATE approvals SET effective_capabilities_json = ? WHERE id = ?",
                ('{"capabilities":[]}', record.approval_id),
            )
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="invalid approval status transition"):
            connection.execute(
                "UPDATE approvals SET status = 'approved' WHERE id = ?", (record.approval_id,)
            )
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute("DELETE FROM approvals WHERE id = ?", (record.approval_id,))
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute(
                "DELETE FROM skill_evaluations WHERE id = ?", (record.evaluation_id,)
            )
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute("DELETE FROM skill_packages WHERE id = ?", (fx.package.package_id,))
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute("DELETE FROM skill_active_versions WHERE skill_name = ?", (NAME,))
        connection.rollback()

    legacy = SqliteDatabase(tmp_path / "legacy.sqlite3")
    config = Config()
    config.set_main_option("script_location", str(ROOT / "src" / "eis" / "storage" / "migrations"))
    engine = create_engine(f"sqlite+pysqlite:///{legacy.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0023_skill_invocations")
        with legacy.connect() as connection:
            connection.execute(
                """
                INSERT INTO audit_events
                    (seq, id, occurred_at, actor, event_type, subject_type, subject_id,
                     decision, payload_json, prev_hash, hash)
                VALUES (1, 'evt_seed', 100, 'user', 'seed', 'seed', 'seed', NULL, '{}', ?, ?)
                """,
                ("0" * 64, "a" * 64),
            )
            connection.execute(
                """
                INSERT INTO policy_decisions
                    (decision_id, policy_version, policy_hash, inputs_hash, principal,
                     action, resource, effect, reason, rule_id, context_source, created_at)
                VALUES ('evt_seed', 'legacy-v1', ?, ?, 'user', 'project.write',
                        'path:demo/app.txt', 'allow', 'allow', 'rule', 'cli', 100)
                """,
                ("f" * 64, "0" * 64),
            )
            connection.execute(
                """
                INSERT INTO approvals
                    (id, task_id, action, on_behalf_of, resource, project_root_hash,
                     policy_decision_id, policy_version, expected_sha256, new_sha256,
                     diff_sha256, diff_text, new_content, summary, risk_class,
                     request_digest, status, requested_at, expires_at, decided_at,
                     consumed_at, decision_note)
                VALUES ('apr_seed', NULL, 'project.write', 'agent:eis.primary',
                        'path:demo/app.txt', ?, 'evt_seed', 'legacy-v1', NULL, ?,
                        ?, '-old' || char(10) || '+new' || char(10),
                        'new' || char(10), 'legacy write', 'A3', ?,
                        'pending', 100, 200, NULL, NULL, NULL)
                """,
                ("b" * 64, "c" * 64, "d" * 64, "e" * 64),
            )
        engine.dispose()
        engine = create_engine(f"sqlite+pysqlite:///{legacy.path.as_posix()}")
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        with legacy.connect() as connection:
            version = connection.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            assert version == "0024_skill_approval_gate"
            row = connection.execute("SELECT * FROM approvals WHERE id = 'apr_seed'").fetchone()
            assert row is not None
            assert row["action"] == "project.write" and row["risk_class"] == "A3"
            assert row["status"] == "pending"
            assert row["policy_hash"] == "f" * 64
            assert row["diff_text"] == "-old\n+new\n"
            assert row["new_content"] == "new\n"
            columns = {item[1] for item in connection.execute("PRAGMA table_info(approvals)")}
            assert {
                "policy_hash",
                "skill_package_id",
                "effective_capabilities_json",
                "revoked_at",
                "revoke_reason_code",
            } <= columns
            triggers = {
                item[0]
                for item in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger'"
                )
            }
            assert "approvals_no_delete" in triggers
            with pytest.raises(sqlite3.DatabaseError, match="invalid approval status transition"):
                connection.execute("UPDATE approvals SET status = 'consumed' WHERE id = 'apr_seed'")
            connection.rollback()
            connection.execute("UPDATE approvals SET status = 'approved' WHERE id = 'apr_seed'")
    finally:
        engine.dispose()

    verify_wheel = (ROOT / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "0024_skill_approval_gate.py" in verify_wheel
    assert "eis/core/skill_activation.py" in verify_wheel


def test_cli_activation_approval_privacy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)
    monkeypatch.setenv("EIS_T2_SECCOMP", str(seccomp))
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    store = SkillPackageStore(database)
    approvals = ApprovalStore(database)
    package, _report = quarantine_and_validate(
        _write_package(tmp_path, "cli"),
        settings.data_dir / "skill-quarantine",
        store,
        actor="user",
    )
    profile = evaluation_profile_from_config(IMAGE, seccomp)
    store.record_evaluation(_evaluation_draft(package, profile), actor="user")
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy_document()), encoding="utf-8")

    proposed = runner.invoke(
        app,
        [
            "skill",
            "request-activation",
            package.package_id,
            "--capability",
            "project.read",
            "--policy",
            str(policy_file),
        ],
    )
    assert proposed.exit_code == 0, proposed.output
    approval_id = proposed.output.split("approval_id=")[1].split()[0]
    digest = proposed.output.split(" digest=")[1].split()[0]
    assert "action=skill.install" in proposed.output
    assert "risk_class=A5" in proposed.output
    assert "effective_capabilities=project.read" in proposed.output
    _assert_safe_text(proposed.output, tmp_path)

    shown = runner.invoke(app, ["approval", "show", approval_id])
    assert shown.exit_code == 0, shown.output
    assert digest in shown.output
    _assert_safe_text(shown.output, tmp_path)

    listed = runner.invoke(app, ["approval", "list"])
    assert listed.exit_code == 0 and approval_id in listed.output
    _assert_safe_text(listed.output, tmp_path)

    granted = runner.invoke(
        app,
        [
            "approval",
            "grant",
            approval_id,
            "--digest",
            digest,
            "--policy-file",
            str(policy_file),
            "--reason",
            "reviewed",
        ],
        input="y\n",
    )
    assert granted.exit_code == 0, granted.output
    assert "status=approved" in granted.output
    _assert_safe_text(granted.output, tmp_path)

    activated = runner.invoke(
        app,
        [
            "skill",
            "activate-approved",
            approval_id,
            "--digest",
            digest,
            "--requester",
            "agent:operator",
            "--policy",
            str(policy_file),
        ],
    )
    assert activated.exit_code == 0, activated.output
    assert "status=active" in activated.output
    assert NAME in activated.output
    _assert_safe_text(activated.output, tmp_path)

    pointers = runner.invoke(app, ["skill", "pointers"])
    assert pointers.exit_code == 0
    assert NAME in pointers.output and package.package_hash in pointers.output
    _assert_safe_text(pointers.output, tmp_path)

    replay = runner.invoke(
        app,
        [
            "skill",
            "activate-approved",
            approval_id,
            "--digest",
            digest,
            "--requester",
            "agent:operator",
            "--policy",
            str(policy_file),
        ],
    )
    assert replay.exit_code == 1
    assert "approval_already_consumed" in replay.output
    _assert_safe_text(replay.output, tmp_path)

    second = runner.invoke(
        app,
        [
            "skill",
            "request-activation",
            package.package_id,
            "--capability",
            "project.read",
            "--policy",
            str(policy_file),
        ],
    )
    assert second.exit_code == 0, second.output
    second_id = second.output.split("approval_id=")[1].split()[0]
    revoked = runner.invoke(
        app,
        ["skill", "revoke-activation-approval", second_id, "--reason-code", "operator_revoked"],
    )
    assert revoked.exit_code == 0, revoked.output
    assert "status=revoked" in revoked.output
    _assert_safe_text(revoked.output, tmp_path)

    third = runner.invoke(
        app,
        [
            "skill",
            "request-activation",
            package.package_id,
            "--capability",
            "project.read",
            "--policy",
            str(policy_file),
        ],
    )
    assert third.exit_code == 0, third.output
    third_id = third.output.split("approval_id=")[1].split()[0]
    third_digest = third.output.split(" digest=")[1].split()[0]
    rejected = runner.invoke(
        app,
        [
            "approval",
            "reject",
            third_id,
            "--digest",
            third_digest,
            "--reason",
            "declined",
        ],
    )
    assert rejected.exit_code == 0, rejected.output
    assert "status=rejected" in rejected.output
    _assert_safe_text(rejected.output, tmp_path)
    landed = approvals.get(third_id)
    assert landed is not None and landed.status == "rejected"
    assert _audit_events(database)
    _assert_safe_text(_database_text(database), tmp_path)
    for marker in (PACKAGE_TEXT_SENTINEL, SCRIPT_SENTINEL):
        assert marker not in caplog.text


def test_decision_revocation_and_expiry_audit_failure_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    decision_fx = _setup(tmp_path / "decision-audit", monkeypatch)
    record = _request(decision_fx)
    original = decision_fx.approvals._chain.append_in

    def fail_event(event_type: str):
        def wrapper(connection, **kwargs):  # type: ignore[no-untyped-def]
            if kwargs.get("event_type") == event_type:
                raise AuditIntegrityError("audit unavailable")
            return original(connection, **kwargs)

        return wrapper

    monkeypatch.setattr(decision_fx.approvals._chain, "append_in", fail_event("approval_granted"))
    with pytest.raises(AuditIntegrityError):
        _approve(decision_fx, record)
    stored = decision_fx.approvals.get(record.approval_id)
    assert stored is not None and stored.status == "pending"
    assert decision_fx.store.get_active_pointer(NAME) is None
    monkeypatch.setattr(decision_fx.approvals._chain, "append_in", original)
    assert _approve(decision_fx, record).status == "approved"

    revoke_fx = _setup(tmp_path / "revoke-audit", monkeypatch)
    r_record = _request(revoke_fx)
    _approve(revoke_fx, r_record)
    original_revoke = revoke_fx.approvals._chain.append_in

    def fail_revoke(connection, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get("event_type") == "skill_activation_approval_revoked":
            raise AuditIntegrityError("audit unavailable")
        return original_revoke(connection, **kwargs)

    monkeypatch.setattr(revoke_fx.approvals._chain, "append_in", fail_revoke)
    with pytest.raises(AuditIntegrityError):
        revoke_executable_activation_approval(
            revoke_fx.approvals, r_record.approval_id, reason_code="operator_revoked"
        )
    revoked_row = revoke_fx.approvals.get(r_record.approval_id)
    assert revoked_row is not None and revoked_row.status == "approved"
    assert revoke_fx.store.get_active_pointer(NAME) is None
    monkeypatch.setattr(revoke_fx.approvals._chain, "append_in", original_revoke)
    assert (
        revoke_executable_activation_approval(
            revoke_fx.approvals, r_record.approval_id, reason_code="operator_revoked"
        ).status
        == "revoked"
    )

    clock = [1_000_000]
    monkeypatch.setattr("eis.storage.approvals._now_ms", lambda: clock[0])
    monkeypatch.setattr("eis.storage.skills._now_ms", lambda: clock[0])
    expiry_fx = _setup(tmp_path / "expiry-audit", monkeypatch)
    e_record = _request(expiry_fx, ttl_seconds=10)
    _approve(expiry_fx, e_record)
    clock[0] += 10001
    original_expiry = expiry_fx.approvals._chain.append_in

    def fail_expiry(connection, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get("event_type") == "skill_activation_approval_expired":
            raise AuditIntegrityError("audit unavailable")
        return original_expiry(connection, **kwargs)

    monkeypatch.setattr(expiry_fx.approvals._chain, "append_in", fail_expiry)
    with pytest.raises(AuditIntegrityError):
        _activate(expiry_fx, e_record)
    e_row = expiry_fx.approvals.get(e_record.approval_id)
    assert e_row is not None and e_row.status == "approved"
    assert expiry_fx.store.get_active_pointer(NAME) is None
    monkeypatch.setattr(expiry_fx.approvals._chain, "append_in", original_expiry)
    with pytest.raises(SkillActivationError) as excinfo:
        _activate(expiry_fx, e_record)
    assert excinfo.value.code == "approval_expired"
    e_row = expiry_fx.approvals.get(e_record.approval_id)
    assert e_row is not None and e_row.status == "expired"
    assert expiry_fx.store.get_active_pointer(NAME) is None


def test_api_a5_decision_uses_existing_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from eis.api import create_app

    data_root = tmp_path / "data"
    fx = _setup(data_root / "db", monkeypatch)
    monkeypatch.setenv("EIS_DATA_DIR", str(data_root))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy_document()), encoding="utf-8")
    monkeypatch.setenv("EIS_POLICY_FILE", str(policy_file))
    record = _request(fx)
    client = TestClient(create_app(token_provider=lambda: "T" * 43), base_url="http://127.0.0.1")
    auth_headers = {"Authorization": "Bearer " + "T" * 43}
    payload = {"decision": "approve", "digest": record.request_digest, "note": "api review"}
    assert (
        client.post(f"/api/v1/approvals/{record.approval_id}/decision", json=payload).status_code
        == 401
    )
    response = client.post(
        f"/api/v1/approvals/{record.approval_id}/decision",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "approved"
    stored = fx.approvals.get(record.approval_id)
    assert stored is not None and stored.status == "approved"
    assert fx.store.get_active_pointer(NAME) is None
    execute = client.post(
        f"/api/v1/approvals/{record.approval_id}/execute",
        json={"digest": record.request_digest},
        headers=auth_headers,
    )
    assert execute.status_code == 409
