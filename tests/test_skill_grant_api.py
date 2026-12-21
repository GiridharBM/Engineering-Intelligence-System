# SPDX-License-Identifier: Apache-2.0

"""Narrow bearer-authenticated user grant/revoke API (ADR-076)."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from eis.api import create_app
from eis.cli import app as cli_app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.skill_activation import (
    activate_executable_skill_approval,
    approve_skill_activation_approval,
    request_executable_activation_approval,
)
from eis.core.skill_evaluation import (
    EVALUATION_HARNESS_VERSION,
    SANDBOX_PROFILE_VERSION,
    EvaluationDraft,
    EvaluationProfile,
    evaluation_profile_from_config,
)
from eis.core.skill_grants import effective_capabilities
from eis.core.skill_packages import (
    VALIDATOR_VERSION,
    activate_skill,
    quarantine_and_validate,
)
from eis.policy import PolicyEngine
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import default_database
from eis.storage.skills import SkillPackageStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
NAME = "demo-skill"
SENTINEL = "GRANT-API-SENTINEL-DO-NOT-LEAK"
SECRET = "grant-secret-value"
POLICY_MARKER = "policy-file-secret-do-not-return"
IMAGE = "docker.io/library/alpine@sha256:" + "a" * 64
PROFILE = EvaluationProfile(
    image_digest="sha256:" + "a" * 64,
    seccomp_profile_hash="sha256:" + "b" * 64,
)
DAY_MS = 86_400_000


def _policy(*, grant: bool = True, ceiling: bool = True, executable: bool = False):
    rules: list[dict[str, str]] = []
    versions = ["1.0.0", "2.0.0"]
    for version in versions:
        version_id = version.replace(".", "-")
        resource = f"skill:{NAME}@{version}"
        if executable:
            rules.append(
                {
                    "id": f"install-{version_id}",
                    "principal": "user",
                    "action": "skill.install",
                    "resource": resource,
                    "effect": "allow",
                }
            )
        if grant:
            for principal in ("agent:operator", "user"):
                rules.append(
                    {
                        "id": f"grant-{principal.replace(chr(58), chr(45))}-{version_id}",
                        "principal": principal,
                        "action": "skill.grant_capability",
                        "resource": resource,
                        "effect": "allow",
                    }
                )
        if ceiling:
            for capability in ("project.read", "knowledge.read", "security.scan"):
                rules.append(
                    {
                        "id": f"ceiling-{capability.replace(chr(46), chr(45))}-{version_id}",
                        "principal": f"skill:{NAME}@{version}",
                        "action": capability,
                        "resource": resource,
                        "effect": "allow",
                    }
                )
    return {"version": "grant-api-v1", "default": "deny", "rules": rules}


def _package(
    tmp_path: Path,
    label: str,
    *,
    version: str = "1.0.0",
    entrypoint: str | None = None,
    capabilities: list[str] | None = None,
) -> Path:
    skill_md = f"---\nname: {NAME}\ndescription: Demo\n---\n# Demo\n{SENTINEL}\n".encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": NAME,
            "version": version,
            "capabilities": capabilities or ["project.read", "knowledge.read"],
            "entrypoint": entrypoint,
        }
    ).encode()
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
        if entrypoint:
            archive.writestr(entrypoint, b"#!/bin/sh\necho pwned\n")
    return path


def _evaluation_draft(package, *, entrypoint: str = "scripts/run.sh", profile=PROFILE):
    return EvaluationDraft(
        package_id=package.package_id,
        package_hash=package.package_hash,
        skill_name=NAME,
        version=package.version,
        entrypoint_sha256=hashlib.sha256(entrypoint.encode()).hexdigest(),
        harness_version=EVALUATION_HARNESS_VERSION,
        validator_version=VALIDATOR_VERSION,
        image_digest=profile.image_digest,
        seccomp_profile_hash=profile.seccomp_profile_hash,
        sandbox_profile_version=SANDBOX_PROFILE_VERSION,
        result="passed",
        reason_code=None,
        exit_code=0,
        timed_out=False,
        truncated=False,
        duration_ms=1,
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        stdout_bytes=0,
        stderr_bytes=0,
    )


def _setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, policy=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)
    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EIS_T2_SECCOMP", str(seccomp))
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy or _policy()), encoding="utf-8")
    monkeypatch.setenv("EIS_POLICY_FILE", str(policy_path))
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    store = SkillPackageStore(database)
    quarantine = tmp_path / "quarantine"
    v1, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    v2, _ = quarantine_and_validate(
        _package(tmp_path, "v2", version="2.0.0"), quarantine, store, actor="test"
    )
    activate_skill(store, v1.package_id, actor="test")
    engine = _load_engine(policy_path)
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    return client, database, store, quarantine, v1, v2, policy_path, engine, seccomp


def _load_policy(path: Path):
    from eis.policy import load_policy

    return load_policy(path)


def _load_engine(path: Path) -> PolicyEngine:
    return PolicyEngine(_load_policy(path))


def _safe_assert(text: str, tmp_path: Path, quarantine: Path) -> None:
    for marker in (
        SENTINEL,
        SECRET,
        POLICY_MARKER,
        str(tmp_path),
        str(quarantine),
        "payload_json",
        "prev_hash",
    ):
        assert marker not in text


def test_grant_routes_are_authenticated_strict_and_user_only() -> None:
    app = create_app(token_provider=lambda: TOKEN)
    schema = app.openapi()
    for path in (
        "/api/v1/skills/grant",
        "/api/v1/skills/revoke-grant",
        "/api/v1/skills/revoke-grant/{grant_id}",
    ):
        assert path in schema["paths"]
        assert set(schema["paths"][path]) == {"post"}, path
    grant_schema = schema["components"]["schemas"]["SkillGrantRequest"]
    revoke_schema = schema["components"]["schemas"]["SkillRevokeGrantRequest"]
    assert grant_schema["additionalProperties"] is False
    assert revoke_schema["additionalProperties"] is False
    assert "principal" not in grant_schema["properties"]
    assert "policy" not in grant_schema["properties"]
    forbidden = ("evaluate", "invoke", "install", "upload", "activate-approved")
    for path in schema["paths"]:
        if "/api/v1/skills" in path:
            assert not any(word in path for word in forbidden), path

    client = TestClient(app, base_url="http://127.0.0.1")
    for path, payload in (
        ("/api/v1/skills/grant", {"identifier": "pkg_" + "1" * 32, "capability": ["project.read"]}),
        ("/api/v1/skills/revoke-grant", {"grant_id": "grt_" + "1" * 32}),
        ("/api/v1/skills/revoke-grant/grt_" + "1" * 32, {}),
    ):
        denied = client.post(path, json=payload)
        assert denied.status_code == 401, path
        wrong = client.post(path, json=payload, headers={"Authorization": "Bearer wrong-token"})
        assert wrong.status_code == 401, path
        assert wrong.json()["detail"] == "authentication_required"


def test_grant_intersection_safe_response_and_effective_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, _v2, policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch
    )
    response = client.post(
        "/api/v1/skills/grant",
        json={
            "identifier": v1.package_hash,
            "capability": ["project.read", "security.scan", "project.read"],
            "ttl_seconds": 7 * 86_400,
        },
        headers=AUTH,
    )
    assert response.status_code == 422 and response.json()["detail"] == "duplicate_capability"

    granted = client.post(
        "/api/v1/skills/grant",
        json={
            "identifier": v1.package_id,
            "capability": ["project.read", "security.scan"],
            "ttl_seconds": 7 * 86_400,
        },
        headers=AUTH,
    )
    assert granted.status_code == 200, granted.text
    body = granted.json()
    assert set(body) == {
        "grant_id",
        "skill_name",
        "version",
        "package_id",
        "package_hash",
        "principal",
        "capabilities",
        "status",
        "expires_at_ms",
    }
    assert body["principal"] == "user"
    assert body["capabilities"] == ["project.read"]
    assert body["status"] == "active"
    assert body["package_hash"] == v1.package_hash
    _safe_assert(granted.text, tmp_path, quarantine)
    with database.connect() as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM skill_grants WHERE principal = 'user' AND status = 'active'"
            ).fetchone()[0]
            == 1
        )
    engine = _load_engine(policy_path)
    assert effective_capabilities(store, engine, NAME, "user") == {"project.read"}

    replay = client.post(
        "/api/v1/skills/grant",
        json={"identifier": v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert replay.status_code == 409 and replay.json()["detail"] == "grant_conflict"
    assert AuditChainStore(database).status().ok


def test_strict_request_validation_and_policy_default_deny(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, _v2, policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch
    )
    invalid_bodies = (
        {"identifier": "../outside", "capability": ["project.read"]},
        {"identifier": v1.package_id, "capability": ["project.read"], "principal": "agent:other"},
        {"identifier": v1.package_id, "capability": ["project.*"]},
        {"identifier": v1.package_id, "capability": ["project.write"]},
        {"identifier": v1.package_id, "capability": ["foo.bar"]},
        {"identifier": v1.package_id, "capability": []},
        {"identifier": v1.package_id, "capability": ["project.read"], "ttl_seconds": 0},
        {"identifier": v1.package_id, "capability": ["project.read"], "ttl_seconds": 315_360_001},
        {"identifier": v1.package_id, "capability": "project.read"},
    )
    for body in invalid_bodies:
        response = client.post("/api/v1/skills/grant", json=body, headers=AUTH)
        assert response.status_code == 422, (body, response.text)
        _safe_assert(response.text, tmp_path, quarantine)
    assert store.list_grants(skill_name=NAME) == ()

    policy_path.write_text(
        json.dumps({"version": "deny", "default": "deny", "rules": []}), encoding="utf-8"
    )
    denied = client.post(
        "/api/v1/skills/grant",
        json={"identifier": v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert denied.status_code == 409 and denied.json()["detail"] == "grant_denied_policy"
    assert store.list_grants(skill_name=NAME) == ()
    _safe_assert(denied.text, tmp_path, quarantine)

    unknown = client.post(
        "/api/v1/skills/revoke-grant", json={"grant_id": "grt_" + "0" * 32}, headers=AUTH
    )
    assert unknown.status_code == 404 and unknown.json()["detail"] == "grant_not_found"
    assert AuditChainStore(database).status().ok


def test_wrong_pointer_expiry_and_revocation_take_effect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, v2, policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch
    )
    body = {"identifier": v1.package_id, "capability": ["project.read"], "ttl_seconds": 3600}
    granted = client.post("/api/v1/skills/grant", json=body, headers=AUTH)
    assert granted.status_code == 200
    grant_id = granted.json()["grant_id"]
    activate_skill(store, v2.package_id, actor="test")
    stale = client.post("/api/v1/skills/grant", json=body, headers=AUTH)
    assert stale.status_code == 409 and stale.json()["detail"] == "skill_not_active"

    engine = _load_engine(policy_path)
    assert (
        effective_capabilities(
            store, engine, NAME, "user", now_ms=int(time.time() * 1000) + 3_600_001
        )
        == frozenset()
    )
    revoked = client.post("/api/v1/skills/revoke-grant", json={"grant_id": grant_id}, headers=AUTH)
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    assert effective_capabilities(store, engine, NAME, "user") == frozenset()
    again = client.post(f"/api/v1/skills/revoke-grant/{grant_id}", headers=AUTH)
    assert again.status_code == 200 and again.json()["status"] == "revoked"
    assert effective_capabilities(store, engine, NAME, "user") == frozenset()

    # The API can only revoke the authenticated local user's own grants.
    other = CliRunner().invoke(
        cli_app,
        [
            "skill",
            "grant",
            v2.package_id,
            "--principal",
            "agent:reviewer",
            "--capability",
            "project.read",
            "--policy",
            str(policy_path),
        ],
    )
    assert other.exit_code == 0, other.output
    other_id = other.output.split("grant_id=")[1].split()[0]
    denied = client.post("/api/v1/skills/revoke-grant", json={"grant_id": other_id}, headers=AUTH)
    assert denied.status_code == 404 and denied.json()["detail"] == "grant_not_found"
    assert store.get_grant(other_id).status == "active"
    assert AuditChainStore(database).status().ok
    for response in (granted, stale, revoked, again, denied):
        _safe_assert(response.text, tmp_path, quarantine)


def test_executable_grant_requires_a5_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, _v1, _v2, policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch, policy=_policy(executable=True)
    )
    executable, _ = quarantine_and_validate(
        _package(
            tmp_path,
            "exec",
            entrypoint="scripts/run.sh",
            capabilities=["project.read", "security.scan"],
        ),
        quarantine,
        store,
        actor="test",
    )
    active_profile = evaluation_profile_from_config(IMAGE, _seccomp)
    store.record_evaluation(_evaluation_draft(executable, profile=active_profile), actor="test")
    approvals = ApprovalStore(database)
    engine = _load_engine(policy_path)
    service = _policy_service(database, policy_path)
    request = request_executable_activation_approval(
        store,
        approvals,
        service,
        engine,
        executable.package_id,
        approved_capabilities=("project.read",),
        requester="agent:operator",
    )
    approve_skill_activation_approval(
        store, approvals, service, engine, request.approval_id, request.request_digest
    )
    activated = activate_executable_skill_approval(
        store,
        approvals,
        service,
        engine,
        request.approval_id,
        request.request_digest,
        requester="agent:operator",
    )
    assert activated.status == "active"

    granted = client.post(
        "/api/v1/skills/grant",
        json={
            "identifier": executable.package_id,
            "capability": ["project.read", "security.scan"],
        },
        headers=AUTH,
    )
    assert granted.status_code == 200, granted.text
    assert granted.json()["capabilities"] == ["project.read"]
    assert granted.json()["package_hash"] == executable.package_hash
    _safe_assert(granted.text, tmp_path, quarantine)
    assert effective_capabilities(store, engine, NAME, "user") == {"project.read"}
    assert AuditChainStore(database).status().ok


def _policy_service(database, policy_path):
    from eis.core.policy_service import PolicyService
    from eis.storage.policy_decisions import SqlitePolicyDecisionSink

    return PolicyService(_load_engine(policy_path), SqlitePolicyDecisionSink(database))


def test_broken_chain_and_audit_failure_roll_back_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, _v2, _policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch
    )
    with database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    broken = client.post(
        "/api/v1/skills/grant",
        json={"identifier": v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert broken.status_code == 503 and broken.json()["detail"] == "audit_integrity_failure"
    assert store.list_grants(skill_name=NAME) == ()

    repaired, repaired_db, repaired_store, _q, rep_v1, *_rest = _setup(
        tmp_path / "repaired", monkeypatch
    )
    original_append = AuditChainStore.append_in

    def fail_event(self: AuditChainStore, connection: object, **kwargs: object) -> object:
        if kwargs.get("event_type") in {"skill_capability_granted", "skill_capability_revoked"}:
            raise AuditIntegrityError("audit unavailable")
        return original_append(self, connection, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AuditChainStore, "append_in", fail_event)
    failed = repaired.post(
        "/api/v1/skills/grant",
        json={"identifier": rep_v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert failed.status_code == 503 and failed.json()["detail"] == "audit_integrity_failure"
    assert repaired_store.list_grants(skill_name=NAME) == ()
    monkeypatch.setattr(AuditChainStore, "append_in", original_append)
    recovered = repaired.post(
        "/api/v1/skills/grant",
        json={"identifier": rep_v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert recovered.status_code == 200
    grant_id = recovered.json()["grant_id"]
    monkeypatch.setattr(AuditChainStore, "append_in", fail_event)
    failed_revoke = repaired.post(
        "/api/v1/skills/revoke-grant", json={"grant_id": grant_id}, headers=AUTH
    )
    assert failed_revoke.status_code == 503
    assert repaired_store.get_grant(grant_id).status == "active"
    monkeypatch.setattr(AuditChainStore, "append_in", original_append)
    assert AuditChainStore(repaired_db).status().ok
    for response in (broken, failed, recovered, failed_revoke):
        _safe_assert(response.text, tmp_path, quarantine)


def test_api_and_cli_share_grant_and_revoke_services(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client, database, store, quarantine, v1, _v2, _policy_path, _engine, _seccomp = _setup(
        tmp_path, monkeypatch
    )
    calls: list[str] = []
    original_grant = SkillPackageStore.record_grant
    original_revoke = SkillPackageStore.revoke_grant_record

    def counted_grant(self: SkillPackageStore, draft, **kwargs: object):
        calls.append(str(kwargs.get("actor")))
        return original_grant(self, draft, **kwargs)  # type: ignore[arg-type]

    def counted_revoke(self: SkillPackageStore, grant_id: str, **kwargs: object):
        calls.append(str(kwargs.get("actor")))
        return original_revoke(self, grant_id, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SkillPackageStore, "record_grant", counted_grant)
    monkeypatch.setattr(SkillPackageStore, "revoke_grant_record", counted_revoke)
    api_grant = client.post(
        "/api/v1/skills/grant",
        json={"identifier": v1.package_id, "capability": ["project.read"]},
        headers=AUTH,
    )
    assert api_grant.status_code == 200
    api_grant_id = api_grant.json()["grant_id"]
    api_revoke = client.post(
        "/api/v1/skills/revoke-grant", json={"grant_id": api_grant_id}, headers=AUTH
    )
    assert api_revoke.status_code == 200
    cli_grant = CliRunner().invoke(
        cli_app,
        [
            "skill",
            "grant",
            v1.package_id,
            "--principal",
            "user",
            "--capability",
            "knowledge.read",
            "--policy",
            str(_policy_path),
        ],
    )
    assert cli_grant.exit_code == 0, cli_grant.output
    cli_grant_id = cli_grant.output.split("grant_id=")[1].split()[0]
    cli_revoke = CliRunner().invoke(
        cli_app, ["skill", "revoke-grant", cli_grant_id, "--policy", str(_policy_path)]
    )
    assert cli_revoke.exit_code == 0, cli_revoke.output
    api_revoke_again = client.post(
        "/api/v1/skills/revoke-grant", json={"grant_id": cli_grant_id}, headers=AUTH
    )
    assert api_revoke_again.status_code == 200
    assert calls and set(calls) == {"user"} and len(calls) >= 4
    assert store.get_grant(api_grant_id).status == "revoked"
    assert store.get_grant(cli_grant_id).status == "revoked"
    assert len(store.list_grants(skill_name=NAME)) == 2
    for text in (api_grant.text, cli_grant.output, api_revoke.text, cli_revoke.output, caplog.text):
        _safe_assert(text, tmp_path, quarantine)
    assert AuditChainStore(database).status().ok
