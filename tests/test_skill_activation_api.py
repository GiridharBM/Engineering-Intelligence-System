# SPDX-License-Identifier: Apache-2.0

"""Bearer-authenticated declarative skill activation and pointer lifecycle API."""

from __future__ import annotations

import json
import logging
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from eis.api import create_app
from eis.cli import app as cli_app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.skill_packages import quarantine_and_validate
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import default_database
from eis.storage.skills import SkillPackageStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
NAME = "demo-skill"
SENTINEL = "SKILL-ACTIVATION-API-SENTINEL-DO-NOT-LEAK"
SECRET = "activation-secret-value"
ROOT_MARKER = "ROOT-PATH-DO-NOT-LEAK"
MUTATION_ROUTES = (
    "/api/v1/skills/activate",
    "/api/v1/skills/{skill_name}/deactivate",
    "/api/v1/skills/{skill_name}/revoke",
)


def _policy(*, allow_install: bool = True, allow_revoke: bool = True, versioned: bool = False):
    rules: list[dict[str, str]] = []
    resources = [f"skill:{NAME}@1.0.0", f"skill:{NAME}@2.0.0"]
    for resource in resources:
        if allow_install:
            rules.append(
                {
                    "id": f"allow-install-{len(rules)}",
                    "principal": "user",
                    "action": "skill.install",
                    "resource": resource,
                    "effect": "allow",
                }
            )
        if allow_revoke:
            rules.append(
                {
                    "id": f"allow-revoke-{len(rules)}",
                    "principal": "user",
                    "action": "skill.revoke",
                    "resource": resource,
                    "effect": "allow",
                }
            )
    return {"version": "skill-activation-api-v1", "default": "deny", "rules": rules}


def _package(
    tmp_path: Path,
    label: str,
    *,
    version: str = "1.0.0",
    entrypoint: str | None = None,
    invalid: bool = False,
) -> Path:
    skill_md = (f"---\nname: {NAME}\ndescription: Demo skill\n---\n# Demo\n{SENTINEL}\n").encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": NAME,
            "version": version,
            "capabilities": ["project.write"] if invalid else ["project.read"],
            "entrypoint": entrypoint,
        }
    ).encode()
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
        if entrypoint:
            archive.writestr(entrypoint, b"print('pwned')\n")
    return path


def _setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, policy: dict[str, object] | None = None
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy or _policy()), encoding="utf-8")
    monkeypatch.setenv("EIS_POLICY_FILE", str(policy_path))
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    store = SkillPackageStore(database)
    quarantine = settings.data_dir / "skill-quarantine"
    v1, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    v2, _ = quarantine_and_validate(
        _package(tmp_path, "v2", version="2.0.0"), quarantine, store, actor="test"
    )
    executable, _ = quarantine_and_validate(
        _package(tmp_path, "exec", entrypoint="scripts/run.py"),
        quarantine,
        store,
        actor="test",
    )
    invalid, _ = quarantine_and_validate(
        _package(tmp_path, "invalid", invalid=True), quarantine, store, actor="test"
    )
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    return client, database, store, quarantine, v1, v2, executable, invalid, policy_path


def _safe_assert(text: str, tmp_path: Path, quarantine: Path) -> None:
    for marker in (
        SENTINEL,
        SECRET,
        ROOT_MARKER,
        "project.read",
        "capabilities",
        "payload_json",
        str(tmp_path),
        str(quarantine),
    ):
        assert marker not in text


def test_activation_routes_are_authenticated_and_strict() -> None:
    app = create_app(token_provider=lambda: TOKEN)
    schema = app.openapi()
    for path in MUTATION_ROUTES:
        assert path in schema["paths"]
        assert set(schema["paths"][path]) == {"post"}, path
    activate_schema = schema["components"]["schemas"]["SkillActivateRequest"]
    lifecycle_schema = schema["components"]["schemas"]["SkillLifecycleRequest"]
    assert activate_schema["additionalProperties"] is False
    assert lifecycle_schema["additionalProperties"] is False
    assert activate_schema["properties"]["identifier"]["maxLength"] == 64
    forbidden = ("install", "execute", "invoke", "evaluate", "grant", "upload", "bytes")
    for path in schema["paths"]:
        if "/api/v1/skills" in path:
            assert not any(word in path for word in forbidden), path

    client = TestClient(app, base_url="http://127.0.0.1")
    for path, payload in (
        ("/api/v1/skills/activate", {"identifier": "pkg_" + "1" * 32}),
        (f"/api/v1/skills/{NAME}/deactivate", {}),
        (f"/api/v1/skills/{NAME}/revoke", {}),
    ):
        denied = client.post(path, json=payload)
        assert denied.status_code == 401, path
        wrong = client.post(path, json=payload, headers={"Authorization": "Bearer wrong-token"})
        assert wrong.status_code == 401, path
        assert wrong.json()["detail"] == "authentication_required"


def test_activation_switch_idempotence_deactivate_revoke_and_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, v2, _executable, _invalid, _policy_path = _setup(
        tmp_path, monkeypatch
    )
    first = client.post("/api/v1/skills/activate", json={"identifier": v1.package_id}, headers=AUTH)
    assert first.status_code == 200, first.text
    body = first.json()
    assert set(body) == {
        "skill_name",
        "package_id",
        "package_hash",
        "version",
        "status",
        "created_at_ms",
        "updated_at_ms",
    }
    assert body["status"] == "active" and body["package_id"] == v1.package_id
    _safe_assert(first.text, tmp_path, quarantine)

    repeat = client.post(
        "/api/v1/skills/activate", json={"identifier": v1.package_hash}, headers=AUTH
    )
    assert repeat.status_code == 200 and repeat.json()["package_id"] == v1.package_id
    with database.connect() as connection:
        activations = connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type = 'skill_version_activated'"
        ).fetchone()[0]
    assert activations == 1

    switched = client.post(
        "/api/v1/skills/activate", json={"identifier": v2.package_id}, headers=AUTH
    )
    assert switched.status_code == 200 and switched.json()["version"] == "2.0.0"
    assert store.get_active_pointer(NAME) is not None
    assert store.get_active_pointer(NAME).package_id == v2.package_id  # type: ignore[union-attr]

    deactivated = client.post(f"/api/v1/skills/{NAME}/deactivate", headers=AUTH)
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["status"] == "deactivated"
    assert store.get_active_pointer(NAME) is None
    pointers = client.get("/api/v1/skills/pointers", headers=AUTH).json()
    assert pointers and pointers[0]["status"] == "deactivated"

    reactivated = client.post(
        "/api/v1/skills/activate", json={"identifier": v1.package_id}, headers=AUTH
    )
    assert reactivated.status_code == 200
    revoked = client.post(f"/api/v1/skills/{NAME}/revoke", headers=AUTH)
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    assert store.get_active_pointer(NAME) is None
    after_revoke = client.post(f"/api/v1/skills/{NAME}/deactivate", headers=AUTH)
    assert after_revoke.status_code == 404 and after_revoke.json()["detail"] == "skill_not_found"
    for response in (first, repeat, switched, deactivated, reactivated, revoked, after_revoke):
        _safe_assert(response.text, tmp_path, quarantine)
    assert AuditChainStore(database).status().ok


def test_mutation_validation_and_denials_leave_pointer_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, _v2, executable, invalid, policy_path = _setup(
        tmp_path, monkeypatch
    )
    invalid_requests = (
        ({"identifier": "../outside"}, 422, "invalid_identifier"),
        ({"identifier": "pkg_" + "0" * 32}, 404, "package_not_found"),
        ({"identifier": v1.package_id, "actor": "agent:attacker"}, 422, None),
        ({"identifier": v1.package_id, "policy": {}}, 422, None),
    )
    for payload, status, detail in invalid_requests:
        response = client.post("/api/v1/skills/activate", json=payload, headers=AUTH)
        assert response.status_code == status, (payload, response.text)
        if detail:
            assert response.json()["detail"] == detail
        assert store.get_active_pointer(NAME) is None

    for package, code in (
        (executable, "activation_denied_executable"),
        (invalid, "activation_denied_invalid"),
    ):
        response = client.post(
            "/api/v1/skills/activate", json={"identifier": package.package_id}, headers=AUTH
        )
        assert response.status_code == 409 and response.json()["detail"] == code
        _safe_assert(response.text, tmp_path, quarantine)

    for path in (f"/api/v1/skills/{NAME}/deactivate", f"/api/v1/skills/{NAME}/revoke"):
        response = client.post(path, json={"unexpected": True}, headers=AUTH)
        assert response.status_code == 422
        assert store.get_active_pointer(NAME) is None
        response = client.post("/api/v1/skills/%2E%2E%2Fdemo/deactivate", headers=AUTH)
        assert response.status_code in {404, 422}

    deny_policy = {"version": "deny", "default": "deny", "rules": []}
    policy_path.write_text(json.dumps(deny_policy), encoding="utf-8")
    denied = client.post(
        "/api/v1/skills/activate", json={"identifier": v1.package_id}, headers=AUTH
    )
    assert denied.status_code == 409 and denied.json()["detail"] == "policy_denied"
    assert store.get_active_pointer(NAME) is None
    policy_path.write_text(json.dumps(_policy()), encoding="utf-8")
    assert AuditChainStore(database).status().ok


def test_broken_chain_and_failing_audit_sink_prevent_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, quarantine, v1, _v2, _executable, _invalid, _policy_path = _setup(
        tmp_path, monkeypatch
    )
    with database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    broken = client.post(
        "/api/v1/skills/activate", json={"identifier": v1.package_id}, headers=AUTH
    )
    assert broken.status_code == 503 and broken.json()["detail"] == "audit_integrity_failure"
    assert store.get_active_pointer(NAME) is None
    _safe_assert(broken.text, tmp_path, quarantine)

    repaired = tmp_path / "repaired"
    fresh_client, fresh_db, fresh_store, _q, fresh_v1, *_rest = _setup(
        repaired, monkeypatch, policy=_policy()
    )
    original_append = AuditChainStore.append_in

    def fail_skill_event(self: AuditChainStore, connection: object, **kwargs: object) -> object:
        if str(kwargs.get("event_type", "")).startswith("skill_version"):
            raise AuditIntegrityError("audit unavailable")
        return original_append(self, connection, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AuditChainStore, "append_in", fail_skill_event)
    failed = fresh_client.post(
        "/api/v1/skills/activate", json={"identifier": fresh_v1.package_id}, headers=AUTH
    )
    assert failed.status_code == 503 and failed.json()["detail"] == "audit_integrity_failure", (
        failed.text
    )
    assert fresh_store.get_active_pointer(NAME) is None
    assert fresh_db.path.exists()
    monkeypatch.setattr(AuditChainStore, "append_in", original_append)
    recovered = fresh_client.post(
        "/api/v1/skills/activate", json={"identifier": fresh_v1.package_id}, headers=AUTH
    )
    assert recovered.status_code == 200
    assert AuditChainStore(fresh_db).status().ok


def test_api_and_cli_share_the_activation_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client, database, store, quarantine, v1, v2, _executable, _invalid, _policy_path = _setup(
        tmp_path, monkeypatch
    )
    calls: list[str] = []
    original = SkillPackageStore.set_active_pointer

    def counted(self: SkillPackageStore, **kwargs: object) -> object:
        calls.append(str(kwargs.get("actor")))
        return original(self, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SkillPackageStore, "set_active_pointer", counted)
    api_response = client.post(
        "/api/v1/skills/activate", json={"identifier": v1.package_id}, headers=AUTH
    )
    assert api_response.status_code == 200
    cli_result = CliRunner().invoke(cli_app, ["skill", "activate", v2.package_id])
    assert cli_result.exit_code == 0, cli_result.output
    assert calls == ["user", "user"]
    assert store.get_active_pointer(NAME).package_id == v2.package_id  # type: ignore[union-attr]
    assert len(store.list_pointers()) == 1
    assert store.get_package(v1.package_id).version == "1.0.0"
    _safe_assert(api_response.text, tmp_path, quarantine)
    _safe_assert(cli_result.output, tmp_path, quarantine)
    _safe_assert(caplog.text, tmp_path, quarantine)
    assert AuditChainStore(database).status().ok
