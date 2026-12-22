# SPDX-License-Identifier: Apache-2.0

"""M4 skill grants: intersection, policy gate, expiry/revocation, atomicity."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.core.audit_chain import AuditIntegrityError
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.skill_grants import (
    effective_capabilities,
    grant_skill_capabilities,
    revoke_skill_grant,
)
from eis.core.skill_packages import activate_skill, quarantine_and_validate
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.skills import SkillPackageStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()
DAY_MS = 86_400_000


def _package(
    tmp_path: Path,
    label: str,
    *,
    version: str = "1.0.0",
    capabilities: list[str] | None = None,
    entrypoint: str | None = None,
) -> Path:
    skill_md = f"---\nname: demo-skill\ndescription: Demo\n---\n# Demo\n{SENTINEL}\n".encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": "demo-skill",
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
            archive.writestr(entrypoint, b"print('x')\n")
    return path


def _policy_dict(*, grantor: bool = True, ceiling: bool = True) -> dict[str, object]:
    rules: list[dict[str, object]] = []
    if grantor:
        rules.append(
            {
                "id": "grant-allow",
                "principal": "agent:operator",
                "action": "skill.grant_capability",
                "resource": "skill:demo-skill@1.0.0",
                "effect": "allow",
            }
        )
        rules.append(
            {
                "id": "grant-allow-v2",
                "principal": "agent:operator",
                "action": "skill.grant_capability",
                "resource": "skill:demo-skill@2.0.0",
                "effect": "allow",
            }
        )
    if ceiling:
        rules.append(
            {
                "id": "ceiling-read",
                "principal": "skill:demo-skill@1.0.0",
                "action": "project.read",
                "resource": "skill:demo-skill@1.0.0",
                "effect": "allow",
            }
        )
        rules.append(
            {
                "id": "ceiling-read-v2",
                "principal": "skill:demo-skill@2.0.0",
                "action": "project.read",
                "resource": "skill:demo-skill@2.0.0",
                "effect": "allow",
            }
        )
    return {"version": "test-v1", "default": "deny", "rules": rules}


def _services(database: SqliteDatabase, *, policy_dict: dict[str, object] | None = None):
    policy = Policy.from_dict(policy_dict or _policy_dict())
    engine = PolicyEngine(policy)
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    return service, engine


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, SkillPackageStore, Path]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SkillPackageStore(database)
    quarantine = tmp_path / "quarantine"
    package, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    activate_skill(store, package.package_id, actor="test")
    return database, store, quarantine


def test_grant_intersection_and_effective_check(tmp_path: Path) -> None:
    database, store, _quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    package = store.list_packages()[0]

    grant = grant_skill_capabilities(
        store,
        service,
        engine,
        package.package_id,
        principal="agent:reviewer",
        approved=["project.read", "knowledge.read", "security.scan"],
        ttl_ms=30 * DAY_MS,
        actor="test",
        now_ms=1_000_000,
    )

    # Intersection: requested {read, knowledge} ∩ approved {read, knowledge,
    # scan} ∩ ceiling {project.read} = {project.read}.
    assert grant.capabilities == ("project.read",)
    assert grant.expires_at_ms == 1_000_000 + 30 * DAY_MS
    assert effective_capabilities(
        store, engine, "demo-skill", "agent:reviewer", now_ms=1_000_001
    ) == {"project.read"}
    assert (
        effective_capabilities(store, engine, "demo-skill", "agent:other", now_ms=1_000_001)
        == frozenset()
    )


def test_empty_intersection_and_denied_capability_classes(tmp_path: Path) -> None:
    database, store, _quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    package = store.list_packages()[0]

    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            store,
            service,
            engine,
            package.package_id,
            principal="agent:reviewer",
            approved=["security.scan"],
            ttl_ms=DAY_MS,
        )
    assert excinfo.value.code == "empty_intersection"

    for approved, code in (
        (["project.write"], "reserved_capability"),
        (["secret.read"], "reserved_capability"),
        (["skill.install"], "reserved_capability"),
        (["project.*"], "invalid_capability"),
        (["foo.bar"], "unsupported_capability"),
        (["project.read", "project.read"], "duplicate_capability"),
    ):
        with pytest.raises(IncidentError) as excinfo:
            grant_skill_capabilities(
                store,
                service,
                engine,
                package.package_id,
                principal="agent:reviewer",
                approved=approved,
                ttl_ms=DAY_MS,
            )
        assert excinfo.value.code == code, approved
    assert store.list_grants(skill_name="demo-skill") == ()


def test_policy_default_deny_blocks_grant_and_revoke(tmp_path: Path) -> None:
    database, store, _quarantine = _fixture(tmp_path)
    package = store.list_packages()[0]

    deny_service, deny_engine = _services(database, policy_dict=_policy_dict(grantor=False))
    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            store,
            deny_service,
            deny_engine,
            package.package_id,
            principal="agent:reviewer",
            approved=["project.read"],
            ttl_ms=DAY_MS,
        )
    assert excinfo.value.code == "grant_denied_policy"
    assert store.list_grants(skill_name="demo-skill") == ()

    service, engine = _services(database)
    grant = grant_skill_capabilities(
        store,
        service,
        engine,
        package.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
    )
    with pytest.raises(IncidentError) as excinfo:
        revoke_skill_grant(store, deny_service, grant.grant_id, actor="test")
    assert excinfo.value.code == "grant_denied_policy"
    assert effective_capabilities(store, engine, "demo-skill", "agent:reviewer") == {"project.read"}


def test_expiry_revocation_and_version_switch(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    v1 = store.list_packages()[0]

    grant = grant_skill_capabilities(
        store,
        service,
        engine,
        v1.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=1000,
        actor="test",
        now_ms=1_000_000,
    )
    assert effective_capabilities(
        store, engine, "demo-skill", "agent:reviewer", now_ms=1_000_999
    ) == {"project.read"}
    assert (
        effective_capabilities(store, engine, "demo-skill", "agent:reviewer", now_ms=1_001_000)
        == frozenset()
    )

    revoked = revoke_skill_grant(store, service, grant.grant_id, actor="test")
    assert revoked.status == "revoked"
    assert revoked.revoked_at_ms is not None
    assert (
        effective_capabilities(store, engine, "demo-skill", "agent:reviewer", now_ms=1_000_500)
        == frozenset()
    )

    # Re-grant, then switch versions: old grant must not carry over.
    grant2 = grant_skill_capabilities(
        store,
        service,
        engine,
        v1.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
        now_ms=2_000_000,
    )
    v2, _ = quarantine_and_validate(
        _package(tmp_path, "v2", version="2.0.0"), quarantine, store, actor="test"
    )
    activate_skill(store, v2.package_id, actor="test")
    assert (
        effective_capabilities(store, engine, "demo-skill", "agent:reviewer", now_ms=2_000_500)
        == frozenset()
    )
    grant_v2 = grant_skill_capabilities(
        store,
        service,
        engine,
        v2.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
        now_ms=2_000_000,
    )
    assert grant_v2.package_hash == v2.package_hash
    assert effective_capabilities(
        store, engine, "demo-skill", "agent:reviewer", now_ms=2_000_500
    ) == {"project.read"}
    assert grant2.grant_id != grant_v2.grant_id


def test_inactive_and_executable_grants_denied(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    inactive, _ = quarantine_and_validate(
        _package(tmp_path, "inactive", version="3.0.0"), quarantine, store, actor="test"
    )
    # v3 never activated and has no ceiling rule; activation check comes first.
    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            store,
            service,
            engine,
            inactive.package_id,
            principal="agent:reviewer",
            approved=["project.read"],
            ttl_ms=DAY_MS,
        )
    assert excinfo.value.code == "skill_not_active"

    executable, _ = quarantine_and_validate(
        _package(tmp_path, "exec", entrypoint="scripts/run.py"), quarantine, store, actor="test"
    )
    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            store,
            service,
            engine,
            executable.package_id,
            principal="agent:reviewer",
            approved=["project.read"],
            ttl_ms=DAY_MS,
        )
    assert excinfo.value.code == "activation_denied_executable"
    assert store.list_grants(skill_name="demo-skill") == ()


def test_grant_does_not_modify_package_pointer_or_files(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    package_before = store.list_packages()[0]
    pointer_before = store.get_active_pointer("demo-skill")
    files_before = {
        p.relative_to(quarantine).as_posix(): p.read_bytes()
        for p in quarantine.rglob("*")
        if p.is_file()
    }
    grant_skill_capabilities(
        store,
        service,
        engine,
        package_before.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
    )
    assert store.list_packages()[0] == package_before
    assert store.get_active_pointer("demo-skill") == pointer_before
    files_after = {
        p.relative_to(quarantine).as_posix(): p.read_bytes()
        for p in quarantine.rglob("*")
        if p.is_file()
    }
    assert files_before == files_after

    reopened = SkillPackageStore(database)
    assert effective_capabilities(reopened, engine, "demo-skill", "agent:reviewer") == {
        "project.read"
    }


def test_grant_triggers_restart_and_migration(tmp_path: Path) -> None:
    database, store, _quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    package = store.list_packages()[0]
    grant = grant_skill_capabilities(
        store,
        service,
        engine,
        package.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
    )
    with database.connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT event_type || ' ' || payload_json FROM audit_events ORDER BY seq"
            )
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM skill_grants WHERE id = ?", (grant.grant_id,))
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                UPDATE skill_grants SET capabilities_json = '{}' WHERE id = ?
                """,
                (grant.grant_id,),
            )
        connection.rollback()
    assert SENTINEL not in payloads
    assert "skill_capability_granted" in payloads

    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
    )
    engine_ = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine_.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine_.dispose()
    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT COUNT(*) FROM skill_grants").fetchone()[0] == 1


def test_grant_audit_atomicity(tmp_path: Path) -> None:
    database, store, _quarantine = _fixture(tmp_path)
    service, engine = _services(database)
    package = store.list_packages()[0]

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            grant_skill_capabilities(
                store,
                service,
                engine,
                package.package_id,
                principal="agent:reviewer",
                approved=["project.read"],
                ttl_ms=DAY_MS,
                actor="test",
            )
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert store.list_grants(skill_name="demo-skill") == ()

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        grant_skill_capabilities(
            store,
            service,
            engine,
            package.package_id,
            principal="agent:reviewer",
            approved=["project.read"],
            ttl_ms=DAY_MS,
            actor="test",
        )
    assert store.list_grants(skill_name="demo-skill") == ()


def test_cli_grant_effective_revoke_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_policy_dict()), encoding="utf-8")
    package_path = _package(tmp_path, "v1")

    validated = runner.invoke(app, ["skill", "validate", str(package_path)])
    assert validated.exit_code == 0, validated.output
    package_id = next(
        part.split("=", 1)[1] for part in validated.output.split() if part.startswith("package_id=")
    )
    activated = runner.invoke(app, ["skill", "activate", package_id])
    assert activated.exit_code == 0, activated.output

    denied = runner.invoke(
        app,
        [
            "skill",
            "grant",
            package_id,
            "--principal",
            "agent:reviewer",
            "--capability",
            "project.read",
        ],
    )
    assert denied.exit_code == 1
    assert "grant_denied_policy" in denied.output

    granted = runner.invoke(
        app,
        [
            "skill",
            "grant",
            package_id,
            "--principal",
            "agent:reviewer",
            "--capability",
            "project.read",
            "--capability",
            "knowledge.read",
            "--ttl-days",
            "7",
            "--policy",
            str(policy_path),
        ],
    )
    assert granted.exit_code == 0, granted.output
    assert "capabilities=project.read" in granted.output
    assert SENTINEL not in granted.output
    assert str(tmp_path) not in granted.output
    grant_id = next(
        part.split("=", 1)[1] for part in granted.output.split() if part.startswith("grant_id=")
    )

    effective = runner.invoke(
        app,
        [
            "skill",
            "effective",
            "demo-skill",
            "--principal",
            "agent:reviewer",
            "--policy",
            str(policy_path),
        ],
    )
    assert effective.exit_code == 0
    assert "capabilities=project.read" in effective.output

    revoked = runner.invoke(app, ["skill", "revoke-grant", grant_id, "--policy", str(policy_path)])
    assert revoked.exit_code == 0
    assert "status=revoked" in revoked.output

    effective_after = runner.invoke(
        app,
        [
            "skill",
            "effective",
            "demo-skill",
            "--principal",
            "agent:reviewer",
            "--policy",
            str(policy_path),
        ],
    )
    assert "capabilities=none" in effective_after.output
    assert SENTINEL not in effective_after.output
