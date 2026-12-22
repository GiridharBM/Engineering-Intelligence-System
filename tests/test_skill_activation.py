# SPDX-License-Identifier: Apache-2.0

"""M4 skill activation: declarative-only pointers, atomic switches, no grants."""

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
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.incidents import IncidentError
from eis.core.skill_packages import (
    SkillPackageError,
    activate_skill,
    deactivate_skill,
    quarantine_and_validate,
    revoke_skill,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.skills import SkillPackageStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _package(
    tmp_path: Path, label: str, *, version: str = "1.0.0", entrypoint: str | None = None
) -> Path:
    skill_md = (
        f"---\nname: demo-skill\ndescription: Demo skill\n---\n# Demo\n{SENTINEL} body\n"
    ).encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": "demo-skill",
            "version": version,
            "capabilities": ["project.read"],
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


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, SkillPackageStore, Path]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return database, SkillPackageStore(database), tmp_path / "quarantine"


def test_activate_switch_idempotent_and_history(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    v1, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    v2, _ = quarantine_and_validate(
        _package(tmp_path, "v2", version="2.0.0"), quarantine, store, actor="test"
    )

    first = activate_skill(store, v1.package_id, actor="test")
    assert first.skill_name == "demo-skill"
    assert first.package_id == v1.package_id
    assert first.status == "active"
    assert store.get_active_pointer("demo-skill") == first

    again = activate_skill(store, v1.package_hash, actor="test")
    assert again.package_id == v1.package_id

    switched = activate_skill(store, v2.package_id, actor="test")
    assert switched.package_id == v2.package_id
    assert switched.version == "2.0.0"
    assert store.get_active_pointer("demo-skill") == switched
    assert len(store.list_pointers()) == 1

    # Prior version remains queryable and immutable.
    assert store.get_package(v1.package_id).version == "1.0.0"
    assert store.get_package_by_hash(v2.package_hash).package_id == v2.package_id
    with database.connect() as connection:
        events = [
            str(row[0])
            for row in connection.execute(
                """
                SELECT event_type FROM audit_events
                WHERE event_type LIKE 'skill_version%' ORDER BY seq
                """
            )
        ]
    assert events.count("skill_version_activated") == 1
    assert events.count("skill_version_switched") == 1


def test_denials_for_executable_invalid_and_unknown(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    executable, _ = quarantine_and_validate(
        _package(tmp_path, "exec", entrypoint="scripts/run.py"),
        quarantine,
        store,
        actor="test",
    )
    assert executable.trust_class == "quarantined-executable"
    with pytest.raises(SkillPackageError) as excinfo:
        activate_skill(store, executable.package_id, actor="test")
    assert excinfo.value.code == "activation_denied_executable"

    invalid_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(invalid_path, "w") as archive:
        archive.writestr("SKILL.md", b"no frontmatter")
    invalid, _ = quarantine_and_validate(invalid_path, quarantine, store, actor="test")
    with pytest.raises(SkillPackageError) as excinfo:
        activate_skill(store, invalid.package_id, actor="test")
    assert excinfo.value.code == "activation_denied_invalid"

    with pytest.raises(IncidentError):
        activate_skill(store, f"pkg_{'0' * 32}", actor="test")
    with pytest.raises(SkillPackageError) as excinfo:
        activate_skill(store, "../../etc/passwd", actor="test")
    assert excinfo.value.code == "invalid_identifier"
    assert store.get_active_pointer("demo-skill") is None


def test_deactivate_revoke_and_reactivate(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    activate_skill(store, package.package_id, actor="test")

    deactivated = deactivate_skill(store, "demo-skill", actor="test")
    assert deactivated.status == "deactivated"
    assert store.get_active_pointer("demo-skill") is None

    # Deactivate is idempotent: a second call returns the same pointer.
    assert deactivate_skill(store, "demo-skill", actor="test").status == "deactivated"

    activate_skill(store, package.package_id, actor="test")
    revoked = revoke_skill(store, "demo-skill", actor="test")
    assert revoked.status == "revoked"
    assert store.get_active_pointer("demo-skill") is None
    assert len(store.list_pointers()) == 1
    # Package record itself is preserved.
    assert store.get_package(package.package_id).status == "quarantined"

    reopened = SkillPackageStore(database)
    assert reopened.get_pointer("demo-skill").status == "revoked"  # type: ignore[union-attr]


def test_pointer_triggers_and_grant_tables_unchanged(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    before_files = {
        path.relative_to(quarantine).as_posix(): path.read_bytes()
        for path in quarantine.rglob("*")
        if path.is_file()
    }
    activate_skill(store, package.package_id, actor="test")
    after_files = {
        path.relative_to(quarantine).as_posix(): path.read_bytes()
        for path in quarantine.rglob("*")
        if path.is_file()
    }
    assert before_files == after_files

    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM skill_active_versions")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                UPDATE skill_active_versions SET skill_name = 'other'
                WHERE skill_name = 'demo-skill'
                """
            )
        connection.rollback()
        assert connection.execute("SELECT COUNT(*) FROM skill_packages").fetchone()[0] == 1


def test_pointer_rollback_on_audit_failure(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    v1, _ = quarantine_and_validate(_package(tmp_path, "v1"), quarantine, store, actor="test")
    v2, _ = quarantine_and_validate(
        _package(tmp_path, "v2", version="2.0.0"), quarantine, store, actor="test"
    )
    activate_skill(store, v1.package_id, actor="test")

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            activate_skill(store, v2.package_id, actor="test")
        with pytest.raises(AuditIntegrityError):
            deactivate_skill(store, "demo-skill", actor="test")
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    current = store.get_active_pointer("demo-skill")
    assert current is not None and current.package_id == v1.package_id

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        activate_skill(store, v2.package_id, actor="test")
    current = store.get_active_pointer("demo-skill")
    assert current is not None and current.package_id == v1.package_id


def test_migration_upgrade_from_0019(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
    )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0019_skill_packages")
    finally:
        engine.dispose()
    root = tmp_path / "legacy"
    root.mkdir()
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO project_roots (project_id, root_path, root_identity, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("demo", str(root), "a" * 64, 1, 1),
        )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT COUNT(*) FROM skill_active_versions").fetchone()[0] == 0


def test_cli_activation_lifecycle_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    package = _package(tmp_path, "v1")

    validated = runner.invoke(app, ["skill", "validate", str(package)])
    assert validated.exit_code == 0, validated.output
    package_id = next(
        part.split("=", 1)[1] for part in validated.output.split() if part.startswith("package_id=")
    )

    activated = runner.invoke(app, ["skill", "activate", package_id])
    assert activated.exit_code == 0, activated.output
    assert "skill_name=demo-skill" in activated.output
    assert "status=active" in activated.output
    assert SENTINEL not in activated.output
    assert str(tmp_path) not in activated.output

    pointers = runner.invoke(app, ["skill", "pointers"])
    assert pointers.exit_code == 0
    assert "skill_name=demo-skill" in pointers.output

    deactivated = runner.invoke(app, ["skill", "deactivate", "demo-skill"])
    assert deactivated.exit_code == 0
    assert "status=deactivated" in deactivated.output

    denied = runner.invoke(app, ["skill", "activate", "../../etc/passwd"])
    assert denied.exit_code == 1
    assert "invalid_identifier" in denied.output
    assert SENTINEL not in denied.output

    settings = load_settings(require_provider=False)
    with default_database(settings).connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT event_type || ' ' || payload_json FROM audit_events ORDER BY seq"
            )
        )
    assert SENTINEL not in payloads
    assert "skill_version_activated" in payloads
    assert "skill_version_deactivated" in payloads
