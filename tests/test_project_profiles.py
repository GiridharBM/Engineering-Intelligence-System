# SPDX-License-Identifier: Apache-2.0

"""Durable M2 project profile derivation and lifecycle tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.project_scans import (
    build_profile_draft,
    create_project_scan_snapshot,
    derive_project_profile,
)
from eis.core.repo_walker import WalkConfig
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

ROOT_ID = "demo"
runner = CliRunner()
SENTINEL = "sentinel-secret-value"
CONTENT_SENTINEL = "source-content-sentinel"


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, ProjectScanStore, Path]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")
    return database, roots, ProjectScanStore(database), root


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _seed(root: Path) -> None:
    _write(root, "app.py", CONTENT_SENTINEL)
    _write(
        root,
        "package.json",
        '{"version":"1.0.0","scripts":{"x":"' + SENTINEL + '"},"dependencies":{"react":"^18.0.0"}}',
    )


def _audit_payloads(database: SqliteDatabase) -> list[str]:
    with database.connect() as connection:
        return [
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        ]


def _upgrade_database(database: SqliteDatabase, revision: str) -> None:
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
    )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, revision)
    finally:
        engine.dispose()


def test_migration_upgrade_from_0011_preserves_snapshot_history(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    _upgrade_database(database, "0011_project_scan_history")
    root = tmp_path / "legacy"
    root.mkdir()
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO project_roots (project_id, root_path, root_identity, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ROOT_ID, str(root), "a" * 64, 1, 1),
        )

    _upgrade_database(database, "head")

    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT project_id FROM project_roots").fetchone()[0] == ROOT_ID
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 0
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
        }
    assert {"project_profiles_retention_delete", "project_profiles_lifecycle"} <= triggers


def test_derivation_is_deterministic_idempotent_and_bound(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    snapshot = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    first = derive_project_profile(scans, ROOT_ID, actor="test")
    second = derive_project_profile(scans, ROOT_ID, actor="test")

    assert first == second
    assert first.status == "current"
    assert first.snapshot_id == snapshot.scan_id
    assert first.config_hash == snapshot.config_hash
    assert first.summary_hash == snapshot.summary_hash
    assert first.root_sha256 == snapshot.root_sha256
    assert first.root_identity == snapshot.root_identity
    assert first.detector_version == snapshot.detector_version
    assert first.parser_version == snapshot.parser_version
    expected = build_profile_draft(snapshot, derived_at_ms=first.created_at_ms)
    assert first.profile_id == expected.profile_id
    assert first.profile_hash == expected.profile_hash
    assert first.profile["languages"]  # type: ignore[truthy-bool]
    python = next(
        item
        for item in first.profile["languages"]
        if item["name"] == "Python"  # type: ignore[index]
    )
    assert python["evidence_paths"] == ["app.py"]  # type: ignore[index]
    assert first.profile["dependencies"]  # type: ignore[truthy-bool]
    assert first.completeness == "complete"
    assert first.confidence == "high"
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 1
    created_events = [
        payload for payload in _audit_payloads(database) if first.profile_hash in payload
    ]
    assert created_events
    assert CONTENT_SENTINEL not in "\n".join(_audit_payloads(database))
    assert SENTINEL not in repr(first)
    assert str(root) not in repr(first)


def test_partial_scan_profile_is_explicitly_partial_and_low_confidence(tmp_path: Path) -> None:
    _, roots, scans, root = _fixture(tmp_path)
    _write(root, "a.py", "a")
    _write(root, "b.py", "b")

    snapshot = create_project_scan_snapshot(
        roots,
        scans,
        ROOT_ID,
        walk_config=WalkConfig(max_files=1),
        actor="test",
    ).snapshot
    assert snapshot.truncated is True
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    assert profile.completeness == "partial"
    assert profile.confidence == "low"
    assert profile.truncated is True
    assert profile.limit_reason == "file_count"
    assert profile.status == "current"


def test_conflicting_and_mixed_profile_evidence_is_preserved(tmp_path: Path) -> None:
    _, roots, scans, root = _fixture(tmp_path)
    _write(root, "web/package.json", '{"dependencies":{"react":"1"}}')
    _write(root, "api/pyproject.toml", '[project]\nname="api"\ndependencies=["requests"]\n')
    _write(root, "api/main.py", "pass")
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    languages = {item["name"] for item in profile.profile["languages"]}  # type: ignore[union-attr]
    assert {"JavaScript", "Python"} <= languages
    deps = {
        (item["name"], item["manifest_path"])  # type: ignore[index]
        for item in profile.profile["dependencies"]  # type: ignore[union-attr]
    }
    assert ("react", "web/package.json") in deps
    assert ("requests", "api/pyproject.toml") in deps


def test_scan_supersession_stales_profile_and_new_derivation_supersedes(tmp_path: Path) -> None:
    _, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    first_snapshot = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    first_profile = derive_project_profile(scans, ROOT_ID, actor="test")

    _write(root, "second.py", "second")
    second_snapshot = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    after_scan = scans.list_profiles(ROOT_ID)
    assert after_scan[0].profile_id == first_profile.profile_id
    assert after_scan[0].status == "stale"
    assert after_scan[0].stale_reason == "snapshot_superseded"

    second_profile = derive_project_profile(scans, ROOT_ID, actor="test")
    assert second_profile.snapshot_id == second_snapshot.scan_id
    assert second_profile.status == "current"
    listed = scans.list_profiles(ROOT_ID)
    assert [item.profile_id for item in listed] == [
        second_profile.profile_id,
        first_profile.profile_id,
    ]
    assert listed[1].status == "stale"

    historical = derive_project_profile(
        scans, ROOT_ID, snapshot_id=first_snapshot.scan_id, actor="test"
    )
    assert historical.profile_id == first_profile.profile_id
    assert historical.status == "stale"
    assert scans.get_current_profile(ROOT_ID).profile_id == second_profile.profile_id


def test_settings_change_and_root_removal_stale_profiles(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    scans.update_settings(ROOT_ID, labels=("alpha",), actor="test")
    after_settings = scans.get_profile(profile.profile_id)
    assert after_settings.status == "stale"
    assert after_settings.stale_reason == "configuration_changed"

    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    second = derive_project_profile(scans, ROOT_ID, actor="test")
    assert roots.remove(ROOT_ID, actor="test") is True
    history = scans.list_profiles(ROOT_ID)
    assert history[0].profile_id == second.profile_id
    assert history[0].status == "stale"
    assert history[0].stale_reason == "root_removed"
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 2


def test_replaced_root_reconciles_profile_stale(tmp_path: Path) -> None:
    _, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    moved = tmp_path / "moved"
    root.rename(moved)
    root.mkdir()
    (root / "app.py").write_text("replacement", encoding="utf-8")

    listed = scans.list_profiles(ROOT_ID)
    assert listed[0].profile_id == profile.profile_id
    assert listed[0].status == "stale"
    assert listed[0].stale_reason == "root_replaced"
    assert AuditChainStore(scans.database).status().ok


def test_profile_append_only_and_one_current_constraints(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE project_profiles SET profile_json = '{}' WHERE id = ?",
                (profile.profile_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_profiles WHERE id = ?", (profile.profile_id,))
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE project_profiles SET status = 'superseded', is_current = 0 WHERE id = ?",
                (profile.profile_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO project_profiles
                    (id, project_id, snapshot_id, root_sha256, root_identity, config_hash,
                     summary_hash, walker_version, detector_version, parser_version,
                     profile_hash, profile_json, status, is_current, completeness,
                     confidence, truncated, limit_reason, stale_reason, superseded_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'w', 'd', 'p', ?, '{}', 'current', 1,
                        'complete', 'high', 0, NULL, NULL, NULL, 1)
                """,
                (
                    "prof_" + "f" * 32,
                    ROOT_ID,
                    profile.snapshot_id,
                    profile.root_sha256,
                    profile.root_identity,
                    profile.config_hash,
                    profile.summary_hash,
                    "e" * 64,
                ),
            )
        connection.rollback()
    assert scans.get_profile(profile.profile_id).status == "current"


def test_broken_chain_and_sink_failure_roll_back_profile_writes(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    draft = build_profile_draft(scans.get_current_snapshot(ROOT_ID))

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = scans._chain.append_in  # type: ignore[attr-defined]
    scans._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            scans.record_profile(draft, actor="test")
    finally:
        scans._chain.append_in = original  # type: ignore[method-assign]
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 0

    profile = derive_project_profile(scans, ROOT_ID, actor="test")
    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        scans.update_settings(ROOT_ID, labels=("beta",), actor="test")
    with database.connect() as connection:
        assert (
            connection.execute(
                "SELECT status FROM project_profiles WHERE id = ?", (profile.profile_id,)
            ).fetchone()[0]
            == "current"
        )


def test_profile_privacy_in_rows_audit_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    _seed(root)
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")
    scans = ProjectScanStore(database)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    with database.connect() as connection:
        profile_json = connection.execute(
            "SELECT profile_json FROM project_profiles WHERE id = ?", (profile.profile_id,)
        ).fetchone()[0]
    assert CONTENT_SENTINEL not in profile_json
    assert SENTINEL not in profile_json
    assert str(root) not in profile_json
    assert all(
        SENTINEL not in payload and CONTENT_SENTINEL not in payload
        for payload in _audit_payloads(database)
    )

    shown = runner.invoke(app, ["project", "profile", "show", ROOT_ID])
    assert shown.exit_code == 0, shown.output
    assert "profile_id=" in shown.output
    assert "app.py" not in shown.output
    assert "package.json" not in shown.output
    assert CONTENT_SENTINEL not in shown.output
    assert SENTINEL not in shown.output
    assert str(root) not in shown.output

    evidenced = runner.invoke(app, ["project", "profile", "show", ROOT_ID, "--evidence"])
    assert evidenced.exit_code == 0, evidenced.output
    assert "evidence path=app.py" in evidenced.output
    assert "evidence path=package.json" in evidenced.output
    assert str(root) not in evidenced.output
    assert CONTENT_SENTINEL not in evidenced.output

    listed = runner.invoke(app, ["project", "profile", "list", ROOT_ID])
    assert listed.exit_code == 0, listed.output
    assert "status=current" in listed.output
    assert CONTENT_SENTINEL not in listed.output
    assert str(root) not in listed.output


def test_cli_profile_errors_are_safe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    _fixture(tmp_path)

    unknown = runner.invoke(app, ["project", "profile", "derive", "missing"])
    assert unknown.exit_code == 1
    assert "project_unavailable" in unknown.output
    invalid = runner.invoke(
        app, ["project", "profile", "show", ROOT_ID, "--profile-id", "bad/" + SENTINEL]
    )
    assert invalid.exit_code == 1
    assert "profile_not_found" in invalid.output
    assert SENTINEL not in invalid.output
