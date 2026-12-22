# SPDX-License-Identifier: Apache-2.0

"""Explicit M2 scan/profile retention preview and tombstone purge tests."""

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
    SnapshotDraft,
    build_profile_draft,
    derive_project_profile,
    preview_project_retention,
    purge_project_retention,
    sha256_hex,
)
from eis.core.repo_detector import DETECTOR_VERSION
from eis.core.repo_manifests import PARSER_VERSION
from eis.core.repo_walker import WALKER_VERSION
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

ROOT_ID = "demo"
runner = CliRunner()
SENTINEL = "sentinel-secret-value"


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, ProjectScanStore, Path]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text("content\n", encoding="utf-8")
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")
    return database, roots, ProjectScanStore(database), root


def _record_snapshot(
    roots: ProjectRootStore,
    scans: ProjectScanStore,
    *,
    completed_at: int,
    project_id: str = ROOT_ID,
) -> object:
    record = roots.get(project_id)
    assert record is not None
    return scans.record_snapshot(
        SnapshotDraft(
            project_id=project_id,
            root_sha256=sha256_hex(record.root_path),
            root_identity=record.root_identity,
            created_at_ms=completed_at - 10,
            completed_at_ms=completed_at,
            walker_version=WALKER_VERSION,
            detector_version=DETECTOR_VERSION,
            parser_version=PARSER_VERSION,
            config_hash="b" * 64,
            summary={"scan": {"file_count": 1}},
            truncated=False,
            limit_reason=None,
        ),
        actor="test",
    )


def _counts(database: SqliteDatabase) -> dict[str, int]:
    with database.connect() as connection:
        return {
            table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            for table in (
                "project_roots",
                "project_scan_settings",
                "project_snapshots",
                "project_profiles",
                "project_retention_tombstones",
                "audit_events",
            )
        }


def _count(database: SqliteDatabase, table: str) -> int:
    with database.connect() as connection:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _history(
    tmp_path: Path,
) -> tuple[
    SqliteDatabase,
    ProjectRootStore,
    ProjectScanStore,
    Path,
    tuple[object, ...],
    tuple[object, ...],
]:
    database, roots, scans, root = _fixture(tmp_path)
    scans.update_settings(ROOT_ID, labels=("alpha",), actor="test")
    snapshots_list: list[object] = []
    profiles_list: list[object] = []
    for moment in (1_000, 2_000, 3_000):
        snapshot = _record_snapshot(roots, scans, completed_at=moment)
        snapshots_list.append(snapshot)
        profiles_list.append(
            scans.record_profile(
                build_profile_draft(snapshot, derived_at_ms=moment + 10),  # type: ignore[arg-type]
                actor="test",
            )
        )
    return database, roots, scans, root, tuple(snapshots_list), tuple(profiles_list)


def test_migration_upgrade_from_0012_adds_tombstones(tmp_path: Path) -> None:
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
            command.upgrade(config, "0012_project_profiles")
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
            (ROOT_ID, str(root), "a" * 64, 1, 1),
        )
    _upgrade = _upgrade_database(database)
    _upgrade()
    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert (
            connection.execute("SELECT COUNT(*) FROM project_retention_tombstones").fetchone()[0]
            == 0
        )
        assert connection.execute("SELECT project_id FROM project_roots").fetchone()[0] == ROOT_ID


def _upgrade_database(database: SqliteDatabase) -> object:
    def upgrade() -> None:
        config = Config()
        config.set_main_option(
            "script_location",
            str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
        )
        engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
        try:
            with engine.begin() as connection:
                config.attributes["connection"] = connection
                command.upgrade(config, "head")
        finally:
            engine.dispose()

    return upgrade


def test_preview_is_deterministic_and_makes_no_changes(tmp_path: Path) -> None:
    database, _roots, scans, _root, _snapshots, _profiles = _history(tmp_path)
    before = _counts(database)

    first = preview_project_retention(scans, ROOT_ID, 2_500)
    second = preview_project_retention(scans, ROOT_ID, 2_500)

    assert first == second
    assert first.eligible_snapshots == 2
    assert first.eligible_profiles == 2
    assert first.protected_snapshots == 0
    assert first.protected_profiles == 0
    assert first.oldest_snapshot_completed_ms == 1_000
    assert first.newest_snapshot_completed_ms == 2_000
    assert _counts(database) == before


def test_cutoff_boundary_and_current_records_are_protected(tmp_path: Path) -> None:
    _database, _roots, scans, _root, snapshots, _profiles = _history(tmp_path)

    at_boundary = preview_project_retention(scans, ROOT_ID, 2_000)
    assert at_boundary.eligible_snapshots == 1  # only completed_at=1000 is < 2000
    assert at_boundary.newest_snapshot_completed_ms == 1_000

    far_future = preview_project_retention(scans, ROOT_ID, 999_999)
    assert far_future.eligible_snapshots == 2
    assert far_future.eligible_profiles == 2
    # The third snapshot/profile remain current and are never eligible.
    current = scans.get_current_snapshot(ROOT_ID)
    assert current.scan_id == snapshots[-1].scan_id  # type: ignore[attr-defined]
    assert scans.get_current_profile(ROOT_ID).snapshot_id == current.scan_id


def test_snapshot_referenced_by_retained_profile_is_protected(tmp_path: Path) -> None:
    _database, roots, scans, _root = _fixture(tmp_path)
    first = _record_snapshot(roots, scans, completed_at=1_000)
    second = _record_snapshot(roots, scans, completed_at=2_000)
    derive_project_profile(scans, ROOT_ID, actor="test")  # current profile for second
    # A later-derived historical profile for the first snapshot is retained by
    # giving it a creation time after the cutoff.
    historical = scans.record_profile(
        build_profile_draft(scans.get_snapshot(first.scan_id), derived_at_ms=9_999),  # type: ignore[attr-defined]
        actor="test",
    )
    assert historical.status == "stale"
    assert second.status == "current"  # type: ignore[attr-defined]

    preview = preview_project_retention(scans, ROOT_ID, 9_000)

    # first snapshot is referenced by the retained historical profile.
    assert preview.protected_snapshots == 1
    assert preview.eligible_snapshots == 0


def test_purge_deletes_only_eligible_pairs_and_preserves_current_and_audit(tmp_path: Path) -> None:
    database, roots, scans, root, snapshots, profiles = _history(tmp_path)
    audit_before = _counts(database)["audit_events"]
    other_root = tmp_path / "other"
    other_root.mkdir()
    roots.register("other", other_root, actor="test")
    other_snapshot = _record_snapshot(roots, scans, completed_at=1_500, project_id="other")
    del other_snapshot

    result = purge_project_retention(scans, ROOT_ID, 2_500, actor="test")

    assert result.purged_snapshots == 2
    assert result.purged_profiles == 2
    assert result.batch_id.startswith("ret_")
    with database.connect() as connection:
        assert (
            connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 2
        )  # current demo + other
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 1
        assert (
            connection.execute("SELECT COUNT(*) FROM project_retention_tombstones").fetchone()[0]
            == 4
        )
        assert connection.execute("SELECT COUNT(*) FROM project_roots").fetchone()[0] == 2
        assert connection.execute("SELECT COUNT(*) FROM project_scan_settings").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] > audit_before
        event_types = [
            row[0]
            for row in connection.execute(
                "SELECT event_type FROM audit_events WHERE event_type = 'project_retention_purged'"
            )
        ]
    assert event_types == ["project_retention_purged"]
    assert scans.get_current_snapshot(ROOT_ID).scan_id == snapshots[-1].scan_id  # type: ignore[attr-defined]
    assert scans.get_current_profile(ROOT_ID).snapshot_id == snapshots[-1].scan_id  # type: ignore[attr-defined]
    assert profiles  # keep linters quiet about fixture use
    assert root.exists()


def test_purge_after_root_removal_keeps_settings_and_tombstones(tmp_path: Path) -> None:
    database, roots, scans, _root, _snapshots, _profiles = _history(tmp_path)
    assert roots.remove(ROOT_ID, actor="test") is True

    preview = preview_project_retention(scans, ROOT_ID, 9_999)
    assert preview.eligible_snapshots == 3
    assert preview.eligible_profiles == 3
    result = purge_project_retention(scans, ROOT_ID, 9_999, actor="test")
    assert result.purged_snapshots == 3
    assert result.purged_profiles == 3
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM project_profiles").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM project_scan_settings").fetchone()[0] == 1
        assert (
            connection.execute("SELECT COUNT(*) FROM project_retention_tombstones").fetchone()[0]
            == 6
        )
        assert connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] > 0


def test_direct_delete_without_tombstone_is_rejected(tmp_path: Path) -> None:
    database, _roots, scans, _root, snapshots, _profiles = _history(tmp_path)
    old_id = snapshots[0].scan_id  # type: ignore[attr-defined]
    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_snapshots WHERE id = ?", (old_id,))
        connection.rollback()
        connection.execute(
            """
            INSERT INTO project_retention_tombstones
                (id, batch_id, project_id, record_kind, record_id, record_hash,
                 status_at_purge, record_created_at, cutoff_ms, purged_at, actor)
            VALUES (
                'tmb_manual', 'ret_manual', ?, 'snapshot', ?, ?, 'stale',
                1000, 2000, 2000, 'test'
            )
            """,
            (ROOT_ID, old_id, "a" * 64),
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_retention_tombstones")
        connection.rollback()
    assert scans.list_snapshots(ROOT_ID)


def test_broken_chain_and_failing_sink_roll_back_purge(tmp_path: Path) -> None:
    database, _roots, scans, _root, _snapshots, _profiles = _history(tmp_path)
    before = _counts(database)

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = scans._chain.append_in  # type: ignore[attr-defined]
    scans._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            purge_project_retention(scans, ROOT_ID, 2_500, actor="test")
    finally:
        scans._chain.append_in = original  # type: ignore[method-assign]
    assert _counts(database) == before

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    tampered_counts = _counts(database)
    with pytest.raises(AuditIntegrityError):
        purge_project_retention(scans, ROOT_ID, 2_500, actor="test")
    assert _counts(database) == tampered_counts


def test_cli_preview_and_confirmed_purge_are_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(SENTINEL, encoding="utf-8")
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")
    scans = ProjectScanStore(database)
    _record_snapshot(roots, scans, completed_at=1_000)
    _record_snapshot(roots, scans, completed_at=2_000)
    derive_project_profile(scans, ROOT_ID, actor="test")

    previewed = runner.invoke(
        app, ["project", "retention", "preview", ROOT_ID, "--older-than-days", "1"]
    )
    assert previewed.exit_code == 0, previewed.output
    assert "eligible_snapshots=1" in previewed.output
    assert SENTINEL not in previewed.output
    assert str(root) not in previewed.output
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 2

    unconfirmed = runner.invoke(
        app, ["project", "retention", "purge", ROOT_ID, "--older-than-days", "1"]
    )
    assert unconfirmed.exit_code == 1
    assert "confirmation_required" in unconfirmed.output
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 2

    purged = runner.invoke(
        app,
        [
            "project",
            "retention",
            "purge",
            ROOT_ID,
            "--older-than-days",
            "1",
            "--confirm-purge",
        ],
    )
    assert purged.exit_code == 0, purged.output
    assert "purged_snapshots=1" in purged.output
    assert SENTINEL not in purged.output
    assert str(root) not in purged.output
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 1
        assert (
            connection.execute("SELECT COUNT(*) FROM project_retention_tombstones").fetchone()[0]
            >= 1
        )
