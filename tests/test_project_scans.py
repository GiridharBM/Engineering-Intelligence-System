# SPDX-License-Identifier: Apache-2.0

"""Persisted M2 project settings and scan-snapshot history tests."""

from __future__ import annotations

import hashlib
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
    ProjectScanError,
    canonical_json_bytes,
    create_project_scan_snapshot,
)
from eis.core.repo_detector import DETECTOR_VERSION
from eis.core.repo_manifests import PARSER_VERSION
from eis.core.repo_walker import WALKER_VERSION, WalkConfig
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


def _audit_payloads(database: SqliteDatabase) -> list[str]:
    with database.connect() as connection:
        return [
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        ]


def test_migration_upgrade_from_0010_preserves_roots_and_adds_history(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    _upgrade_database(database, "0010_approval_execution_recovery")
    root = tmp_path / "legacy"
    root.mkdir()
    # Register directly at the old revision without migrating to head.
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
        assert connection.execute("SELECT COUNT(*) FROM project_scan_settings").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 0
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
        }
    assert {"project_snapshots_retention_delete", "project_snapshots_lifecycle"} <= triggers


def test_settings_create_update_noop_clear_and_validation(tmp_path: Path) -> None:
    database, _roots, scans, _root = _fixture(tmp_path)

    assert scans.get_settings(ROOT_ID).version == 0
    created = scans.update_settings(
        ROOT_ID, labels=("Beta", "alpha", "ALPHA"), exclusions=("*.log", "ignored")
    )
    assert created.labels == ("alpha", "Beta")
    assert created.exclusions == ("*.log", "ignored")
    assert created.version == 1

    before_events = len(_audit_payloads(database))
    same = scans.update_settings(ROOT_ID, labels=("alpha", "Beta"), exclusions=("*.log", "ignored"))
    assert same == created
    assert len(_audit_payloads(database)) == before_events

    cleared = scans.clear_settings(ROOT_ID, labels=True)
    assert cleared.labels == ()
    assert cleared.exclusions == ("*.log", "ignored")
    assert cleared.version == 2
    payloads = "\n".join(_audit_payloads(database))
    assert "alpha" not in payloads
    assert "*.log" not in payloads

    invalid_calls = [
        ({"labels": ("bad/label",)}, "invalid_label"),
        ({"labels": ("x" * 65,)}, "invalid_label"),
        ({"labels": tuple(f"label-{index}" for index in range(21))}, "invalid_label"),
        ({"exclusions": ("/absolute",)}, "invalid_exclusion"),
        ({"exclusions": ("../escape",)}, "invalid_exclusion"),
        ({"exclusions": ("back\\slash",)}, "invalid_exclusion"),
        ({"exclusions": tuple(f"pattern-{index}" for index in range(101))}, "invalid_exclusion"),
    ]
    for kwargs, code in invalid_calls:
        with pytest.raises(ProjectScanError) as raised:
            scans.update_settings(ROOT_ID, **kwargs)  # type: ignore[arg-type]
        assert raised.value.code == code
        assert SENTINEL not in str(raised.value)

    unchanged = scans.get_settings(ROOT_ID)
    assert unchanged.version == 2
    assert unchanged.exclusions == ("*.log", "ignored")
    with pytest.raises(ProjectScanError) as unknown:
        scans.update_settings("missing", labels=("alpha",))
    assert unknown.value.code == "project_unavailable"


def test_snapshot_creation_provenance_order_truncation_and_restart(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", CONTENT_SENTINEL)
    _write(
        root,
        "package.json",
        '{"version":"1.0.0","scripts":{"x":"' + SENTINEL + '"},"dependencies":{"react":"1"}}',
    )
    _write(root, "debug.log", "log")
    scans.update_settings(ROOT_ID, exclusions=("*.log",), actor="test")

    created = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    snapshot = created.snapshot

    assert snapshot.status == "current"
    assert snapshot.is_current is True
    assert snapshot.walker_version == WALKER_VERSION
    assert snapshot.detector_version == DETECTOR_VERSION
    assert snapshot.parser_version == PARSER_VERSION
    assert len(snapshot.config_hash) == 64
    assert (
        snapshot.summary_hash == hashlib.sha256(canonical_json_bytes(snapshot.summary)).hexdigest()
    )
    assert snapshot.completed_at_ms >= snapshot.created_at_ms
    assert snapshot.summary["scan"] == {
        "directories": 1,
        "excluded": 1,
        "file_count": 2,
        "limit_reason": None,
        "total_bytes": created.walk_result.total_bytes,
        "truncated": False,
    }
    assert snapshot.summary["detections"]  # type: ignore[truthy-bool]
    assert all(len(item["evidence_paths"]) <= 10 for item in snapshot.summary["detections"])  # type: ignore[union-attr]
    assert snapshot.summary["manifests"]  # type: ignore[truthy-bool]
    assert CONTENT_SENTINEL not in repr(snapshot.summary)
    assert SENTINEL not in repr(snapshot.summary)
    assert str(root) not in repr(snapshot.summary)

    _write(root, "second.py", "second")
    second = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    listed = ProjectScanStore(database).list_snapshots(ROOT_ID)
    assert [item.scan_id for item in listed] == [second.scan_id, snapshot.scan_id]
    assert listed[0].status == "current"
    assert listed[1].status == "superseded"
    assert listed[1].superseded_by == second.scan_id

    truncated = create_project_scan_snapshot(
        roots,
        scans,
        ROOT_ID,
        walk_config=WalkConfig(max_files=1),
        actor="test",
    ).snapshot
    assert truncated.truncated is True
    assert truncated.limit_reason == "file_count"
    assert truncated.status == "current"


def test_configuration_change_and_root_removal_mark_snapshots_stale(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", "content")
    first = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    scans.update_settings(ROOT_ID, labels=("alpha",), actor="test")
    after_label = scans.list_snapshots(ROOT_ID)
    assert after_label[0].scan_id == first.scan_id
    assert after_label[0].status == "stale"
    assert after_label[0].stale_reason == "configuration_changed"
    assert after_label[0].is_current is False

    second = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    assert roots.remove(ROOT_ID, actor="test") is True
    history = scans.list_snapshots(ROOT_ID)
    assert [item.scan_id for item in history] == [second.scan_id, first.scan_id]
    assert history[0].status == "stale"
    assert history[0].stale_reason == "root_removed"
    assert history[1].status == "stale"
    assert history[1].stale_reason == "configuration_changed"
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 2
    with pytest.raises(ProjectScanError) as removed:
        scans.update_settings(ROOT_ID, labels=("beta",))
    assert removed.value.code == "project_unavailable"


def test_replaced_root_reconciles_current_snapshot_stale(tmp_path: Path) -> None:
    _, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", "content")
    created = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    moved = tmp_path / "moved"
    root.rename(moved)
    root.mkdir()
    (root / "app.py").write_text("replacement", encoding="utf-8")

    listed = scans.list_snapshots(ROOT_ID)
    assert listed[0].scan_id == created.scan_id
    assert listed[0].status == "stale"
    assert listed[0].stale_reason == "root_replaced"
    assert AuditChainStore(scans.database).status().ok


def test_snapshot_append_only_and_constraints(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", "content")
    snapshot = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE project_snapshots SET summary_json = '{}' WHERE id = ?",
                (snapshot.scan_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_snapshots WHERE id = ?", (snapshot.scan_id,))
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE project_snapshots SET status = 'superseded', is_current = 0 WHERE id = ?",
                (snapshot.scan_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO project_snapshots
                    (id, project_id, root_sha256, root_identity, status, is_current,
                     created_at, completed_at, walker_version, detector_version,
                     parser_version, config_hash, summary_json, summary_hash,
                     truncated, limit_reason, stale_reason, superseded_by)
                VALUES (
                    'scan_' || ?, ?, ?, ?, 'current', 1, 1, 1, 'w', 'd', 'p',
                    ?, '{}', ?, 0, NULL, NULL, NULL
                )
                """,
                (
                    "f" * 32,
                    ROOT_ID,
                    snapshot.root_sha256,
                    snapshot.root_identity,
                    "b" * 64,
                    "c" * 64,
                ),
            )
        connection.rollback()
        assert scans.get_snapshot(snapshot.scan_id).status == "current"


def test_broken_audit_chain_and_sink_failure_roll_back(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", "content")
    settings_before = scans.update_settings(ROOT_ID, labels=("alpha",), actor="test")
    snapshot_before = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")

    with pytest.raises(AuditIntegrityError):
        scans.update_settings(ROOT_ID, labels=("beta",), actor="test")
    with database.connect() as connection:
        row = connection.execute(
            "SELECT version FROM project_scan_settings WHERE project_id = ?", (ROOT_ID,)
        ).fetchone()
    assert row[0] == settings_before.version
    with pytest.raises(AuditIntegrityError):
        create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 1

    # Fresh DB: a failing audit sink must not leave a partial settings/snapshot write.
    database2, roots2, scans2, root2 = _fixture(tmp_path / "fresh")
    _write(root2, "app.py", "content")

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original_append = scans2._chain.append_in  # type: ignore[attr-defined]
    scans2._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            scans2.update_settings(ROOT_ID, labels=("alpha",), actor="test")
        with pytest.raises(AuditIntegrityError):
            create_project_scan_snapshot(roots2, scans2, ROOT_ID, actor="test")
    finally:
        scans2._chain.append_in = original_append  # type: ignore[method-assign]
    with database2.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM project_scan_settings").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM project_snapshots").fetchone()[0] == 0
    del snapshot_before


def test_cli_labels_exclusions_scans_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "debug.log").write_text("log", encoding="utf-8")
    settings = load_settings(require_provider=False)
    ProjectRootStore(default_database(settings)).register(ROOT_ID, root, actor="test")

    labeled = runner.invoke(app, ["project", "labels", ROOT_ID, "--label", "alpha"])
    assert labeled.exit_code == 0, labeled.output
    assert "labels=1" in labeled.output and "version=1" in labeled.output
    assert "alpha" not in labeled.output

    excluded = runner.invoke(app, ["project", "exclusions", ROOT_ID, "--exclude", "*.log"])
    assert excluded.exit_code == 0, excluded.output
    assert "exclusions=1" in excluded.output
    assert "*.log" not in excluded.output

    scanned = runner.invoke(app, ["project", "scan", ROOT_ID])
    assert scanned.exit_code == 0, scanned.output
    assert "scan_id=scan_" in scanned.output
    assert "files=1" in scanned.output
    assert CONTENT_SENTINEL not in scanned.output
    assert str(root) not in scanned.output

    listed = runner.invoke(app, ["project", "scans", ROOT_ID])
    assert listed.exit_code == 0, listed.output
    assert "status=current" in listed.output
    assert "scan_id=scan_" in listed.output
    assert CONTENT_SENTINEL not in listed.output
    assert str(root) not in listed.output

    invalid = runner.invoke(app, ["project", "labels", ROOT_ID, "--label", "bad/" + SENTINEL])
    assert invalid.exit_code == 1
    assert "invalid_label" in invalid.output
    assert SENTINEL not in invalid.output

    cleared = runner.invoke(app, ["project", "labels", ROOT_ID, "--clear"])
    assert cleared.exit_code == 0, cleared.output
    assert "labels=0" in cleared.output
    after_clear = runner.invoke(app, ["project", "scans", ROOT_ID])
    assert after_clear.exit_code == 0, after_clear.output
    assert "status=stale" in after_clear.output
    assert "stale_reason=configuration_changed" in after_clear.output
