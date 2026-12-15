# SPDX-License-Identifier: Apache-2.0

"""Safe incremental M2 rescans: hash-verified manifest reuse, full otherwise."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.project_scans import (
    SnapshotDraft,
    canonical_json_bytes,
    create_project_incremental_scan_snapshot,
    create_project_scan_snapshot,
    derive_project_profile,
    sha256_hex,
)
from eis.core.repo_detector import DetectionConfig
from eis.core.repo_manifests import PARSER_VERSION, ManifestParserConfig
from eis.core.repo_walker import WalkConfig, WalkError
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

ROOT_ID = "demo"
runner = CliRunner()
SENTINEL = "sentinel-secret-value"
PACKAGE_JSON = '{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'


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
    _write(root, "app.py", "print('hi')\n")
    _write(root, "pkg/package.json", PACKAGE_JSON)
    _write(root, "requirements.txt", "requests\n")


def _stripped(summary: dict[str, object]) -> dict[str, object]:
    return {key: value for key, value in summary.items() if key != "incremental"}


def _assert_equal_to_full(
    roots: ProjectRootStore,
    scans: ProjectScanStore,
    snapshot: object,
    **kwargs: object,
) -> object:
    full = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test", **kwargs).snapshot  # type: ignore[arg-type]
    assert _stripped(snapshot.summary) == _stripped(full.summary)  # type: ignore[attr-defined]
    assert snapshot.config_hash == full.config_hash  # type: ignore[attr-defined]
    return full


def _count(database: SqliteDatabase, table: str) -> int:
    with database.connect() as connection:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def test_unchanged_incremental_reuses_manifests_and_equals_full(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    baseline = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    info = created.incremental
    assert info is not None
    assert info.mode == "incremental"
    assert info.baseline_scan_id == baseline.scan_id
    assert info.baseline_summary_hash == baseline.summary_hash
    assert info.reused_manifests == 2
    assert info.reparsed_manifests == 0
    block = created.snapshot.summary["incremental"]
    assert isinstance(block, dict)
    assert block["baseline_scan_id"] == baseline.scan_id
    _assert_equal_to_full(roots, scans, created.snapshot)
    stale = scans.get_snapshot(baseline.scan_id)
    assert stale.status == "superseded"
    assert stale.superseded_by == created.snapshot.scan_id


def test_added_removed_renamed_and_modified_files_match_full(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    _write(root, "extra.go", "package main\n")
    _write(root, "web/package.json", '{"name":"web","dependencies":{"react":"18.0.0"}}')
    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    assert created.incremental is not None
    assert created.incremental.mode == "incremental"
    assert created.incremental.reused_manifests == 2
    assert created.incremental.reparsed_manifests == 1
    _assert_equal_to_full(roots, scans, created.snapshot)

    (root / "requirements.txt").unlink()
    (root / "app.py").rename(root / "main.py")
    # Same-size content change: version 1.0.0 -> 2.0.0 must not be missed.
    _write(root, "pkg/package.json", PACKAGE_JSON.replace("1.0.0", "2.0.0"))
    assert len(PACKAGE_JSON.replace("1.0.0", "2.0.0")) == len(PACKAGE_JSON)
    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    assert created.incremental is not None
    assert created.incremental.mode == "incremental"
    assert created.incremental.reparsed_manifests >= 1
    summary = json.dumps(created.snapshot.summary)
    assert "requirements.txt" not in summary.split('"manifests"')[1].split('"parser')[0]
    _assert_equal_to_full(roots, scans, created.snapshot)


def test_case_collision_matches_full(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _write(root, "app.py", "a = 1\n")
    _write(root, "App.py", "b = 2\n")
    names = {entry.name.casefold() for entry in root.iterdir()}
    if len([entry for entry in root.iterdir() if entry.name.casefold() == "app.py"]) != 2:
        del names
        pytest.skip("case-sensitive filesystem required")
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    assert created.snapshot.summary["case_collision_groups"] >= 1
    _assert_equal_to_full(roots, scans, created.snapshot)


def test_exclusion_and_config_changes_fall_back_to_full(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    created = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, walk_config=WalkConfig(max_files=999), actor="test"
    )
    assert created.incremental is not None
    assert created.incremental.mode == "full_fallback"
    assert created.incremental.fallback_reason == "configuration_changed"
    _assert_equal_to_full(roots, scans, created.snapshot, walk_config=WalkConfig(max_files=999))

    scans.update_settings(ROOT_ID, exclusions=("pkg",), actor="test")
    _write(root, "more.py", "x = 3\n")
    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    assert created.incremental is not None
    assert created.incremental.mode == "full_fallback"
    assert created.incremental.fallback_reason in {"no_current_baseline", "configuration_changed"}
    _assert_equal_to_full(roots, scans, created.snapshot)


def test_stale_invalid_and_superseded_baselines_fall_back(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    first = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    second = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot

    superseded = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, baseline_scan_id=first.scan_id, actor="test"
    )
    assert superseded.incremental is not None
    assert superseded.incremental.mode == "full_fallback"
    assert superseded.incremental.fallback_reason == "baseline_not_current"

    missing = create_project_incremental_scan_snapshot(
        roots,
        scans,
        ROOT_ID,
        baseline_scan_id=f"scan_{'0' * 32}",
        actor="test",
    )
    assert missing.incremental is not None
    assert missing.incremental.mode == "full_fallback"
    assert missing.incremental.fallback_reason == "baseline_unavailable"

    scans.update_settings(ROOT_ID, labels=("changed",), actor="test")
    stale_id = scans.get_snapshot(missing.snapshot.scan_id).scan_id
    assert scans.get_snapshot(stale_id).status == "stale"
    del second
    stale = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, baseline_scan_id=stale_id, actor="test"
    )
    assert stale.incremental is not None
    assert stale.incremental.mode == "full_fallback"
    assert stale.incremental.fallback_reason == "baseline_stale"
    _assert_equal_to_full(roots, scans, stale.snapshot)


def test_component_version_change_falls_back(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    baseline = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    record = roots.get(ROOT_ID)
    assert record is not None
    scans.record_snapshot(
        SnapshotDraft(
            project_id=ROOT_ID,
            root_sha256=sha256_hex(record.root_path),
            root_identity=record.root_identity,
            created_at_ms=baseline.completed_at_ms + 10,
            completed_at_ms=baseline.completed_at_ms + 11,
            walker_version=baseline.walker_version,
            detector_version="repo-detect-v0",
            parser_version=PARSER_VERSION,
            config_hash=baseline.config_hash,
            summary=baseline.summary,
            truncated=baseline.truncated,
            limit_reason=baseline.limit_reason,
        ),
        actor="test",
    )

    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    assert created.incremental is not None
    assert created.incremental.mode == "full_fallback"
    assert created.incremental.fallback_reason == "version_changed"
    _assert_equal_to_full(roots, scans, created.snapshot)


def test_truncated_baseline_falls_back_and_partial_new_scan_stays_partial(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    small = WalkConfig(max_files=1)
    create_project_scan_snapshot(roots, scans, ROOT_ID, walk_config=small, actor="test")

    created = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, walk_config=small, actor="test"
    )
    assert created.incremental is not None
    assert created.incremental.mode == "full_fallback"
    assert created.incremental.fallback_reason == "baseline_truncated"
    assert created.snapshot.truncated is True
    _assert_equal_to_full(roots, scans, created.snapshot, walk_config=small)

    # Complete baseline, then growth beyond the same file cap: the new scan is
    # partial, still incremental where hash-verified, and equals a full rescan.
    _database2, roots2, scans2, root2 = _fixture(tmp_path / "second")
    _seed(root2)
    tiny = WalkConfig(max_files=3)
    create_project_scan_snapshot(roots2, scans2, ROOT_ID, walk_config=tiny, actor="test")
    _write(root2, "extra1.py", "a=1\n")
    _write(root2, "extra2.py", "b=2\n")
    grown = create_project_incremental_scan_snapshot(
        roots2, scans2, ROOT_ID, walk_config=tiny, actor="test"
    )
    assert grown.incremental is not None
    assert grown.snapshot.truncated is True
    _assert_equal_to_full(roots2, scans2, grown.snapshot, walk_config=tiny)


def test_root_replacement_fails_closed_without_new_snapshot(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    before = _count(database, "project_snapshots")

    replacement = tmp_path / "project-new"
    root.rename(replacement)
    root.mkdir()
    _write(root, "app.py", "print('other')\n")
    del replacement
    with pytest.raises(WalkError) as excinfo:
        create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    assert excinfo.value.code == "project_root_replaced"
    assert _count(database, "project_snapshots") == before


def test_excluded_and_out_of_root_files_are_never_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    _write(root, "node_modules/package.json", '{"dependencies":{"' + SENTINEL + '":"1.0.0"}}')
    _write(root, ".env", SENTINEL)
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(outside, "package.json", '{"dependencies":{"' + SENTINEL + '":"1.0.0"}}')
    with contextlib.suppress(OSError, NotImplementedError):
        os.symlink(outside, root / "extlink", target_is_directory=True)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    import eis.core.project_scans as scans_module

    original = scans_module.read_file
    read_paths: list[str] = []

    def recording_read(record: object, relative: str, max_bytes: int) -> bytes:
        read_paths.append(relative)
        return original(record, relative, max_bytes)  # type: ignore[arg-type]

    monkeypatch.setattr(scans_module, "read_file", recording_read)
    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    assert read_paths
    assert set(read_paths) <= {"pkg/package.json", "requirements.txt"}
    summary_text = json.dumps(created.snapshot.summary)
    assert SENTINEL not in summary_text
    assert "node_modules" not in summary_text
    _assert_equal_to_full(roots, scans, created.snapshot)


def test_failing_sink_and_broken_chain_roll_back(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    baseline = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    _write(root, "extra.py", "z = 9\n")
    before = _count(database, "project_snapshots")

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = scans._chain.append_in  # type: ignore[attr-defined]
    scans._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    finally:
        scans._chain.append_in = original  # type: ignore[method-assign]
    assert _count(database, "project_snapshots") == before
    assert scans.get_current_snapshot(ROOT_ID).scan_id == baseline.scan_id

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    assert _count(database, "project_snapshots") == before


def test_restart_persistence_profile_stale_and_history_preserved(tmp_path: Path) -> None:
    database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    baseline = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    profile = derive_project_profile(scans, ROOT_ID, actor="test")
    assert profile.status == "current"

    created = create_project_incremental_scan_snapshot(roots, scans, ROOT_ID, actor="test")

    reopened = ProjectScanStore(database)
    stored = reopened.get_snapshot(created.snapshot.scan_id)
    block = stored.summary["incremental"]
    assert isinstance(block, dict)
    assert block["mode"] == "incremental"
    assert block["baseline_scan_id"] == baseline.scan_id
    assert hashlib.sha256(canonical_json_bytes(stored.summary)).hexdigest() == stored.summary_hash
    stale_profile = reopened.get_profile(profile.profile_id)
    assert stale_profile.status == "stale"
    assert stale_profile.stale_reason == "snapshot_superseded"
    assert reopened.get_snapshot(baseline.scan_id).status == "superseded"
    assert _count(database, "project_retention_tombstones") == 0


def test_parser_limit_growth_falls_back(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    _seed(root)
    parser = ManifestParserConfig(max_files=2, max_total_bytes=1_048_576)
    create_project_scan_snapshot(roots, scans, ROOT_ID, parser_config=parser, actor="test")
    _write(root, "another/package.json", '{"name":"x"}')

    created = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, parser_config=parser, actor="test"
    )

    assert created.incremental is not None
    assert created.incremental.mode == "full_fallback"
    assert created.incremental.fallback_reason == "parser_limits"
    _assert_equal_to_full(roots, scans, created.snapshot, parser_config=parser)


def test_cli_incremental_is_explicit_and_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    _seed(root)
    (root / "app.py").write_text(SENTINEL, encoding="utf-8")
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")

    first = runner.invoke(app, ["project", "scan", ROOT_ID])
    assert first.exit_code == 0, first.output
    assert "mode=full" in first.output

    second = runner.invoke(app, ["project", "scan", ROOT_ID, "--incremental"])
    assert second.exit_code == 0, second.output
    assert "mode=incremental" in second.output
    assert "baseline_scan_id=scan_" in second.output
    assert SENTINEL not in second.output
    assert str(root) not in second.output

    bogus = runner.invoke(
        app,
        ["project", "scan", ROOT_ID, "--incremental", "--baseline-scan-id", f"scan_{'0' * 32}"],
    )
    assert bogus.exit_code == 0, bogus.output
    assert "mode=full_fallback" in bogus.output
    assert "fallback_reason=baseline_unavailable" in bogus.output
    assert SENTINEL not in bogus.output


@pytest.mark.skipif(os.environ.get("EIS_RUN_PERF") != "1", reason="set EIS_RUN_PERF=1")
def test_incremental_benchmark_matches_full(tmp_path: Path) -> None:
    _database, roots, scans, root = _fixture(tmp_path)
    parser = ManifestParserConfig(max_files=100, max_total_bytes=16 * 1024 * 1024)
    detection = DetectionConfig(
        max_detections=100, max_evidence_per_detection=1_000, max_evidence_total=10_000
    )
    for index in range(40):
        _write(root, f"pkg{index:02d}/package.json", PACKAGE_JSON)
    for index in range(120):
        _write(root, f"src/mod{index:03d}.py", f"value = {index}\n")
    create_project_scan_snapshot(
        roots, scans, ROOT_ID, parser_config=parser, detection_config=detection, actor="test"
    )
    _write(root, "src/newmod.py", "value = 999\n")

    started = time.perf_counter()
    created = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, parser_config=parser, detection_config=detection, actor="test"
    )
    incremental_seconds = time.perf_counter() - started
    started = time.perf_counter()
    full = _assert_equal_to_full(
        roots, scans, created.snapshot, parser_config=parser, detection_config=detection
    )
    full_seconds = time.perf_counter() - started
    del full
    print(
        f"small-change incremental={incremental_seconds:.3f}s full={full_seconds:.3f}s "
        f"reused={created.incremental.reused_manifests if created.incremental else 0}"
    )
    assert created.incremental is not None
    assert created.incremental.mode == "incremental"
    assert created.incremental.reused_manifests == 40
    assert incremental_seconds < 60

    for index in range(40):
        _write(root, f"pkg{index:02d}/package.json", PACKAGE_JSON.replace("1.0.0", "2.0.0"))
    started = time.perf_counter()
    changed = create_project_incremental_scan_snapshot(
        roots, scans, ROOT_ID, parser_config=parser, detection_config=detection, actor="test"
    )
    changed_seconds = time.perf_counter() - started
    print(f"large-change incremental={changed_seconds:.3f}s")
    assert changed.incremental is not None
    assert changed.incremental.mode == "incremental"
    assert changed.incremental.reused_manifests == 0
    assert changed.incremental.reparsed_manifests == 40
    _assert_equal_to_full(
        roots, scans, changed.snapshot, parser_config=parser, detection_config=detection
    )
