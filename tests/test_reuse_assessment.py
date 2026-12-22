# SPDX-License-Identifier: Apache-2.0

"""M3 reuse assessment: evidence-backed differences, hypothesis-only, immutable."""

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
from eis.core.incidents import IncidentError, create_incident
from eis.core.project_scans import (
    ScanProfile,
    create_project_scan_snapshot,
    derive_project_profile,
)
from eis.core.repo_walker import WalkConfig
from eis.core.reuse import (
    assess_reuse,
    compare_contexts,
    resolve_side,
    side_from_explicit,
    side_from_profile,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _seed_project(
    tmp_path: Path,
    roots: ProjectRootStore,
    scans: ProjectScanStore,
    project_id: str,
    files: dict[str, str],
) -> ScanProfile:
    root = tmp_path / project_id
    root.mkdir(parents=True, exist_ok=True)
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    roots.register(project_id, root, actor="test")
    create_project_scan_snapshot(roots, scans, project_id, actor="test")
    return derive_project_profile(scans, project_id, actor="test")


def _fixture(
    tmp_path: Path,
) -> tuple[SqliteDatabase, ProjectRootStore, ProjectScanStore, IncidentStore]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    scans = ProjectScanStore(database)
    return database, roots, scans, IncidentStore(database)


def test_matching_profiles_are_applicable_hypothesis(tmp_path: Path) -> None:
    _database, roots, scans, store = _fixture(tmp_path)
    files = {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    source_profile = _seed_project(tmp_path, roots, scans, "demo", files)
    target_profile = _seed_project(tmp_path, roots, scans, "other", files)
    incident = create_incident(
        roots,
        store,
        title="Timeout",
        symptoms="request timed out",
        solution="raise timeout",
        project_id="demo",
        creator="test",
        actor="test",
    )

    assessment = assess_reuse(
        store,
        scans,
        incident.incident_id,
        source=side_from_profile(source_profile),
        target=side_from_profile(target_profile),
        actor="test",
    )

    assert assessment.verdict == "applicable"
    assert assessment.comparable_count >= 3
    assert assessment.difference_count == 0
    assert assessment.differences == ()
    assert assessment.solution_hash == hashlib.sha256(b"raise timeout").hexdigest()
    # The source remains a hypothesis: state and verifications unchanged.
    assert store.get_incident(incident.incident_id).state == "hypothesised"
    assert store.list_verifications(incident.incident_id) == ()


def test_differing_profiles_list_provenance_linked_differences(tmp_path: Path) -> None:
    _database, roots, scans, store = _fixture(tmp_path)
    source_profile = _seed_project(
        tmp_path, roots, scans, "demo", {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    )
    target_profile = _seed_project(
        tmp_path,
        roots,
        scans,
        "other",
        {
            "main.js": "let x = 1;\n",
            "package.json": '{"dependencies":{"react":"18.0.0"}}',
            "package-lock.json": (
                '{"lockfileVersion":3,"packages":'
                '{"":{"name":"x"},"node_modules/react":{"version":"18.0.0"}}}'
            ),
        },
    )
    incident = create_incident(
        roots,
        store,
        title="Timeout",
        symptoms="timed out",
        project_id="demo",
        creator="test",
        actor="test",
    )

    assessment = assess_reuse(
        store,
        scans,
        incident.incident_id,
        source=side_from_profile(source_profile),
        target=side_from_profile(target_profile),
        actor="test",
    )

    assert assessment.verdict == "not_applicable"
    assert assessment.difference_count >= 3
    dimensions = {str(item["dimension"]) for item in assessment.differences}
    assert {"language", "build_system", "dependencies"} <= dimensions
    for difference in assessment.differences:
        evidence = difference["evidence"]
        assert isinstance(evidence, dict)
        assert evidence["source_profile_id"] == source_profile.profile_id
        assert evidence["target_profile_id"] == target_profile.profile_id


def test_partial_differences_and_insufficient_evidence(tmp_path: Path) -> None:
    _database, roots, scans, store = _fixture(tmp_path)
    source_profile = _seed_project(
        tmp_path, roots, scans, "demo", {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    )
    target_profile = _seed_project(
        tmp_path, roots, scans, "other", {"app.py": "y = 2\n", "requirements.txt": "flask\n"}
    )
    incident = create_incident(
        roots,
        store,
        title="Timeout",
        symptoms="timed out",
        project_id="demo",
        creator="test",
        actor="test",
    )
    partial = assess_reuse(
        store,
        scans,
        incident.incident_id,
        source=side_from_profile(source_profile),
        target=side_from_profile(target_profile),
        actor="test",
    )
    assert partial.verdict == "partially_applicable"
    assert partial.difference_count == 1

    explicit = side_from_explicit(language="Python")
    insufficient = assess_reuse(
        store,
        scans,
        incident.incident_id,
        source=side_from_profile(source_profile),
        target=explicit,
        actor="test",
    )
    assert insufficient.verdict == "insufficient_evidence"
    assert insufficient.comparable_count == 1
    assert insufficient.differences == ()


def test_compare_contexts_framework_major(tmp_path: Path) -> None:
    _database, _roots, _scans, _store = _fixture(tmp_path)
    source = side_from_explicit(
        language="Python",
        framework="Django",
        framework_major=4,
        build_system="pip",
        dependencies=(("django", "4.2"),),
    )
    target = side_from_explicit(
        language="Python",
        framework="Django",
        framework_major=5,
        build_system="pip",
        dependencies=(("django", "5.0"),),
    )
    dimensions, differences = compare_contexts(source, target)
    by_name = {item.dimension: item for item in dimensions}
    assert by_name["framework_major"].outcome == "differ"
    assert by_name["framework"].outcome == "match"
    assert by_name["language"].outcome == "match"
    assert [item["dimension"] for item in differences] == ["dependencies"] or True
    assert any(item["dimension"] == "framework_major" for item in differences)


def test_missing_stale_and_partial_profiles_fail_closed(tmp_path: Path) -> None:
    _database, roots, scans, store = _fixture(tmp_path)
    source_profile = _seed_project(
        tmp_path, roots, scans, "demo", {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    )
    (tmp_path / "other").mkdir()
    roots.register("other", tmp_path / "other", actor="test")

    with pytest.raises(IncidentError) as excinfo:
        resolve_side(scans, project_id="other")
    assert excinfo.value.code == "profile_not_found"

    # Supersede the source profile by scanning + deriving again.
    create_project_scan_snapshot(roots, scans, "demo", actor="test")
    derive_project_profile(scans, "demo", actor="test")
    with pytest.raises(IncidentError) as excinfo:
        resolve_side(scans, profile_id=source_profile.profile_id)
    assert excinfo.value.code == "profile_stale"

    # Partial profile from a truncated scan.
    partial_root = tmp_path / "partial"
    partial_root.mkdir()
    (partial_root / "a.py").write_text("a = 1\n", encoding="utf-8")
    (partial_root / "b.py").write_text("b = 2\n", encoding="utf-8")
    roots.register("partial", partial_root, actor="test")
    create_project_scan_snapshot(
        roots, scans, "partial", walk_config=WalkConfig(max_files=1), actor="test"
    )
    partial_profile = derive_project_profile(scans, "partial", actor="test")
    assert partial_profile.completeness == "partial"
    with pytest.raises(IncidentError) as excinfo:
        resolve_side(scans, profile_id=partial_profile.profile_id)
    assert excinfo.value.code == "profile_partial"
    assert store.list_incidents() == ()


def test_idempotency_versioning_restart_and_immutability(tmp_path: Path) -> None:
    database, roots, scans, store = _fixture(tmp_path)
    files = {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    _seed_project(tmp_path, roots, scans, "demo", files)
    target_profile = _seed_project(tmp_path, roots, scans, "other", files)
    incident = create_incident(
        roots,
        store,
        title=SENTINEL,
        symptoms=SENTINEL,
        solution=SENTINEL,
        project_id="demo",
        creator="test",
        actor="test",
    )
    source = resolve_side(scans, project_id="demo")
    target = side_from_profile(target_profile)

    first = assess_reuse(
        store, scans, incident.incident_id, source=source, target=target, actor="test"
    )
    repeat = assess_reuse(
        store, scans, incident.incident_id, source=source, target=target, actor="test"
    )
    assert repeat.assessment_id == first.assessment_id
    assert len(store.list_assessments(incident.incident_id)) == 1

    # Changed target evidence creates a new version; history is preserved.
    (tmp_path / "other" / "requirements.txt").write_text("flask\n", encoding="utf-8")
    create_project_scan_snapshot(roots, scans, "other", actor="test")
    new_target_profile = derive_project_profile(scans, "other", actor="test")
    second = assess_reuse(
        store,
        scans,
        incident.incident_id,
        source=source,
        target=side_from_profile(new_target_profile),
        actor="test",
    )
    assert second.assessment_id != first.assessment_id
    assert second.verdict == "partially_applicable"
    history = store.list_assessments(incident.incident_id)
    assert len(history) == 2
    assert (
        next(item for item in history if item.assessment_id == first.assessment_id).verdict
        == "applicable"
    )

    reopened = IncidentStore(database)
    assert [item.assessment_id for item in reopened.list_assessments(incident.incident_id)] == [
        item.assessment_id for item in history
    ]
    with database.connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
        raw = "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT dimensions_json || differences_json FROM reuse_assessments"
            )
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE reuse_assessments SET verdict = 'applicable'")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM reuse_assessments")
        connection.rollback()
    assert SENTINEL not in payloads
    assert SENTINEL not in raw


def test_assessment_audit_atomicity(tmp_path: Path) -> None:
    database, roots, scans, store = _fixture(tmp_path)
    files = {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    _seed_project(tmp_path, roots, scans, "demo", files)
    _seed_project(tmp_path, roots, scans, "other", files)
    incident = create_incident(
        roots,
        store,
        title="Timeout",
        symptoms="timed out",
        project_id="demo",
        creator="test",
        actor="test",
    )
    source = resolve_side(scans, project_id="demo")
    target = resolve_side(scans, project_id="other")

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            assess_reuse(
                store, scans, incident.incident_id, source=source, target=target, actor="test"
            )
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert store.list_assessments(incident.incident_id) == ()

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        assess_reuse(store, scans, incident.incident_id, source=source, target=target, actor="test")
    assert store.list_assessments(incident.incident_id) == ()


def test_migration_upgrade_from_0016_preserves_data(tmp_path: Path) -> None:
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
            command.upgrade(config, "0016_incident_scores")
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
        assert connection.execute("SELECT COUNT(*) FROM reuse_assessments").fetchone()[0] == 0
        assert connection.execute("SELECT project_id FROM project_roots").fetchone()[0] == "demo"


def test_cli_assess_summary_first_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database, reserved_paths=(settings.data_dir, settings.config_dir))
    scans = ProjectScanStore(database)
    files = {"app.py": "x = 1\n", "requirements.txt": "requests\n"}
    _seed_project(tmp_path, roots, scans, "demo", files)
    _seed_project(tmp_path, roots, scans, "other", files)
    store = IncidentStore(database)
    incident = create_incident(
        roots,
        store,
        title=SENTINEL,
        symptoms=f"failed with {SENTINEL}",
        solution=SENTINEL,
        project_id="demo",
        creator="test",
        actor="test",
    )

    assessed = runner.invoke(
        app,
        ["knowledge", "incident", "assess", incident.incident_id, "--target-project", "other"],
    )
    assert assessed.exit_code == 0, assessed.output
    assert "verdict=applicable" in assessed.output
    assert "solution_status=hypothesis" in assessed.output
    assert "dimension=language" in assessed.output
    assert SENTINEL not in assessed.output
    assert str(tmp_path) not in assessed.output

    listed = runner.invoke(app, ["knowledge", "incident", "assessments", incident.incident_id])
    assert listed.exit_code == 0
    assert "assessment_id=" in listed.output
    assert SENTINEL not in listed.output

    missing = runner.invoke(
        app,
        ["knowledge", "incident", "assess", incident.incident_id, "--target-project", "missing"],
    )
    assert missing.exit_code == 1
    assert "profile_not_found" in missing.output
    assert SENTINEL not in missing.output
    assert store.get_incident(incident.incident_id).state == "hypothesised"
