# SPDX-License-Identifier: Apache-2.0

"""M3 Obsidian projection: deterministic one-way export, drift, archive, privacy."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.incidents import IncidentError, create_incident, record_incident_verification
from eis.core.obsidian import (
    ObsidianError,
    archive_projection,
    export_projections,
    incident_filename,
    render_incident_note,
)
from eis.core.reuse import assess_reuse, side_from_explicit
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.obsidian import ObsidianProjectionStore
from eis.storage.project_roots import ProjectRootStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _fixture(
    tmp_path: Path,
) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore, ObsidianProjectionStore, Path, Path]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    vault = tmp_path / "vault"
    vault.mkdir()
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    return database, roots, IncidentStore(database), ObsidianProjectionStore(database), root, vault


def _incident(roots: ProjectRootStore, store: IncidentStore) -> object:
    return create_incident(
        roots,
        store,
        title=SENTINEL,
        symptoms=f"failed with {SENTINEL}",
        error_text=SENTINEL,
        root_cause=SENTINEL,
        solution=SENTINEL,
        project_id="demo",
        creator="test",
        actor="test",
    )


def test_deterministic_rendering_and_idempotent_export(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    record = store.get_incident(incident.incident_id)  # type: ignore[attr-defined]
    first_render = render_incident_note(record, (), None)
    assert first_render == render_incident_note(record, (), None)
    assert SENTINEL.encode() not in first_render

    first = export_projections(store, projections, vault, incident_ids=(record.incident_id,))
    assert first.files[0].outcome == "created"
    target = vault / "EIS" / incident_filename(record.incident_id)
    content = target.read_bytes()
    assert content == first_render
    header, body = content.decode().split("---\n\n", 1)
    assert "eis_generated: true" in header
    assert f"eis_id: {record.incident_id}" in header
    rows = projections.list_projections()
    assert len(rows) == 1
    recorded = projections.get_projection("incident", record.incident_id, rows[0].vault_fingerprint)
    assert recorded is not None
    assert recorded.content_hash == hashlib.sha256(content).hexdigest()
    assert f"eis_content_hash: {hashlib.sha256(body.encode()).hexdigest()}" in header

    repeat = export_projections(store, projections, vault, incident_ids=(record.incident_id,))
    assert repeat.files[0].outcome == "unchanged"
    assert len(projections.list_projections()) == 1


def test_preview_writes_nothing(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    preview = export_projections(
        store,
        projections,
        vault,
        incident_ids=(incident.incident_id,),
        dry_run=True,  # type: ignore[attr-defined]
    )
    assert preview.files[0].outcome == "created"
    assert not (vault / "EIS").exists()
    assert projections.list_projections() == ()


def test_writes_stay_inside_eis_and_user_notes_untouched(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    eis_dir = vault / "EIS"
    eis_dir.mkdir()
    user_note = eis_dir / "my-note.md"
    user_note.write_text("user authored", encoding="utf-8")

    result = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[attr-defined]
    assert result.files[0].outcome == "created"
    assert user_note.read_text(encoding="utf-8") == "user authored"
    top_level = {path.name for path in vault.iterdir()}
    assert top_level == {"EIS"}


def test_unrecorded_and_drifted_files_refused_until_confirmed(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    filename = incident_filename(incident.incident_id)  # type: ignore[attr-defined]
    eis_dir = vault / "EIS"
    eis_dir.mkdir()
    target = eis_dir / filename
    target.write_text("user pre-existing note", encoding="utf-8")

    blocked = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[attr-defined]
    assert blocked.files[0].outcome == "drift"
    assert blocked.files[0].code == "unrecorded_file"
    assert target.read_text(encoding="utf-8") == "user pre-existing note"

    confirmed_unrecorded = export_projections(
        store,
        projections,
        vault,
        incident_ids=(incident.incident_id,),  # type: ignore[arg-type]
        confirm_filenames=frozenset({filename}),
    )
    # Unrecorded files are never overwritten even with confirmation naming
    # the file: there is no recorded EIS baseline to drift from.
    assert confirmed_unrecorded.files[0].outcome == "drift"
    assert target.read_text(encoding="utf-8") == "user pre-existing note"

    target.unlink()
    created = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert created.files[0].outcome == "created"
    target.write_text("user edited generated note", encoding="utf-8")
    drifted = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert drifted.files[0].outcome == "drift"
    assert drifted.files[0].code == "content_drift"
    assert target.read_text(encoding="utf-8") == "user edited generated note"

    confirmed = export_projections(
        store,
        projections,
        vault,
        incident_ids=(incident.incident_id,),  # type: ignore[arg-type]
        confirm_filenames=frozenset({filename}),
    )
    assert confirmed.files[0].outcome == "updated"
    assert "user edited" not in target.read_text(encoding="utf-8")


def test_symlink_and_special_targets_are_blocked(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    filename = incident_filename(incident.incident_id)  # type: ignore[attr-defined]
    eis_dir = vault / "EIS"
    eis_dir.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text(SENTINEL, encoding="utf-8")
    linked = eis_dir / filename
    try:
        os.symlink(outside, linked)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")
    result = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert result.files[0].outcome == "blocked"
    assert result.files[0].code == "unsafe_target_path"
    assert outside.read_text(encoding="utf-8") == SENTINEL
    assert linked.is_symlink()


def test_symlinked_eis_dir_and_vault_fail_closed(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    outside_dir = tmp_path / "outside-eis"
    outside_dir.mkdir()
    try:
        os.symlink(outside_dir, vault / "EIS", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")
    with pytest.raises(ObsidianError) as excinfo:
        export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert excinfo.value.code == "vault_unavailable"
    assert list(outside_dir.iterdir()) == []


def test_directory_target_is_blocked(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    (vault / "EIS" / incident_filename(incident.incident_id)).mkdir(parents=True)  # type: ignore[attr-defined]
    result = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[attr-defined]
    assert result.files[0].outcome == "blocked"


def test_archive_preserves_note_and_reexport_reactivates(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    filename = incident_filename(incident.incident_id)  # type: ignore[attr-defined]
    archived = archive_projection(
        projections,
        vault,
        entity_kind="incident",
        entity_id=incident.incident_id,  # type: ignore[arg-type]
    )
    assert archived.outcome == "archived"
    assert not (vault / "EIS" / filename).exists()
    archive_copy = vault / "EIS" / "archive" / filename
    assert archive_copy.exists()
    rows = projections.list_projections()
    assert rows[0].status == "archived"

    again = export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert again.files[0].outcome == "created"
    assert (vault / "EIS" / filename).exists()
    assert archive_copy.exists()
    assert projections.list_projections()[0].status == "active"


def test_atomic_failure_leaves_no_partial_note_or_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import eis.core.obsidian as obsidian_module

    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)

    def failing_replace(*args: object, **kwargs: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(obsidian_module.os, "replace", failing_replace)
    with pytest.raises(ObsidianError) as excinfo:
        export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    assert excinfo.value.code == "projection_write_failed"
    eis_dir = vault / "EIS"
    leftovers = list(eis_dir.rglob("*")) if eis_dir.exists() else []
    assert [p for p in leftovers if p.is_file()] == []
    assert projections.list_projections() == ()


def test_db_failure_after_write_cleans_up_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)

    def failing_record(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    monkeypatch.setattr(projections, "record_projection", failing_record)
    with pytest.raises(AuditIntegrityError):
        export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    filename = incident_filename(incident.incident_id)  # type: ignore[attr-defined]
    assert not (vault / "EIS" / filename).exists()


def test_assessment_export_and_selection_bounds(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    assessment = assess_reuse(
        store,
        store,  # type: ignore[arg-type]
        incident.incident_id,  # type: ignore[attr-defined]
        source=side_from_explicit(language="Python", build_system="pip"),
        target=side_from_explicit(language="Python", build_system="pip"),
        actor="test",
    )
    result = export_projections(
        store, projections, vault, assessment_ids=(assessment.assessment_id,)
    )
    assert result.files[0].outcome == "created"
    target = vault / "EIS" / result.files[0].filename
    content = target.read_text(encoding="utf-8")
    assert "eis_generated: true" in content
    assert SENTINEL not in content
    assert "verdict" not in content.lower().split("verdict:")[0][-20:]

    with pytest.raises(ObsidianError) as excinfo:
        export_projections(store, projections, vault)
    assert excinfo.value.code == "invalid_selection"
    with pytest.raises(ObsidianError):
        export_projections(
            store,
            projections,
            vault,
            incident_ids=tuple(f"inc_{i:032x}" for i in range(101)),
        )


def test_privacy_in_files_audit_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    vault = tmp_path / "vault"
    vault.mkdir()
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database, reserved_paths=(settings.data_dir, settings.config_dir))
    roots.register("demo", root, actor="test")
    store = IncidentStore(database)
    incident = _incident(roots, store)

    exported = runner.invoke(
        app,
        ["obsidian", "export", "--vault", str(vault), "--incident", incident.incident_id],  # type: ignore[attr-defined]
    )
    assert exported.exit_code == 0, exported.output
    assert SENTINEL not in exported.output
    assert str(vault) not in exported.output
    assert str(root) not in exported.output

    with database.connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT event_type || ' ' || payload_json FROM audit_events ORDER BY seq"
            )
        )
    assert SENTINEL not in payloads
    assert "knowledge_obsidian_projected" in payloads

    listed = runner.invoke(app, ["obsidian", "list", "--vault", str(vault)])
    assert listed.exit_code == 0
    assert "file=incident-" in listed.output
    assert SENTINEL not in listed.output
    assert str(vault) not in listed.output


def test_restart_persistence_and_migration_upgrade(tmp_path: Path) -> None:
    database, roots, store, projections, _root, vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    export_projections(store, projections, vault, incident_ids=(incident.incident_id,))  # type: ignore[arg-type]
    reopened = ObsidianProjectionStore(database)
    assert len(reopened.list_projections()) == 1
    record_incident_verification(
        store,
        incident.incident_id,  # type: ignore[attr-defined]
        method="manual_review",
        verifier="test",
        actor="test",
    )
    assert store.get_incident(incident.incident_id).state == "verified"  # type: ignore[attr-defined]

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
    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT COUNT(*) FROM obsidian_projections").fetchone()[0] == 1


def test_missing_vault_fails_closed(tmp_path: Path) -> None:
    _database, roots, store, projections, _root, _vault = _fixture(tmp_path)
    incident = _incident(roots, store)
    with pytest.raises(ObsidianError) as excinfo:
        export_projections(
            store,
            projections,
            tmp_path / "missing-vault",
            incident_ids=(incident.incident_id,),  # type: ignore[arg-type]
        )
    assert excinfo.value.code == "vault_unavailable"
    with pytest.raises(IncidentError):
        export_projections(store, projections, _vault, incident_ids=("inc_bad",))
