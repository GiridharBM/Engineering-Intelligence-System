# SPDX-License-Identifier: Apache-2.0

"""M3 incident knowledge: normalization, signatures, storage, privacy."""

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
from eis.core.incidents import (
    IncidentError,
    build_incident_draft,
    compute_signature,
    create_incident,
    normalize_incident_text,
    record_incident_verification,
    verify_signature,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore

ROOT_ID = "demo"
SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore, Path]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register(ROOT_ID, root, actor="test")
    return database, roots, IncidentStore(database), root


def _audit_payloads(database: SqliteDatabase) -> str:
    with database.connect() as connection:
        return "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT event_type || ' ' || payload_json FROM audit_events ORDER BY seq"
            )
        )


def test_normalization_unicode_whitespace_and_line_endings() -> None:
    combining = "Cafe\u0301   \r\n\r\n\r\n\t\rsecond line\t \n\n\n"
    precomposed = "Café\n\nsecond line"
    assert normalize_incident_text(combining, max_chars=8000) == precomposed
    assert normalize_incident_text(precomposed, max_chars=8000) == precomposed
    assert (
        normalize_incident_text("  leading kept  \nnext", max_chars=100) == "  leading kept\nnext"
    )


def test_signature_is_stable_across_formatting_and_ignores_solution() -> None:
    messy = build_incident_draft(
        title="Timeout  \r\n",
        symptoms="Request timed out\r\n\r\n\r\nretrying",
        error_text="Traceback ...",
        error_code="E_TIMEOUT",
        solution="Restart the worker",
    )
    clean = build_incident_draft(
        title="Timeout",
        symptoms="Request timed out\n\nretrying",
        error_text="Traceback ...",
        error_code="E_TIMEOUT",
        solution="A completely different fix",
    )
    assert messy.signature_hash == clean.signature_hash
    assert messy.symptom_norm == clean.symptom_norm
    changed = build_incident_draft(
        title="Timeout",
        symptoms="Request timed out\n\nretrying differently",
        error_text="Traceback ...",
        error_code="E_TIMEOUT",
    )
    assert changed.signature_hash != messy.signature_hash
    assert (
        compute_signature(
            title_norm=messy.title_norm,
            symptom_norm=messy.symptom_norm,
            error_norm=messy.error_norm,
            error_code=messy.error_code,
        )
        == messy.signature_hash
    )


def test_normalization_rejects_malformed_and_oversized_inputs() -> None:
    for value in ("", "   \n\t  ", "has\x00nul", "has\x07bell", "x" * 9000):
        with pytest.raises(IncidentError) as excinfo:
            normalize_incident_text(value, max_chars=8000)
        assert excinfo.value.code == "invalid_incident_text"
        if value:
            assert value[:20] not in str(excinfo.value)

    with pytest.raises(IncidentError):
        build_incident_draft(title="t" * 513, symptoms="s")
    with pytest.raises(IncidentError) as excinfo:
        build_incident_draft(title="t", symptoms="s", error_code="bad code with spaces")
    assert excinfo.value.code == "invalid_error_code"
    with pytest.raises(IncidentError) as excinfo:
        build_incident_draft(title="t", symptoms="s", project_id="bad id!")
    assert excinfo.value.code == "invalid_project_id"


def test_capture_requires_registered_project_and_never_stores_roots(
    tmp_path: Path,
) -> None:
    _database, roots, store, root = _fixture(tmp_path)
    with pytest.raises(IncidentError) as excinfo:
        create_incident(
            roots, store, title="Crash", symptoms="boom", project_id="missing", creator="test"
        )
    assert excinfo.value.code == "project_not_found"
    assert store.list_incidents() == ()

    record = create_incident(
        roots,
        store,
        title="Crash",
        symptoms="boom",
        project_id=ROOT_ID,
        creator="test",
        actor="test",
    )
    assert record.state == "hypothesised"
    assert record.project_id == ROOT_ID
    with store.database.connect() as connection:
        dumped = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT title_norm || symptom_norm FROM incidents")
        )
    assert str(root) not in dumped


def test_verification_requires_evidence_for_run_based_methods(tmp_path: Path) -> None:
    _database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(roots, store, title="Crash", symptoms="boom", creator="test")

    for method in ("test_run", "execution"):
        with pytest.raises(IncidentError) as excinfo:
            record_incident_verification(store, record.incident_id, method=method)  # type: ignore[arg-type]
        assert excinfo.value.code == "verification_evidence_required"
    assert store.get_incident(record.incident_id).state == "hypothesised"

    with pytest.raises(IncidentError) as excinfo:
        record_incident_verification(
            store, record.incident_id, method="execution", evidence_hash="not-a-hash"
        )
    assert excinfo.value.code == "invalid_evidence_hash"

    verified = record_incident_verification(
        store,
        record.incident_id,
        method="execution",
        evidence_hash="a" * 64,
        verifier="test",
        actor="test",
    )
    assert verified.state == "verified"
    verifications = store.list_verifications(record.incident_id)
    assert len(verifications) == 1
    assert verifications[0].method == "execution"
    assert verify_signature(verified) is True


def test_manual_review_verification_without_hash(tmp_path: Path) -> None:
    _database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(roots, store, title="Crash", symptoms="boom", creator="test")
    verified = record_incident_verification(
        store, record.incident_id, method="manual_review", verifier="test", actor="test"
    )
    assert verified.state == "verified"
    assert store.list_verifications(record.incident_id)[0].evidence_hash is None


def test_signature_version_compatibility_fails_closed(tmp_path: Path) -> None:
    database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(roots, store, title="Crash", symptoms="boom", creator="test")
    assert verify_signature(record) is True
    tampered = record.__class__(**{**record.__dict__, "signature_version": "incident-sig-v99"})
    with pytest.raises(IncidentError) as excinfo:
        verify_signature(tampered)
    assert excinfo.value.code == "incident_signature_unsupported"

    with database.connect() as connection:
        connection.execute("DROP TRIGGER incidents_lifecycle")
        connection.execute(
            "UPDATE incidents SET symptom_norm = 'changed' WHERE id = ?",
            (record.incident_id,),
        )
    changed = store.get_incident(record.incident_id)
    assert verify_signature(changed) is False


def test_audit_payloads_are_content_free_and_atomicity(tmp_path: Path) -> None:
    database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(
        roots,
        store,
        title=SENTINEL,
        symptoms=f"failed with {SENTINEL}",
        error_text=SENTINEL,
        root_cause=SENTINEL,
        solution=SENTINEL,
        creator="test",
        actor="test",
    )
    record_incident_verification(
        store,
        record.incident_id,
        method="test_run",
        evidence_hash="b" * 64,
        verifier="test",
        actor="test",
    )
    payloads = _audit_payloads(database)
    assert SENTINEL not in payloads
    assert "knowledge_incident_created" in payloads
    assert "knowledge_incident_verified" in payloads

    count_before = len(store.list_incidents(limit=100))

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            create_incident(roots, store, title="Other", symptoms="x", creator="test")
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert len(store.list_incidents(limit=100)) == count_before

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        create_incident(roots, store, title="Other2", symptoms="y", creator="test")
    with pytest.raises(AuditIntegrityError):
        record_incident_verification(
            store, record.incident_id, method="manual_review", verifier="test"
        )
    assert len(store.list_incidents(limit=100)) == count_before


def test_project_removal_keeps_incident_and_restart_persistence(tmp_path: Path) -> None:
    database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(
        roots,
        store,
        title="Crash",
        symptoms="boom",
        project_id=ROOT_ID,
        creator="test",
        actor="test",
    )
    assert roots.remove(ROOT_ID, actor="test") is True

    reopened = IncidentStore(database)
    stored = reopened.get_incident(record.incident_id)
    assert stored.project_id == ROOT_ID
    assert stored.title_norm == "Crash"
    assert [item.incident_id for item in reopened.list_incidents(project_id=ROOT_ID)] == [
        record.incident_id
    ]
    assert verify_signature(stored) is True

    with pytest.raises(IncidentError) as excinfo:
        reopened.get_incident("inc_not-valid")
    assert excinfo.value.code == "incident_not_found"
    with pytest.raises(IncidentError):
        reopened.list_incidents(limit=0)


def test_content_immutable_and_verifications_append_only(tmp_path: Path) -> None:
    database, roots, store, _root = _fixture(tmp_path)
    record = create_incident(roots, store, title="Crash", symptoms="boom", creator="test")
    record_incident_verification(
        store, record.incident_id, method="manual_review", verifier="test", actor="test"
    )
    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE incidents SET title_norm = 'rewritten' WHERE id = ?",
                (record.incident_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM incidents WHERE id = ?", (record.incident_id,))
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM incident_verifications")
        connection.rollback()
    assert store.get_incident(record.incident_id).title_norm == "Crash"


def test_migration_upgrade_from_0013_preserves_existing_data(tmp_path: Path) -> None:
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
            command.upgrade(config, "0013_project_retention")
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
        assert connection.execute("SELECT project_id FROM project_roots").fetchone()[0] == ROOT_ID
        assert connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0


def test_cli_summary_first_and_text_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database, reserved_paths=(settings.data_dir, settings.config_dir))
    roots.register(ROOT_ID, root, actor="test")

    added = runner.invoke(
        app,
        [
            "knowledge",
            "incident",
            "add",
            "--title",
            SENTINEL,
            "--symptoms",
            f"failed with {SENTINEL}",
            "--project",
            ROOT_ID,
        ],
    )
    assert added.exit_code == 0, added.output
    assert SENTINEL not in added.output
    assert str(root) not in added.output
    assert "state=hypothesised" in added.output
    incident_id = next(
        part.split("=", 1)[1] for part in added.output.split() if part.startswith("incident_id=")
    )

    shown = runner.invoke(app, ["knowledge", "incident", "show", incident_id])
    assert shown.exit_code == 0
    assert SENTINEL not in shown.output

    listed = runner.invoke(app, ["knowledge", "incident", "list"])
    assert listed.exit_code == 0
    assert SENTINEL not in listed.output

    with_text = runner.invoke(app, ["knowledge", "incident", "show", incident_id, "--text"])
    assert with_text.exit_code == 0
    assert SENTINEL in with_text.output

    missing_project = runner.invoke(
        app,
        [
            "knowledge",
            "incident",
            "add",
            "--title",
            "t",
            "--symptoms",
            "s",
            "--project",
            "missing",
        ],
    )
    assert missing_project.exit_code == 1
    assert "project_not_found" in missing_project.output

    unverified = runner.invoke(
        app,
        ["knowledge", "incident", "verify", incident_id, "--method", "execution"],
    )
    assert unverified.exit_code == 1
    assert "verification_evidence_required" in unverified.output

    verified = runner.invoke(
        app,
        [
            "knowledge",
            "incident",
            "verify",
            incident_id,
            "--method",
            "test_run",
            "--evidence-hash",
            "c" * 64,
        ],
    )
    assert verified.exit_code == 0, verified.output
    assert "state=verified" in verified.output
