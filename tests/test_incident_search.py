# SPDX-License-Identifier: Apache-2.0

"""M3 local FTS5 incident search: sync, grammar, scoping, privacy, fail-closed."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.incidents import (
    SEARCH_TIMEOUT_SECONDS,
    IncidentError,
    build_fts_query,
    compute_signature,
    create_incident,
    record_incident_verification,
    search_incident_knowledge,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    other_root = tmp_path / "other"
    other_root.mkdir()
    roots.register("other", other_root, actor="test")
    return database, roots, IncidentStore(database)


def _add(roots: ProjectRootStore, store: IncidentStore, **kwargs: object) -> object:
    kwargs.setdefault("creator", "test")
    kwargs.setdefault("actor", "test")
    return create_incident(roots, store, **kwargs)  # type: ignore[arg-type]


def test_migration_backfills_existing_incidents(tmp_path: Path) -> None:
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
            command.upgrade(config, "0014_incident_knowledge")
    finally:
        engine.dispose()
    signature = compute_signature(
        title_norm="Legacy timeout", symptom_norm="legacy symptom", error_norm=None, error_code=None
    )
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO incidents
                (id, project_id, title_norm, symptom_norm, error_norm, root_cause_norm,
                 solution_norm, error_code, signature_hash, signature_version, norm_version,
                 state, creator, created_at, updated_at)
            VALUES (?, NULL, ?, ?, NULL, NULL, NULL, NULL, ?, 'incident-sig-v1',
                    'incident-norm-v1', 'hypothesised', 'test', 1000, 1000)
            """,
            (f"inc_{'a' * 32}", "Legacy timeout", "legacy symptom", signature),
        )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()

    store = IncidentStore(database)
    assert store.verify_index() is True
    hits = search_incident_knowledge(store, "legacy timeout")
    assert [hit.record.incident_id for hit in hits] == [f"inc_{'a' * 32}"]
    assert search_incident_knowledge(store, "absent") == ()


def test_search_matches_each_text_field_and_unicode_case(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    _add(
        roots,
        store,
        title="Café worker timeout",
        symptoms="alpha symptom",
        error_text="bravo traceback",
        root_cause="charlie cause",
        solution="delta fix",
    )
    for term in ("cafe", "CAFÉ", "worker", "alpha", "bravo", "charlie", "delta"):
        hits = search_incident_knowledge(store, term)
        assert len(hits) == 1, term
    assert search_incident_knowledge(store, "worker alpha") != ()
    assert search_incident_knowledge(store, "worker absent") == ()


def test_query_grammar_rejects_operators_and_malformed_input() -> None:
    assert build_fts_query("timeout error") == '"timeout" AND "error"'
    for query in (
        "",
        "   ",
        "*",
        "timeout*",
        "a OR b",
        "AND",
        "near",
        '"quoted phrase"',
        "field:value",
        "(timeout)",
        "timeout^2",
        "a/b",
        f'{SENTINEL}"',
        " ".join(["term"] * 17),
        "x" * 600,
        "y" * 65,
    ):
        with pytest.raises(IncidentError) as excinfo:
            build_fts_query(query)
        assert excinfo.value.code == "invalid_search_query"
        assert SENTINEL not in str(excinfo.value)


def test_project_scoping_never_crosses_scope(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    _add(roots, store, title="shared token failure", symptoms="shared", project_id="demo")
    _add(roots, store, title="shared token failure", symptoms="shared", project_id="other")
    _add(roots, store, title="shared token failure", symptoms="shared")

    demo_hits = search_incident_knowledge(store, "shared", project_id="demo")
    assert len(demo_hits) == 1
    assert demo_hits[0].record.project_id == "demo"
    other_hits = search_incident_knowledge(store, "shared", project_id="other")
    assert len(other_hits) == 1
    assert other_hits[0].record.project_id == "other"
    # Unscoped local search is explicit cross-project within the local store.
    assert len(search_incident_knowledge(store, "shared")) == 3
    assert search_incident_knowledge(store, "shared", project_id="missing") == ()

    with pytest.raises(IncidentError) as excinfo:
        search_incident_knowledge(store, "shared", project_id="bad id!")
    assert excinfo.value.code == "invalid_project_id"


def test_deterministic_order_limit_and_bounds(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    records = [
        _add(roots, store, title="repeatable failure", symptoms="same text here") for _ in range(3)
    ]
    hits = search_incident_knowledge(store, "repeatable", limit=2)
    assert len(hits) == 2
    expected = sorted(
        records,  # type: ignore[arg-type]
        key=lambda r: (r.created_at_ms, r.incident_id),  # type: ignore[attr-defined]
        reverse=True,
    )
    assert [hit.record.incident_id for hit in search_incident_knowledge(store, "repeatable")] == [
        r.incident_id
        for r in expected  # type: ignore[attr-defined]
    ]
    with pytest.raises(IncidentError):
        search_incident_knowledge(store, "repeatable", limit=0)
    with pytest.raises(IncidentError):
        search_incident_knowledge(store, "repeatable", limit=101)


def test_insert_sync_and_verification_lifecycle_after_restart(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    record = _add(roots, store, title="restartable fault", symptoms="after restart")
    record_incident_verification(
        store,
        record.incident_id,
        method="manual_review",
        verifier="test",
        actor="test",  # type: ignore[attr-defined]
    )
    reopened = IncidentStore(database)
    assert reopened.verify_index() is True
    hits = search_incident_knowledge(reopened, "restartable")
    assert [hit.record.incident_id for hit in hits] == [record.incident_id]  # type: ignore[attr-defined]
    assert hits[0].record.state == "verified"
    with reopened.database.connect() as connection:
        index_count = connection.execute("SELECT COUNT(*) FROM incidents_fts").fetchone()[0]
        incident_count = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    assert index_count == incident_count == 1


def test_search_timeout_is_bounded_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _database, roots, store = _fixture(tmp_path)
    for index in range(30):
        _add(roots, store, title=f"bulk failure {index}", symptoms="bulk symptom text")
    import eis.storage.incidents as storage_module

    monkeypatch.setattr(storage_module, "SEARCH_TIMEOUT_SECONDS", -1.0)
    assert SEARCH_TIMEOUT_SECONDS == 5.0
    with pytest.raises(IncidentError) as excinfo:
        search_incident_knowledge(store, "bulk")
    assert excinfo.value.code in {"search_timeout", "incident_index_unavailable"}


def test_missing_index_fails_closed(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    _add(roots, store, title="findable failure", symptoms="findable")
    assert store.verify_index() is True
    with database.connect() as connection:
        connection.execute("DROP TRIGGER incidents_fts_ai")
        connection.execute("DROP TRIGGER incidents_fts_ad")
        connection.execute("DROP TRIGGER incidents_fts_au")
        connection.execute("DROP TABLE incidents_fts")
    assert store.verify_index() is False
    with pytest.raises(IncidentError) as excinfo:
        search_incident_knowledge(store, "findable")
    assert excinfo.value.code == "incident_index_unavailable"
    assert "findable" not in str(excinfo.value)


def test_cli_search_is_metadata_only_and_never_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database, reserved_paths=(settings.data_dir, settings.config_dir))
    roots.register("demo", root, actor="test")
    store = IncidentStore(database)
    create_incident(
        roots,
        store,
        title="Timeout failure",
        symptoms=f"failed with {SENTINEL}",
        project_id="demo",
        creator="test",
        actor="test",
    )
    with database.connect() as connection:
        events_before = connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]

    found = runner.invoke(app, ["knowledge", "search", "timeout"])
    assert found.exit_code == 0, found.output
    assert "incident_id=inc_" in found.output
    assert "rank=" in found.output
    assert SENTINEL not in found.output
    assert "failed with" not in found.output
    assert str(root) not in found.output

    scoped = runner.invoke(app, ["knowledge", "search", "timeout", "--project", "demo"])
    assert scoped.exit_code == 0
    other_scope = runner.invoke(app, ["knowledge", "search", "timeout", "--project", "other"])
    assert other_scope.exit_code == 0
    assert "results=0" in other_scope.output

    invalid = runner.invoke(app, ["knowledge", "search", f'{SENTINEL}"'])
    assert invalid.exit_code == 1
    assert "invalid_search_query" in invalid.output
    assert SENTINEL not in invalid.output

    with database.connect() as connection:
        events_after = connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
    assert events_after == events_before
    assert SENTINEL not in payloads
    assert "timeout" not in payloads.split("knowledge_incident_created")[-1]
