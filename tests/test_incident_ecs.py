# SPDX-License-Identifier: Apache-2.0

"""M3 ECS: deterministic components, recency, consistency, persisted history."""

from __future__ import annotations

import math
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.ecs import (
    EcsFacts,
    TargetApplicability,
    compute_ecs,
    ecs_facts_for_incident,
    score_incident,
    target_context_hash,
)
from eis.core.incidents import (
    IncidentError,
    create_incident,
    record_incident_verification,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore

SENTINEL = "sentinel-secret-value"
DAY_MS = 86_400_000
runner = CliRunner()


def _facts(**overrides: object) -> EcsFacts:
    values: dict[str, object] = {
        "state": "hypothesised",
        "has_run_evidence": False,
        "has_manual_review": False,
        "observed_error": False,
        "evidence_kind": "user_statement",
        "applicability": TargetApplicability(),
        "created_at_ms": 1_000_000,
    }
    values.update(overrides)
    return EcsFacts(**values)  # type: ignore[arg-type]


def test_every_v_value_and_verified_consistency_rule() -> None:
    cases = [
        ({"has_run_evidence": True}, 1.0, "run"),
        ({"has_manual_review": True}, 0.9, "manual"),
        ({"observed_error": True}, 0.5, "observed"),
        ({}, 0.2, "hypothesised"),
        ({"state": "superseded", "has_run_evidence": True}, 0.0, "superseded"),
    ]
    for overrides, expected_v, expected_basis in cases:
        result = compute_ecs(_facts(**overrides), calculated_at_ms=1_000_000)
        assert result.v == expected_v
        assert result.verification_basis == expected_basis

    for overrides in (
        {"state": "verified"},
        {"state": "verified", "has_manual_review": True},
        {"state": "verified", "observed_error": True},
    ):
        with pytest.raises(IncidentError) as excinfo:
            compute_ecs(_facts(**overrides), calculated_at_ms=1_000_000)
        assert excinfo.value.code == "ecs_inconsistent_verification"

    verified = compute_ecs(
        _facts(state="verified", has_run_evidence=True), calculated_at_ms=1_000_000
    )
    assert verified.v == 1.0


def test_every_e_and_a_value_and_formula_weighting() -> None:
    for kind, expected in (
        ("artifact_tool_output", 1.0),
        ("tool_output", 0.8),
        ("user_statement", 0.6),
        ("model_reasoning", 0.3),
        ("none", 0.0),
    ):
        result = compute_ecs(_facts(evidence_kind=kind), calculated_at_ms=1_000_000)
        assert result.e == expected

    levels = [
        (TargetApplicability("exact", stack="python", version="3.12"), 1.0),
        (TargetApplicability("same_stack_different_version", stack="python"), 0.7),
        (TargetApplicability("analogous", stack="python"), 0.4),
        (TargetApplicability("unknown"), 0.2),
    ]
    for applicability, expected in levels:
        result = compute_ecs(_facts(applicability=applicability), calculated_at_ms=1_000_000)
        assert result.a == expected

    # V=1.0, E=0.6, A=0.2, R=1.0 -> 100*(0.45+0.15+0.04+0.10) = 74.0
    weighted = compute_ecs(_facts(has_run_evidence=True), calculated_at_ms=1_000_000)
    assert weighted.ecs == 74.0
    assert weighted.r == 1.0


def test_recency_boundaries_future_clamp_and_rounding() -> None:
    created = 1_000_000
    assert compute_ecs(_facts(), calculated_at_ms=created).r == 1.0
    year = compute_ecs(_facts(), calculated_at_ms=created + 365 * DAY_MS)
    assert year.age_days == 365.0
    assert year.r == round(math.exp(-1.0), 6)
    two_years = compute_ecs(_facts(), calculated_at_ms=created + 730 * DAY_MS)
    assert two_years.r == round(math.exp(-2.0), 6)
    future = compute_ecs(
        _facts(created_at_ms=20 * DAY_MS), calculated_at_ms=20 * DAY_MS - 10 * DAY_MS
    )
    assert future.age_days == 0.0
    assert future.r == 1.0
    half_day = compute_ecs(_facts(), calculated_at_ms=created + DAY_MS // 2)
    assert half_day.age_days == 0.5
    assert half_day.r == round(math.exp(-0.5 / 365.0), 6)


def test_applicability_validation_and_context_hash() -> None:
    with pytest.raises(IncidentError):
        TargetApplicability("exact", stack="python")
    with pytest.raises(IncidentError):
        TargetApplicability("same_stack_different_version")
    with pytest.raises(IncidentError):
        TargetApplicability("analogous", stack="bad stack!")
    with pytest.raises(IncidentError):
        TargetApplicability("bogus")  # type: ignore[arg-type]
    exact = TargetApplicability("exact", stack="python", version="3.12")
    assert target_context_hash(exact) == target_context_hash(
        TargetApplicability("exact", stack="python", version="3.12")
    )
    assert target_context_hash(exact) != target_context_hash(TargetApplicability())


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    return database, roots, IncidentStore(database)


def test_hash_alone_does_not_imply_tool_output_evidence(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    record = create_incident(
        roots, store, title="Crash", symptoms="boom", creator="test", actor="test"
    )
    record_incident_verification(
        store,
        record.incident_id,
        method="execution",
        evidence_hash="a" * 64,
        verifier="test",
        actor="test",
    )
    stored = store.get_incident(record.incident_id)
    facts = ecs_facts_for_incident(stored, store.list_verifications(record.incident_id))
    assert facts.evidence_kind == "user_statement"
    result = compute_ecs(facts, calculated_at_ms=stored.created_at_ms)
    assert result.v == 1.0
    assert result.e == 0.6


def test_persisted_scores_idempotency_history_and_restart(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    record = create_incident(
        roots,
        store,
        title="Timeout",
        symptoms=SENTINEL,
        error_text="traceback",
        creator="test",
        actor="test",
    )
    at_ms = record.created_at_ms + 365 * DAY_MS

    first = score_incident(store, record.incident_id, calculated_at_ms=at_ms, actor="test")
    assert first.v == 0.5  # observed only (error text captured, no verification)
    assert first.e == 0.6
    assert first.a == 0.2
    assert first.r == round(math.exp(-1.0), 6)
    assert first.verification_basis == "observed"

    repeat = score_incident(store, record.incident_id, calculated_at_ms=at_ms, actor="test")
    assert repeat.score_id == first.score_id
    assert len(store.list_scores(record.incident_id)) == 1

    record_incident_verification(
        store,
        record.incident_id,
        method="execution",
        evidence_hash="d" * 64,
        verifier="test",
        actor="test",
    )
    second = score_incident(store, record.incident_id, calculated_at_ms=at_ms, actor="test")
    assert second.score_id != first.score_id
    assert second.v == 1.0
    assert second.verification_basis == "run"
    history = store.list_scores(record.incident_id)
    assert len(history) == 2
    assert {item.score_id for item in history} == {first.score_id, second.score_id}
    # Historical row is never overwritten.
    assert next(item for item in history if item.score_id == first.score_id).v == 0.5

    reopened = IncidentStore(database)
    assert [item.score_id for item in reopened.list_scores(record.incident_id)] == [
        item.score_id for item in history
    ]
    with reopened.database.connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
        raw_scores = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT source_facts_json FROM incident_scores")
        )
    assert SENTINEL not in payloads
    assert SENTINEL not in raw_scores


def test_manual_review_only_verified_incident_is_rejected_by_ecs(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    record = create_incident(
        roots, store, title="Crash", symptoms="boom", creator="test", actor="test"
    )
    record_incident_verification(
        store, record.incident_id, method="manual_review", verifier="test", actor="test"
    )
    # The store flips state to verified on any verification; ECS requires a
    # matching run for the verified state, so this record is inconsistent.
    with pytest.raises(IncidentError) as excinfo:
        score_incident(store, record.incident_id, actor="test")
    assert excinfo.value.code == "ecs_inconsistent_verification"
    assert store.list_scores(record.incident_id) == ()


def test_score_audit_atomicity_and_broken_chain(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    record = create_incident(
        roots, store, title="Crash", symptoms="boom", creator="test", actor="test"
    )

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            score_incident(store, record.incident_id, actor="test")
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert store.list_scores(record.incident_id) == ()

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        score_incident(store, record.incident_id, actor="test")
    assert store.list_scores(record.incident_id) == ()


def test_score_triggers_are_append_only(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    record = create_incident(
        roots, store, title="Crash", symptoms="boom", creator="test", actor="test"
    )
    score_incident(store, record.incident_id, actor="test")
    import sqlite3

    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE incident_scores SET ecs = 0")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM incident_scores")
        connection.rollback()


def test_migration_upgrade_from_0015_preserves_incidents(tmp_path: Path) -> None:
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
            command.upgrade(config, "0015_incident_fts")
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
        assert connection.execute("SELECT COUNT(*) FROM incident_scores").fetchone()[0] == 0
        assert connection.execute("SELECT project_id FROM project_roots").fetchone()[0] == "demo"


def test_cli_score_breakdown_is_summary_only(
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
    record = create_incident(
        roots,
        store,
        title=SENTINEL,
        symptoms="boom",
        creator="test",
        actor="test",
    )

    scored = runner.invoke(
        app,
        [
            "knowledge",
            "incident",
            "score",
            record.incident_id,
            "--applicability",
            "exact",
            "--stack",
            "python",
            "--version",
            "3.12",
            "--at-ms",
            str(record.created_at_ms),
        ],
    )
    assert scored.exit_code == 0, scored.output
    assert "ecs=" in scored.output
    assert "v=" in scored.output and "e=" in scored.output
    assert SENTINEL not in scored.output
    assert str(root) not in scored.output

    listed = runner.invoke(app, ["knowledge", "incident", "scores", record.incident_id])
    assert listed.exit_code == 0
    assert "score_id=" in listed.output
    assert SENTINEL not in listed.output

    invalid = runner.invoke(
        app,
        ["knowledge", "incident", "score", record.incident_id, "--applicability", "exact"],
    )
    assert invalid.exit_code == 1
    assert "invalid_applicability" in invalid.output
