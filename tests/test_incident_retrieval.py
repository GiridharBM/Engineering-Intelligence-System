# SPDX-License-Identifier: Apache-2.0

"""M3 retrieval: RRF fusion, ECS rerank, applicability filter, read-only privacy."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.ecs import TargetApplicability, score_incident
from eis.core.incidents import (
    IncidentError,
    create_incident,
    record_incident_verification,
)
from eis.core.project_scans import create_project_scan_snapshot, derive_project_profile
from eis.core.retrieval import (
    RRF_K,
    RetrievalTarget,
    derive_target_from_profile,
    retrieve_incidents,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    other = tmp_path / "other"
    other.mkdir()
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    roots.register("other", other, actor="test")
    return database, roots, IncidentStore(database)


def _add(roots: ProjectRootStore, store: IncidentStore, **kwargs: object) -> object:
    kwargs.setdefault("creator", "test")
    kwargs.setdefault("actor", "test")
    return create_incident(roots, store, **kwargs)  # type: ignore[arg-type]


def _corpus(roots: ProjectRootStore, store: IncidentStore) -> dict[str, object]:
    a = _add(
        roots,
        store,
        title="sqlite foreign key constraint failed",
        symptoms="migration fails foreign key",
        error_text="foreign key constraint failed",
        error_code="E_FK",
        project_id="demo",
    )
    _add(
        roots,
        store,
        title="timeout waiting for database lock",
        symptoms="database locked timeout",
        project_id="demo",
    )
    _add(
        roots,
        store,
        title="cache stampede thundering herd",
        symptoms="cache warming burst",
        project_id="demo",
    )
    d = _add(
        roots,
        store,
        title="sqlite foreign key constraint on delete",
        symptoms="foreign key delete fails",
        project_id="other",
    )
    e = _add(
        roots,
        store,
        title="foreign key repair runbook",
        symptoms="foreign key repair steps",
        error_text="foreign key",
        project_id="demo",
    )
    record_incident_verification(
        store,
        e.incident_id,  # type: ignore[attr-defined]
        method="execution",
        evidence_hash="e" * 64,
        verifier="test",
        actor="test",
    )
    for index in range(7):
        _add(
            roots,
            store,
            title=f"unrelated topic {index}",
            symptoms=f"nothing relevant {index}",
            project_id="demo",
        )
    return {"a": a, "d": d, "e": e}


def test_recall_at_5_and_rrf_math(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    corpus = _corpus(roots, store)
    relevant = {
        corpus["a"].incident_id,  # type: ignore[attr-defined]
        corpus["d"].incident_id,  # type: ignore[attr-defined]
        corpus["e"].incident_id,  # type: ignore[attr-defined]
    }

    result = retrieve_incidents(store, "foreign key", top_k=5)

    top5 = [hit.incident_id for hit in result.hits[:5]]
    recall_at_5 = len(relevant.intersection(top5)) / len(relevant)
    assert recall_at_5 == 1.0
    assert set(top5[:3]) == relevant
    for hit in result.hits:
        expected_rrf = round(sum(1.0 / (RRF_K + rank) for _source, rank in hit.sources), 6)
        assert hit.rrf_score == expected_rrf
        assert hit.ecs is not None
        assert 0.0 <= hit.ecs.ecs <= 100.0


def test_dedup_merges_sources_and_signature_source(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    corpus = _corpus(roots, store)
    a = corpus["a"]

    by_signature = retrieve_incidents(
        store,
        "nomatchterm",
        signature_hash=a.signature_hash,  # type: ignore[attr-defined]
    )
    ids = [hit.incident_id for hit in by_signature.hits]
    assert ids.count(a.incident_id) == 1  # type: ignore[attr-defined]
    hit_a = next(hit for hit in by_signature.hits if hit.incident_id == a.incident_id)  # type: ignore[attr-defined]
    assert ("signature", 1) in hit_a.sources

    by_code = retrieve_incidents(store, "nomatchterm", error_code="E_FK")
    assert any(hit.incident_id == a.incident_id for hit in by_code.hits)  # type: ignore[attr-defined]

    regular = retrieve_incidents(store, "foreign key")
    hit_a2 = next(hit for hit in regular.hits if hit.incident_id == a.incident_id)  # type: ignore[attr-defined]
    assert {name for name, _rank in hit_a2.sources} >= {"fts", "structured"}


def test_deterministic_ties_limits_and_empty_results(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    _add(roots, store, title="identical failure", symptoms="identical text")
    _add(roots, store, title="identical failure", symptoms="identical text")

    first = retrieve_incidents(store, "identical", top_k=10)
    second = retrieve_incidents(store, "identical", top_k=10)
    assert [h.incident_id for h in first.hits] == [h.incident_id for h in second.hits]
    assert len(retrieve_incidents(store, "identical", top_k=1).hits) == 1

    empty_db, empty_roots, empty_store = _fixture(tmp_path / "empty")
    del empty_roots
    assert retrieve_incidents(empty_store, "anything").hits == ()

    with pytest.raises(IncidentError):
        retrieve_incidents(store, "identical", top_k=51)
    with pytest.raises(IncidentError):
        retrieve_incidents(store, "identical", pool_size=201)
    with pytest.raises(IncidentError) as excinfo:
        retrieve_incidents(store, 'bad "query')
    assert excinfo.value.code == "invalid_search_query"


def test_project_scope_never_leaks(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    corpus = _corpus(roots, store)
    scoped = retrieve_incidents(store, "foreign key", scope_project_id="demo")
    assert all(hit.project_id == "demo" for hit in scoped.hits)
    assert corpus["d"].incident_id not in {hit.incident_id for hit in scoped.hits}  # type: ignore[attr-defined]
    # Unscoped is the documented local cross-project mode.
    unscoped = retrieve_incident_ids(store, "foreign key")
    assert corpus["d"].incident_id in unscoped  # type: ignore[attr-defined]


def retrieve_incident_ids(store: IncidentStore, query: str) -> set[str]:
    return {hit.incident_id for hit in retrieve_incidents(store, query).hits}


def test_applicability_filter_counts_excluded(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    corpus = _corpus(roots, store)
    a = corpus["a"]
    d = corpus["d"]
    exact = TargetApplicability("exact", stack="python", version="3.12")
    score_incident(store, a.incident_id, applicability=exact, actor="test")  # type: ignore[attr-defined]
    same_stack = TargetApplicability("same_stack_different_version", stack="python")
    score_incident(store, d.incident_id, applicability=same_stack, actor="test")  # type: ignore[attr-defined]

    target = RetrievalTarget(ecs=exact, source="explicit")
    filtered = retrieve_incidents(store, "foreign key", target=target)
    assert [hit.incident_id for hit in filtered.hits] == [a.incident_id]  # type: ignore[attr-defined]
    assert filtered.excluded_counts.get("applicability_unknown", 0) >= 1

    stack_target = RetrievalTarget(ecs=same_stack, source="explicit")
    both = retrieve_incidents(store, "foreign key", target=stack_target)
    # d was scored for same_stack context; a (for exact context) is excluded.
    assert d.incident_id in {hit.incident_id for hit in both.hits}  # type: ignore[attr-defined]
    assert a.incident_id not in {hit.incident_id for hit in both.hits}  # type: ignore[attr-defined]

    strict = retrieve_incidents(store, "foreign key", target=stack_target, require_exact=True)
    assert strict.hits == ()
    assert strict.excluded_counts.get("applicability_mismatch", 0) >= 1


def test_ecs_matched_computed_and_fallback_sources(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    corpus = _corpus(roots, store)
    a = corpus["a"]
    exact = TargetApplicability("exact", stack="python", version="3.12")
    score_incident(store, a.incident_id, applicability=exact, actor="test")  # type: ignore[attr-defined]

    matched = retrieve_incidents(
        store, "foreign key", target=RetrievalTarget(ecs=exact, source="explicit")
    )
    hit_a = matched.hits[0]
    assert hit_a.ecs.source == "matched"
    assert hit_a.ecs.a == 1.0

    computed = retrieve_incidents(store, "foreign key")
    hit_a2 = next(hit for hit in computed.hits if hit.incident_id == a.incident_id)  # type: ignore[attr-defined]
    assert hit_a2.ecs.source == "computed"
    assert hit_a2.ecs.a == 0.2

    manual = _add(roots, store, title="manual only failure", symptoms="manual text")
    record_incident_verification(
        store,
        manual.incident_id,
        method="manual_review",
        verifier="test",
        actor="test",  # type: ignore[attr-defined]
    )
    fallback = retrieve_incidents(store, "manual")
    hit_manual = next(
        hit
        for hit in fallback.hits
        if hit.incident_id == manual.incident_id  # type: ignore[attr-defined]
    )
    assert hit_manual.ecs.source == "fallback"
    assert hit_manual.ecs.basis == "manual"


def test_derive_target_from_profile_fields(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    root = tmp_path / "project"
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    scans = ProjectScanStore(_database)
    create_project_scan_snapshot(roots, scans, "demo", actor="test")
    profile = derive_project_profile(scans, "demo", actor="test")
    crafted = replace(
        profile,
        profile={
            "languages": [{"name": "Python"}],
            "frameworks": [{"name": "Django"}],
            "dependencies": [{"name": "django", "version": "4.2.0"}],
        },
    )
    target = derive_target_from_profile(crafted)
    assert target.source == "profile"
    assert target.ecs.stack == "Python"
    assert target.framework == "Django"
    assert target.framework_major == 4


def test_retrieval_causes_no_writes(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    _corpus(roots, store)

    def counts() -> dict[str, int]:
        with database.connect() as connection:
            return {
                table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in ("incidents", "incident_scores", "audit_events")
            }

    before = counts()
    retrieve_incidents(store, "foreign key")
    retrieve_incidents(store, "foreign key", scope_project_id="demo")
    assert counts() == before


def test_cli_retrieve_metadata_only_and_profile_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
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

    found = runner.invoke(app, ["knowledge", "retrieve", "timeout"])
    assert found.exit_code == 0, found.output
    assert "ecs=" in found.output and "sources=" in found.output
    assert SENTINEL not in found.output
    assert "failed with" not in found.output
    assert str(root) not in found.output

    unavailable = runner.invoke(
        app, ["knowledge", "retrieve", "timeout", "--target-project", "demo"]
    )
    assert unavailable.exit_code == 0, unavailable.output
    assert "target_source=profile_unavailable" in unavailable.output

    invalid = runner.invoke(app, ["knowledge", "retrieve", f'{SENTINEL}"'])
    assert invalid.exit_code == 1
    assert SENTINEL not in invalid.output

    with database.connect() as connection:
        events_after = connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
    assert events_after == events_before
    assert SENTINEL not in payloads
