# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only task review timeline and conflict presentation (ADR-082)."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from eis.adapters.models.base import CompletionRequest, CompletionResponse
from eis.api import create_app
from eis.cli import app
from eis.config import ConsentRecord, load_settings
from eis.core.consent import ConsentGate
from eis.core.delegation import DelegationFinish, DelegationStart
from eis.core.evidence import LocalEvidenceResolver
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.review_records import ReviewRoleDecision
from eis.core.runtime import SessionTaskRuntime
from eis.core.specialists import parse_delegation_result
from eis.core.synthesis import (
    SynthesisFinish,
    SynthesisStart,
    rebuild_synthesis_aggregate,
)
from eis.core.timeline import TimelineError, build_timeline
from eis.policy import Policy, PolicyEngine
from eis.storage.audit import SqliteAuditSink
from eis.storage.audit_chain import AuditChainStore
from eis.storage.consents import ConsentStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.delegations import SqliteDelegationStore
from eis.storage.plans import PlanStore
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.review_records import SqliteReviewRecordStore
from eis.storage.sessions import SessionTaskStore
from eis.storage.synthesis import SqliteSynthesisStore
from eis.storage.task_links import SqliteTaskLinkStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
PROVIDER = "openai"
MODEL = "test-model"
STATEMENT_MARKER = "TIMELINE-STATEMENT-SENTINEL"
SUMMARY_MARKER = "TIMELINE-SUMMARY-SENTINEL"
SECRET = "timeline-secret-value"
runner = CliRunner()


class _UnusedProvider:
    name = PROVIDER
    model = MODEL

    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        raise AssertionError("timeline must never call a provider")


def _policy() -> Policy:
    return Policy.from_dict(
        {
            "version": "m5-timeline-v1",
            "default": "deny",
            "rules": [
                {
                    "id": "primary-task",
                    "principal": "agent:eis.primary",
                    "action": "task.run",
                    "resource": "project:demo",
                    "effect": "allow",
                }
            ],
        }
    )


@dataclass
class _Fixture:
    database: SqliteDatabase
    tasks: SessionTaskStore
    delegations: SqliteDelegationStore
    syntheses: SqliteSynthesisStore
    links: SqliteTaskLinkStore
    reviews: SqliteReviewRecordStore
    session_id: str
    task_id: str
    counter: int


def _seed_runtime(database: SqliteDatabase, counter: int) -> _Fixture:
    service = PolicyService(PolicyEngine(_policy()), SqlitePolicyDecisionSink(database))
    consent = ConsentStore(database)
    consent.grant(
        ConsentRecord(
            consent_id="cns_timeline",
            provider=PROVIDER,
            data_classes=frozenset({"C0", "C1"}),  # type: ignore[arg-type]
            purpose="timeline tests",
        )
    )
    gateway = ModelGateway(
        _UnusedProvider(), ConsentGate(lookup=consent), SqliteAuditSink(database)
    )
    tasks = SessionTaskStore(database)
    runtime = SessionTaskRuntime(tasks, service, gateway, plans=PlanStore(database))
    session = runtime.create_session(title="Timeline", project_id="demo", actor="test")
    task = runtime.create_task(session.session_id, "timeline-goal", actor="test")
    return _Fixture(
        database=database,
        tasks=tasks,
        delegations=SqliteDelegationStore(database),
        syntheses=SqliteSynthesisStore(database),
        links=SqliteTaskLinkStore(database),
        reviews=SqliteReviewRecordStore(database),
        session_id=session.session_id,
        task_id=task.task_id,
        counter=counter,
    )


def _setup(tmp_path: Path) -> _Fixture:
    return _seed_runtime(SqliteDatabase(tmp_path / "eis.sqlite3"), int(time.time() * 1000))


def _next(fixture: _Fixture) -> int:
    fixture.counter += 10
    return fixture.counter


def _resolver(fixture: _Fixture) -> LocalEvidenceResolver:
    return LocalEvidenceResolver(
        fixture.database,
        session_id=fixture.session_id,
        project_id="demo",
        parent_task_id=fixture.task_id,
    )


def _seed_delegation(
    fixture: _Fixture,
    suffix: str,
    *,
    role: str = "debugging",
    evidence: tuple[str, ...] | None = None,
    statement: str = "A claim",
    hypothesis_statement: str = "Constraint ordering",
    hypothesis: bool = True,
    leave_running: bool = False,
) -> str:
    delegation_id = "dlg_" + suffix * 32
    started = _next(fixture)
    fixture.delegations.record_start(
        DelegationStart(
            delegation_id=delegation_id,
            parent_task_id=fixture.task_id,
            parent_principal="agent:eis.primary",
            role_name=role,
            role_version="1.0.0",
            role_principal=f"agent:eis.{role}",
            effective_capability_hash="a" * 64,
            capability_count=1,
            max_steps=10,
            max_tokens=60_000,
            deadline_seconds=120,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-timeline-v1",
            policy_hash="b" * 64,
            input_sha256="c" * 64,
            input_bytes=10,
            request_hash="d" * 64,
            started_at_ms=started,
        )
    )
    if leave_running:
        return delegation_id
    result = {
        "delegation_id": delegation_id,
        "role": role,
        "status": "completed",
        "summary": f"Summary {SUMMARY_MARKER}",
        "claims": [
            {
                "kind": "fact",
                "statement": statement,
                "evidence_refs": list(evidence or (fixture.task_id,)),
                "confidence": 0.7,
            }
        ],
        "hypotheses": (
            [
                {
                    "rank": 1,
                    "statement": hypothesis_statement,
                    "discriminating_check": f"Check {STATEMENT_MARKER}",
                    "confidence": 0.6,
                    "evidence_refs": [],
                    "uncertainty": "One run.",
                }
            ]
            if hypothesis
            else []
        ),
        "proposed_actions": [],
        "limitations": [],
        "dissent": [
            {
                "statement": "Dependency may be unreachable",
                "evidence_refs": [],
                "confidence": 0.3,
            }
        ],
        "usage": {"steps": 2, "tokens": 100, "tool_calls": 0},
    }
    parsed = parse_delegation_result(result)
    payload = json.dumps(result, sort_keys=True, separators=(",", ":"))
    fixture.delegations.record_terminal(
        DelegationFinish(
            delegation_id=delegation_id,
            status="completed",
            reason_code="completed",
            request_hash="d" * 64,
            response_sha256="e" * 64,
            response_bytes=100,
            result_sha256=hashlib.sha256(payload.encode()).hexdigest(),
            result_payload=payload,
            steps_used=parsed.usage.steps,
            tokens_used=parsed.usage.tokens,
            tool_calls=parsed.usage.tool_calls,
            ended_at_ms=started + 1,
        )
    )
    return delegation_id


def _seed_synthesis(
    fixture: _Fixture,
    suffix: str,
    *,
    input_hash: str | None = None,
    output_sha256: str = "c" * 64,
    leave_running: bool = False,
) -> str:
    synthesis_id = "syn_" + suffix * 32
    started = _next(fixture)
    fixture.syntheses.record_synthesis_start(
        SynthesisStart(
            synthesis_id=synthesis_id,
            parent_task_id=fixture.task_id,
            input_hash=input_hash or ("a" * 64),
            result_count=2,
            claim_count=2,
            hypothesis_count=1,
            evidence_count=1,
            conflict_count=1,
            summary_requested=False,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-timeline-v1",
            policy_hash="b" * 64,
            actor="user",
            started_at_ms=started,
        )
    )
    if leave_running:
        return synthesis_id
    fixture.syntheses.record_synthesis_terminal(
        SynthesisFinish(
            synthesis_id=synthesis_id,
            status="completed",
            reason_code="completed",
            output_sha256=output_sha256,
            ended_at_ms=started + 1,
        )
    )
    return synthesis_id


def _timeline(fixture: _Fixture, *, limit: int = 20, after: str | None = None):
    return build_timeline(
        fixture.task_id,
        tasks=fixture.tasks,
        links=fixture.links,
        delegations=fixture.delegations,
        syntheses=fixture.syntheses,
        reviews=fixture.reviews,
        resolver=_resolver(fixture),
        limit=limit,
        after=after,
    )


def _state(fixture: _Fixture) -> tuple[tuple[int, ...], str | None]:
    with fixture.database.connect() as connection:
        counts = tuple(
            int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            for table in (
                "specialist_delegation_events",
                "specialist_delegation_results",
                "synthesis_events",
                "task_specialist_links",
                "specialist_review_records",
                "audit_events",
            )
        )
        head = connection.execute(
            "SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    return counts, None if head is None else str(head[0])


def test_timeline_ordering_stable_pagination_restart_and_read_only(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    fixture.reviews.record_review(
        fixture.task_id,
        "rev_" + "3" * 32,
        (
            ReviewRoleDecision("debugging", "completed"),
            ReviewRoleDecision("security", "failed", "role_capability_denied"),
        ),
    )
    fixture.counter = int(time.time() * 1000) + 1_000
    first = _seed_delegation(fixture, "1")
    second = _seed_delegation(fixture, "2", role="security")
    synthesis = _seed_synthesis(fixture, "0")
    fixture.links.record_link(fixture.task_id, "delegation", first)
    fixture.links.record_link(fixture.task_id, "delegation", second)
    fixture.links.record_link(fixture.task_id, "synthesis", synthesis)
    before = _state(fixture)
    full = _timeline(fixture, limit=50)
    assert [entry.at_ms for entry in full.entries] == sorted(entry.at_ms for entry in full.entries)
    kinds = [entry.kind for entry in full.entries]
    assert kinds.index("review") < kinds.index("delegation_started")
    assert "synthesis_terminated" in kinds

    collected: list[str] = []
    after: str | None = None
    while True:
        page = _timeline(fixture, limit=2, after=after)
        collected.extend(entry.entry_id for entry in page.entries)
        after = page.next_cursor
        if after is None:
            break
    assert collected == [entry.entry_id for entry in full.entries]
    assert len(collected) == len(set(collected))

    restarted = _timeline(fixture, limit=50)
    assert [entry.entry_id for entry in restarted.entries] == [
        entry.entry_id for entry in full.entries
    ]
    assert _state(fixture) == before
    assert AuditChainStore(fixture.database).status().ok


def test_task_isolation_and_unauthorized_evidence(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    other = fixture.tasks.create_task(
        session_id=fixture.session_id,
        goal="other goal",
        goal_hash=hashlib.sha256(b"other goal").hexdigest(),
        principal="agent:eis.primary",
        policy_version="m5-timeline-v1",
        runtime_version="test",
        actor="test",
    )
    own = _seed_delegation(fixture, "4")
    foreign = "dlg_" + "5" * 32
    fixture.delegations.record_start(
        DelegationStart(
            delegation_id=foreign,
            parent_task_id=other.task_id,
            parent_principal="agent:eis.primary",
            role_name="debugging",
            role_version="1.0.0",
            role_principal="agent:eis.debugging",
            effective_capability_hash="a" * 64,
            capability_count=1,
            max_steps=5,
            max_tokens=1_000,
            deadline_seconds=10,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-timeline-v1",
            policy_hash="b" * 64,
            input_sha256="c" * 64,
            input_bytes=10,
            request_hash="d" * 64,
            started_at_ms=_next(fixture),
        )
    )
    unauthorized = "art_" + "9" * 32
    _seed_delegation(fixture, "6", evidence=(unauthorized,), hypothesis=False)
    page = _timeline(fixture, limit=50)
    rendered = repr(page)
    assert own in rendered
    assert foreign not in rendered
    assert unauthorized not in rendered
    assert any(entry.unauthorized_evidence == 1 for entry in page.entries)
    assert all(unauthorized not in entry.evidence_refs for entry in page.entries)


def test_conflicts_hypotheses_and_dissent_remain_visible(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    _seed_delegation(
        fixture,
        "7",
        statement="Constraint ordering is the cause",
        hypothesis_statement="Constraint ordering",
    )
    _seed_delegation(
        fixture,
        "8",
        role="security",
        statement="A dependency is vulnerable",
        hypothesis_statement="Vulnerable dependency",
    )
    aggregate = rebuild_synthesis_aggregate(
        fixture.delegations, fixture.task_id, resolver=_resolver(fixture)
    )
    synthesis_id = _seed_synthesis(fixture, "9", output_sha256=aggregate.output_sha256)
    page = _timeline(fixture, limit=50)
    entries = [
        entry
        for entry in page.entries
        if entry.kind == "synthesis_terminated" and entry.synthesis_id == synthesis_id
    ]
    assert len(entries) == 1
    entry = entries[0]
    assert entry.aggregate_status == "available"
    assert len(entry.hypotheses) == 2
    assert all(item.discriminating_check for item in entry.hypotheses)
    assert [item.rank for item in entry.hypotheses] == [1, 2]
    assert len(entry.conflicts) == 1
    assert entry.conflicts[0].status == "unresolved"
    assert len(entry.conflicts[0].statements) == 2
    assert len(entry.dissent) == 2
    assert all(item.status == "unresolved" for item in entry.dissent)

    stale_id = _seed_synthesis(fixture, "0", input_hash="f" * 64, output_sha256="c" * 64)
    stale = [
        item
        for item in _timeline(fixture, limit=50).entries
        if item.kind == "synthesis_terminated" and item.synthesis_id == stale_id
    ]
    assert stale and stale[0].aggregate_status == "mismatch"
    assert stale[0].hypotheses == () and stale[0].conflicts == ()


def test_partial_failure_cancellation_interrupted_and_missing_records(
    tmp_path: Path,
) -> None:
    fixture = _setup(tmp_path)
    fixture.reviews.record_review(
        fixture.task_id,
        "rev_" + "a" * 32,
        (
            ReviewRoleDecision("debugging", "completed"),
            ReviewRoleDecision("security", "failed", "role_capability_denied"),
            ReviewRoleDecision("testing", "skipped", "review_budget"),
        ),
    )
    running = _seed_delegation(fixture, "b", leave_running=True)
    running_synthesis = _seed_synthesis(fixture, "f", input_hash="e" * 64, leave_running=True)
    completed = _seed_delegation(fixture, "c")
    with fixture.database.connect() as connection:
        connection.execute("DROP TRIGGER specialist_delegation_results_no_delete")
        connection.execute(
            "DELETE FROM specialist_delegation_results WHERE delegation_id = ?",
            (completed,),
        )
    page = _timeline(fixture, limit=50)
    statuses = {entry.role: entry.status for entry in page.entries if entry.kind == "review"}
    assert statuses == {
        "debugging": "completed",
        "security": "failed",
        "testing": "skipped",
    }
    started = [
        entry
        for entry in page.entries
        if entry.kind == "delegation_started" and entry.delegation_id == running
    ]
    assert started and started[0].status == "interrupted"
    terminated = [
        entry
        for entry in page.entries
        if entry.kind == "delegation_terminated" and entry.delegation_id == completed
    ]
    assert terminated and terminated[0].result_available is False
    synthesis_started = [
        entry
        for entry in page.entries
        if entry.kind == "synthesis_started" and entry.synthesis_id == running_synthesis
    ]
    assert synthesis_started and synthesis_started[0].status == "interrupted"
    assert synthesis_started[0].reason_code == "awaiting_recovery"


def test_invalid_ids_cursors_and_limits(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    for kwargs, code in (
        ({"limit": 0}, "invalid_limit"),
        ({"limit": 51}, "invalid_limit"),
        ({"after": "not-a-cursor"}, "invalid_cursor"),
    ):
        with pytest.raises(TimelineError) as exc:
            _timeline(fixture, **kwargs)
        assert exc.value.code == code
    with pytest.raises(TimelineError) as exc:
        build_timeline(
            "tsk_bad",
            tasks=fixture.tasks,
            links=fixture.links,
            delegations=fixture.delegations,
            syntheses=fixture.syntheses,
            reviews=fixture.reviews,
            resolver=_resolver(fixture),
        )
    assert exc.value.code == "invalid_task"
    with pytest.raises(TimelineError) as exc:
        build_timeline(
            "tsk_" + "0" * 32,
            tasks=fixture.tasks,
            links=fixture.links,
            delegations=fixture.delegations,
            syntheses=fixture.syntheses,
            reviews=fixture.reviews,
            resolver=_resolver(fixture),
        )
    assert exc.value.code == "task_not_found"


def _configure_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)


def test_api_timeline_is_authenticated_strict_and_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _configure_env(tmp_path, monkeypatch)
    database = default_database(load_settings(require_provider=False))
    fixture = _seed_runtime(database, int(time.time() * 1000))
    _seed_delegation(fixture, "d", statement=f"Private {STATEMENT_MARKER}", hypothesis=False)
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    path = f"/api/v1/tasks/{fixture.task_id}/review-timeline"
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get(f"{path}?limit=0", headers=AUTH).status_code == 422
    assert client.get(f"{path}?unknown=1", headers=AUTH).status_code == 422
    assert client.get(f"{path}?cursor=not-a-cursor", headers=AUTH).status_code == 422
    first = client.get(f"{path}?limit=1", headers=AUTH)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["task_id"] == fixture.task_id
    assert len(body["entries"]) == 1
    assert body["next_cursor"]
    cursor = body["next_cursor"]
    tampered = ("B" if cursor[0] != "B" else "C") + cursor[1:]
    assert client.get(f"{path}?cursor={tampered}", headers=AUTH).status_code == 422
    second = client.get(f"{path}?limit=1&cursor={cursor}", headers=AUTH)
    assert second.status_code == 200
    assert second.json()["entries"][0]["entry_id"] != body["entries"][0]["entry_id"]
    other = fixture.tasks.create_task(
        session_id=fixture.session_id,
        goal="other",
        goal_hash=hashlib.sha256(b"other").hexdigest(),
        principal="agent:eis.primary",
        policy_version="m5-timeline-v1",
        runtime_version="test",
        actor="test",
    )
    cross = client.get(
        f"/api/v1/tasks/{other.task_id}/review-timeline?cursor={cursor}", headers=AUTH
    )
    assert cross.status_code == 422
    assert cross.json()["detail"] == "cursor_scope_mismatch"
    whole = client.get(f"{path}?limit=50", headers=AUTH)
    assert whole.status_code == 200
    for marker in (STATEMENT_MARKER, SUMMARY_MARKER, SECRET, str(tmp_path)):
        assert marker not in whole.text
        assert marker not in caplog.text


def test_cli_timeline_default_output_is_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_env(tmp_path, monkeypatch)
    database = default_database(load_settings(require_provider=False))
    fixture = _seed_runtime(database, int(time.time() * 1000))
    _seed_delegation(fixture, "e", statement=f"Private {STATEMENT_MARKER}")
    default = runner.invoke(app, ["task", "timeline", fixture.task_id])
    assert default.exit_code == 0, default.output
    assert "kind=delegation_started" in default.output
    assert STATEMENT_MARKER not in default.output
    details = runner.invoke(app, ["task", "timeline", fixture.task_id, "--show-details"])
    assert details.exit_code == 0, details.output
    assert f"Check {STATEMENT_MARKER}" in details.output
    invalid = runner.invoke(app, ["task", "timeline", "tsk_bad"])
    assert invalid.exit_code == 1
    assert "timeline_error: invalid_task" in invalid.output
