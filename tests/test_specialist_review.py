# SPDX-License-Identifier: Apache-2.0

"""Opt-in specialist review inside the durable task lifecycle (ADR-080)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from eis.adapters.models.base import (
    CompletionRequest,
    CompletionResponse,
    TokenUsage,
)
from eis.cli import app
from eis.config import ConsentRecord
from eis.core.audit_chain import AuditIntegrityError
from eis.core.consent import ConsentGate
from eis.core.delegation import (
    DelegationError,
    DelegationFinish,
    DelegationStart,
    recover_delegation,
)
from eis.core.evidence import local_evidence_factory
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.runtime import SessionTaskRuntime
from eis.core.specialist_review import (
    SpecialistReviewConfig,
    review_task,
    select_review_roles,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.audit import SqliteAuditSink
from eis.storage.audit_chain import AuditChainStore
from eis.storage.consents import ConsentStore
from eis.storage.db import SqliteDatabase
from eis.storage.delegations import SqliteDelegationStore
from eis.storage.plans import PlanStore
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.sessions import SessionTaskStore
from eis.storage.synthesis import SqliteSynthesisStore

PROVIDER = "openai"
MODEL = "test-model"
GOAL = "Debug the failing migration error"
GOAL_MARKER = "GOAL-PRIVATE-SENTINEL"
STATEMENT_MARKER = "REVIEW-STATEMENT-SENTINEL"
UNKNOWN_EVIDENCE = "art_" + "0" * 32
PLAN_RESPONSE = json.dumps(
    {
        "kind": "plan",
        "steps": [{"id": "s1", "tool": "human_review", "arguments": {}, "depends_on": []}],
    },
    sort_keys=True,
    separators=(",", ":"),
)
runner = CliRunner()


class RoutingProvider:
    name = PROVIDER

    def __init__(self) -> None:
        self.model = MODEL
        self.calls = 0
        self.requests: list[CompletionRequest] = []
        self.evidence_override: str | None = None
        self.result_mutator: Any = None

    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        self.calls += 1
        self.requests.append(request)
        system = request.messages[0].content
        if "Specialist role eis.debugging" in system:
            delegation_id = re.search(r"dlg_[0-9a-f]{32}", system)
            assert delegation_id is not None
            evidence = self.evidence_override or delegation_id.group(0)
            result = _delegation_result(delegation_id.group(0), evidence=evidence)
            if self.result_mutator is not None:
                result = self.result_mutator(result)
            text = json.dumps(result)
        else:
            text = PLAN_RESPONSE
        return CompletionResponse(
            text=text,
            model=self.model,
            provider=self.name,
            finish_reason="stop",
            usage=TokenUsage(1, 2, 3),
            provider_request_id="req_test",
        )


def _delegation_result(delegation_id: str, *, evidence: str) -> dict[str, Any]:
    return {
        "delegation_id": delegation_id,
        "role": "debugging",
        "status": "completed",
        "summary": "Constraint ordering is the leading cause.",
        "claims": [
            {
                "kind": "fact",
                "statement": f"Fact {STATEMENT_MARKER}",
                "evidence_refs": [evidence],
                "confidence": 0.8,
            }
        ],
        "hypotheses": [
            {
                "rank": 1,
                "statement": "Constraint ordering",
                "discriminating_check": "Drop the constraint and rerun.",
                "confidence": 0.7,
                "evidence_refs": [evidence],
                "uncertainty": "One reproduction only.",
            },
            {
                "rank": 2,
                "statement": "Stale schema cache",
                "discriminating_check": "Rerun on a fresh database.",
                "confidence": 0.3,
                "evidence_refs": [],
                "uncertainty": "Not reproduced.",
            },
        ],
        "proposed_actions": [],
        "limitations": ["Single platform."],
        "dissent": [
            {
                "statement": "Provider bug remains possible.",
                "evidence_refs": [],
                "confidence": 0.1,
            }
        ],
        "usage": {"steps": 2, "tokens": 100, "tool_calls": 0},
    }


def _policy(
    *,
    allow_role_task: bool = True,
    allow_caller_read: bool = True,
    allow_role_read: bool = True,
) -> Policy:
    rules: list[dict[str, str]] = [
        {
            "id": "primary-task-project",
            "principal": "agent:eis.primary",
            "action": "task.run",
            "resource": "project:demo",
            "effect": "allow",
        },
        {
            "id": "primary-task-global",
            "principal": "agent:eis.primary",
            "action": "task.run",
            "resource": "global",
            "effect": "allow",
        },
    ]
    if allow_caller_read:
        rules.append(
            {
                "id": "caller-read",
                "principal": "agent:eis.primary",
                "action": "project.read",
                "resource": "project:demo",
                "effect": "allow",
            }
        )
    if allow_role_read:
        rules.append(
            {
                "id": "role-read",
                "principal": "agent:eis.debugging",
                "action": "project.read",
                "resource": "project:demo",
                "effect": "allow",
            }
        )
    if allow_role_task:
        rules.append(
            {
                "id": "role-task",
                "principal": "agent:eis.debugging",
                "action": "task.run",
                "resource": "project:demo",
                "effect": "allow",
            }
        )
    return Policy.from_dict({"version": "m5-review-v1", "default": "deny", "rules": rules})


@dataclass
class _Fixture:
    database: SqliteDatabase
    tasks: SessionTaskStore
    policy: PolicyService
    engine: PolicyEngine
    gateway: ModelGateway
    provider: RoutingProvider
    delegations: SqliteDelegationStore
    syntheses: SqliteSynthesisStore
    runtime: SessionTaskRuntime
    config: SpecialistReviewConfig
    session_id: str
    parent_task_id: str


def _setup(tmp_path: Path, *, policy: Policy | None = None) -> _Fixture:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    engine = PolicyEngine(policy or _policy())
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    consent = ConsentStore(database)
    consent.grant(
        ConsentRecord(
            consent_id="cns_review",
            provider=PROVIDER,
            data_classes=frozenset({"C0", "C1"}),  # type: ignore[arg-type]
            purpose="m5 review tests",
        )
    )
    provider = RoutingProvider()
    gateway = ModelGateway(provider, ConsentGate(lookup=consent), SqliteAuditSink(database))
    tasks = SessionTaskStore(database)
    delegations = SqliteDelegationStore(database)
    syntheses = SqliteSynthesisStore(database)
    config = SpecialistReviewConfig(
        delegations=delegations,
        syntheses=syntheses,
        evidence_for_task=local_evidence_factory(database),
    )
    runtime = SessionTaskRuntime(
        tasks,
        service,
        gateway,
        plans=PlanStore(database),
        specialist_review=config,
    )
    session = runtime.create_session(title="Review", project_id="demo", actor="test")
    parent = runtime.create_task(session.session_id, f"{GOAL} {GOAL_MARKER}", actor="test")
    return _Fixture(
        database=database,
        tasks=tasks,
        policy=service,
        engine=engine,
        gateway=gateway,
        provider=provider,
        delegations=delegations,
        syntheses=syntheses,
        runtime=runtime,
        config=config,
        session_id=session.session_id,
        parent_task_id=parent.task_id,
    )


def _review(fixture: _Fixture, *, roles: tuple[str, ...] | None = None):
    return asyncio.run(
        review_task(
            fixture.config,
            tasks=fixture.tasks,
            policy=fixture.policy,
            engine=fixture.engine,
            gateway=fixture.gateway,
            parent_task_id=fixture.parent_task_id,
            goal=GOAL,
            session_id=fixture.session_id,
            project_id="demo",
            roles=roles,
        )
    )


def _audit_text(database: SqliteDatabase) -> str:
    with database.connect() as connection:
        return "\n".join(
            str(row[0])
            for row in connection.execute(
                "SELECT event_type || ' ' || payload_json FROM audit_events ORDER BY seq"
            )
        )


def test_debugging_task_delegates_validates_evidence_and_synthesizes(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    assert select_review_roles(GOAL) == ("debugging",)
    assert select_review_roles("Write a summary of the docs") == ()
    outcome = asyncio.run(fixture.runtime.run_plan(fixture.parent_task_id, delegate=True))
    assert outcome.task.state == "blocked"
    assert outcome.specialist_error is None
    review = outcome.specialist_review
    assert review is not None and review.roles == ("debugging",)
    assert review.synthesis is not None
    aggregate = review.synthesis.aggregate
    assert aggregate is not None
    assert [item.rank for item in aggregate.hypotheses] == [1, 2]
    assert aggregate.hypotheses[0].discriminating_check == "Drop the constraint and rerun."
    assert aggregate.hypotheses[0].uncertainties == ("One reproduction only.",)
    assert len(aggregate.evidence) == 1
    assert aggregate.evidence[0].sources == ("debugging",)
    assert len(aggregate.dissent) == 1
    assert fixture.provider.calls == 2
    assert len(fixture.delegations.list_delegations()) == 1
    assert len(fixture.syntheses.list_syntheses()) == 1
    audit = _audit_text(fixture.database)
    for marker in (GOAL_MARKER, STATEMENT_MARKER):
        assert marker not in audit
    assert "specialist_delegation_started" in audit
    assert "synthesis_started" in audit
    assert AuditChainStore(fixture.database).status().ok


def test_disabled_delegation_preserves_existing_task_behavior(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    outcome = asyncio.run(fixture.runtime.run_plan(fixture.parent_task_id))
    assert outcome.task.state == "blocked"
    assert outcome.task.stop_reason == "human_review_required"
    assert outcome.specialist_review is None
    assert outcome.specialist_error is None
    assert fixture.provider.calls == 1
    assert fixture.delegations.list_delegations() == ()
    assert fixture.syntheses.list_syntheses() == ()


def test_unknown_evidence_and_permission_denial_fail_closed(tmp_path: Path) -> None:
    unknown = _setup(tmp_path / "unknown")
    unknown.provider.evidence_override = UNKNOWN_EVIDENCE
    outcome = asyncio.run(unknown.runtime.run_plan(unknown.parent_task_id, delegate=True))
    assert outcome.task.state == "blocked"
    assert outcome.specialist_error == "unknown_evidence"
    assert outcome.specialist_review is None
    assert unknown.syntheses.list_syntheses() == ()
    assert len(unknown.delegations.list_delegations()) == 1

    denied = _setup(tmp_path / "denied", policy=_policy(allow_role_read=False))
    outcome = asyncio.run(denied.runtime.run_plan(denied.parent_task_id, delegate=True))
    assert outcome.task.state == "blocked"
    assert outcome.specialist_error == "role_capability_denied"
    assert denied.delegations.list_delegations() == ()
    assert denied.provider.calls == 1

    over_budget = _setup(tmp_path / "budget")
    over_budget.provider.result_mutator = lambda result: {
        **result,
        "usage": {"steps": 2, "tokens": 60_001, "tool_calls": 0},
    }
    outcome = asyncio.run(over_budget.runtime.run_plan(over_budget.parent_task_id, delegate=True))
    assert outcome.task.state == "blocked"
    assert outcome.specialist_error == "budget_exceeded"
    record = over_budget.delegations.list_delegations()[0]
    assert record.status == "failed" and record.reason_code == "budget_exceeded"


def test_depth_violation_denied(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    runtime = fixture.runtime
    specialist_task = runtime.create_task(
        fixture.session_id,
        GOAL,
        principal="agent:eis.debugging",
        actor="test",
    )
    outcome = asyncio.run(runtime.run_plan(specialist_task.task_id, delegate=True))
    assert outcome.task.state == "blocked"
    assert outcome.specialist_error == "depth_exceeded"
    assert fixture.delegations.list_delegations() == ()


def test_conflicting_results_remain_visible(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    _seed_delegation(
        fixture,
        "1",
        role="debugging",
        statement="The failure is caused by constraint ordering",
        evidence="dlg_" + "1" * 32,
    )
    _seed_delegation(
        fixture,
        "2",
        role="security",
        statement="The failure is caused by a vulnerable dependency",
        evidence="dlg_" + "1" * 32,
    )
    review = _review(fixture, roles=("debugging", "security"))
    assert review.synthesis is not None and review.synthesis.aggregate is not None
    aggregate = review.synthesis.aggregate
    assert len(aggregate.conflicts) == 1
    assert aggregate.conflicts[0].sources == ("debugging", "security")
    assert len(aggregate.conflicts[0].statements) == 2
    assert fixture.provider.calls == 0


def _seed_delegation(
    fixture: _Fixture, suffix: str, *, role: str, statement: str, evidence: str
) -> str:
    from eis.core.specialists import parse_delegation_result

    delegation_id = "dlg_" + suffix * 32
    result = {
        "delegation_id": delegation_id,
        "role": role,
        "status": "completed",
        "summary": "Seeded result.",
        "claims": [
            {
                "kind": "fact",
                "statement": statement,
                "evidence_refs": [evidence],
                "confidence": 0.6,
            }
        ],
        "hypotheses": [],
        "proposed_actions": [],
        "limitations": [],
        "dissent": [],
        "usage": {"steps": 1, "tokens": 10, "tool_calls": 0},
    }
    parsed = parse_delegation_result(result)
    payload = json.dumps(
        {
            "delegation_id": parsed.delegation_id,
            "role": parsed.role,
            "status": parsed.status,
            "summary": parsed.summary,
            "claims": [
                {
                    "kind": item.kind,
                    "statement": item.statement,
                    "evidence_refs": list(item.evidence_refs),
                    "confidence": item.confidence,
                    "uncertainty": item.uncertainty,
                }
                for item in parsed.claims
            ],
            "hypotheses": [],
            "proposed_actions": [],
            "limitations": [],
            "dissent": [],
            "usage": {"steps": 1, "tokens": 10, "tool_calls": 0},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    started = int(time.time() * 1000)
    fixture.delegations.record_start(
        DelegationStart(
            delegation_id=delegation_id,
            parent_task_id=fixture.parent_task_id,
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
            policy_version="m5-review-v1",
            policy_hash="b" * 64,
            input_sha256="c" * 64,
            input_bytes=10,
            request_hash="d" * 64,
            started_at_ms=started,
        )
    )
    fixture.delegations.record_terminal(
        DelegationFinish(
            delegation_id=delegation_id,
            status="completed",
            reason_code="completed",
            request_hash="d" * 64,
            response_sha256="e" * 64,
            response_bytes=100,
            result_sha256=digest,
            result_payload=payload,
            steps_used=1,
            tokens_used=10,
            tool_calls=0,
            ended_at_ms=started + 1,
        )
    )
    return delegation_id


def test_restart_orphan_and_audit_failure_do_not_duplicate(tmp_path: Path) -> None:
    fixture = _setup(tmp_path / "restart")
    first = _review(fixture)
    calls = fixture.provider.calls
    restarted_delegations = SqliteDelegationStore(fixture.database)
    restarted_syntheses = SqliteSynthesisStore(fixture.database)
    restarted = SpecialistReviewConfig(
        delegations=restarted_delegations,
        syntheses=restarted_syntheses,
        evidence_for_task=local_evidence_factory(fixture.database),
    )
    repeat = asyncio.run(
        review_task(
            restarted,
            tasks=fixture.tasks,
            policy=fixture.policy,
            engine=fixture.engine,
            gateway=fixture.gateway,
            parent_task_id=fixture.parent_task_id,
            goal=GOAL,
            session_id=fixture.session_id,
            project_id="demo",
        )
    )
    assert repeat.synthesis is not None
    assert repeat.synthesis.record.synthesis_id == first.synthesis.record.synthesis_id  # type: ignore[union-attr]
    assert fixture.provider.calls == calls

    orphan = _setup(tmp_path / "orphan")
    orphan.delegations.record_start(
        DelegationStart(
            delegation_id="dlg_" + "7" * 32,
            parent_task_id=orphan.parent_task_id,
            parent_principal="agent:eis.primary",
            role_name="security",
            role_version="1.0.0",
            role_principal="agent:eis.security",
            effective_capability_hash="a" * 64,
            capability_count=1,
            max_steps=5,
            max_tokens=1_000,
            deadline_seconds=10,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-review-v1",
            policy_hash="b" * 64,
            input_sha256="c" * 64,
            input_bytes=10,
            request_hash="d" * 64,
            started_at_ms=int(time.time() * 1000) - 1_000,
        )
    )
    with pytest.raises(DelegationError) as exc:
        _review(orphan)
    assert exc.value.code == "delegation_unverified"
    assert orphan.provider.calls == 0
    recovered = recover_delegation(orphan.delegations, "dlg_" + "7" * 32)
    assert recovered.status == "delegation_unverified"

    broken = _setup(tmp_path / "broken")
    with broken.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        asyncio.run(broken.runtime.run_plan(broken.parent_task_id, delegate=True))
    assert broken.delegations.list_delegations() == ()
    assert broken.provider.calls == 0


def test_cli_ask_delegate_and_task_status_are_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _setup(tmp_path)
    monkeypatch.setattr(
        "eis.cli._session_runtime",
        lambda policy_file=None, fake_provider=False: fixture.runtime,
    )
    monkeypatch.setattr("eis.cli._session_store", lambda: fixture.tasks)
    monkeypatch.setattr("eis.cli._delegation_store", lambda: fixture.delegations)
    monkeypatch.setattr("eis.cli._synthesis_store", lambda: fixture.syntheses)
    result = runner.invoke(
        app, ["ask", f"{GOAL} {GOAL_MARKER}", "--project-id", "demo", "--delegate"]
    )
    assert result.exit_code == 0, result.output
    assert "specialist_review roles=debugging" in result.output
    assert "status=completed" in result.output
    for marker in (GOAL_MARKER, STATEMENT_MARKER):
        assert marker not in result.output
    task_id = re.search(r"task_id=(tsk_[0-9a-f]{32})", result.output)
    assert task_id is not None
    status = runner.invoke(app, ["task", "status", task_id.group(1)])
    assert status.exit_code == 0, status.output
    assert "delegations=1" in status.output
    assert "status=completed" in status.output
    assert STATEMENT_MARKER not in status.output
