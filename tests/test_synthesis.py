# SPDX-License-Identifier: Apache-2.0

"""Primary synthesis, evidence aggregation and conflict preservation (ADR-079)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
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
from eis.core.delegation import DelegationFinish, DelegationStart
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.runtime import SessionTaskRuntime
from eis.core.specialists import parse_delegation_result
from eis.core.synthesis import (
    SynthesisError,
    SynthesisStart,
    recover_synthesis,
    synthesize_delegations,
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
STATEMENT_MARKER = "SYNTHESIS-STATEMENT-SENTINEL"
SUMMARY_MARKER = "SYNTHESIS-SUMMARY-SENTINEL"
EVIDENCE_ONE = "art_" + "1" * 32
EVIDENCE_TWO = "run_" + "2" * 32
EVIDENCE_THREE = "inc_" + "3" * 32
runner = CliRunner()


class SynthesisProvider:
    name = PROVIDER

    def __init__(self) -> None:
        self.model = MODEL
        self.calls = 0
        self.requests: list[CompletionRequest] = []
        self.response_text = f"Bounded overview {SUMMARY_MARKER}"
        self.fail_with: Exception | None = None
        self.delay = 0.0

    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        self.calls += 1
        self.requests.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail_with is not None:
            raise self.fail_with
        return CompletionResponse(
            text=self.response_text,
            model=self.model,
            provider=self.name,
            finish_reason="stop",
            usage=TokenUsage(1, 2, 3),
            provider_request_id="req_test",
        )


class RejectingResolver:
    def __init__(self, rejected: str) -> None:
        self.rejected = rejected

    def is_known(self, reference: str) -> bool:
        return reference != self.rejected


def _policy(*, allow_task: bool = True) -> Policy:
    rules: list[dict[str, str]] = [
        {
            "id": "parent-create",
            "principal": "agent:eis.primary",
            "action": "task.run",
            "resource": "project:demo",
            "effect": "allow",
        }
    ]
    if allow_task:
        rules.append(
            {
                "id": "synthesis-run",
                "principal": "agent:eis.primary",
                "action": "task.run",
                "resource": "global",
                "effect": "allow",
            }
        )
    return Policy.from_dict({"version": "m5-synthesis-v1", "default": "deny", "rules": rules})


@dataclass
class _Fixture:
    database: SqliteDatabase
    tasks: SessionTaskStore
    policy: PolicyService
    provider: SynthesisProvider
    gateway: ModelGateway
    delegations: SqliteDelegationStore
    syntheses: SqliteSynthesisStore
    parent_task_id: str
    counter: int


def _setup(tmp_path: Path, *, allow_task: bool = True, grant_consent: bool = True) -> _Fixture:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    engine = PolicyEngine(_policy(allow_task=allow_task))
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    consent = ConsentStore(database)
    if grant_consent:
        consent.grant(
            ConsentRecord(
                consent_id="cns_synthesis",
                provider=PROVIDER,
                data_classes=frozenset({"C0", "C1"}),  # type: ignore[arg-type]
                purpose="m5 synthesis tests",
            )
        )
    provider = SynthesisProvider()
    gateway = ModelGateway(provider, ConsentGate(lookup=consent), SqliteAuditSink(database))
    tasks = SessionTaskStore(database)
    runtime = SessionTaskRuntime(tasks, service, gateway, plans=PlanStore(database))
    session = runtime.create_session(title="Synthesis", project_id="demo", actor="test")
    parent = runtime.create_task(session.session_id, "parent-goal-marker", actor="test")
    return _Fixture(
        database=database,
        tasks=tasks,
        policy=service,
        provider=provider,
        gateway=gateway,
        delegations=SqliteDelegationStore(database),
        syntheses=SqliteSynthesisStore(database),
        parent_task_id=parent.task_id,
        counter=int(time.time() * 1000),
    )


def _next_time(fixture: _Fixture) -> int:
    fixture.counter += 10
    return fixture.counter


def _claim(statement: str, *, kind: str = "fact", evidence: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "kind": kind,
        "statement": statement,
        "evidence_refs": list(evidence),
        "confidence": 0.7,
        "uncertainty": "Not fully reproduced." if kind == "hypothesis" else None,
    }


def _hypothesis(
    rank: int, statement: str, check: str, *, confidence: float, evidence: tuple[str, ...] = ()
) -> dict[str, Any]:
    return {
        "rank": rank,
        "statement": statement,
        "discriminating_check": check,
        "confidence": confidence,
        "evidence_refs": list(evidence),
        "uncertainty": "Requires a fresh run.",
    }


def _result(
    delegation_id: str,
    *,
    role: str = "debugging",
    claims: list[dict[str, Any]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    dissent: list[dict[str, Any]] | None = None,
    status: str = "completed",
) -> dict[str, Any]:
    return {
        "delegation_id": delegation_id,
        "role": role,
        "status": status,
        "summary": "Validated specialist summary.",
        "claims": claims if claims is not None else [],
        "hypotheses": hypotheses if hypotheses is not None else [],
        "proposed_actions": [],
        "limitations": ["Bounded fixture."],
        "dissent": dissent if dissent is not None else [],
        "usage": {"steps": 2, "tokens": 100, "tool_calls": 1},
    }


def _seed_result(
    fixture: _Fixture,
    result: dict[str, Any],
    *,
    record_id: str | None = None,
    payload_json: str | None = None,
) -> str:
    parsed = parse_delegation_result(result)
    payload = payload_json or json.dumps(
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
            "hypotheses": [
                {
                    "rank": item.rank,
                    "statement": item.statement,
                    "discriminating_check": item.discriminating_check,
                    "confidence": item.confidence,
                    "evidence_refs": list(item.evidence_refs),
                    "uncertainty": item.uncertainty,
                }
                for item in parsed.hypotheses
            ],
            "proposed_actions": list(parsed.proposed_actions),
            "limitations": list(parsed.limitations),
            "dissent": [
                {
                    "statement": item.statement,
                    "evidence_refs": list(item.evidence_refs),
                    "confidence": item.confidence,
                }
                for item in parsed.dissent
            ],
            "usage": {
                "steps": parsed.usage.steps,
                "tokens": parsed.usage.tokens,
                "tool_calls": parsed.usage.tool_calls,
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    delegation_id = record_id or parsed.delegation_id
    started = _next_time(fixture)
    fixture.delegations.record_start(
        DelegationStart(
            delegation_id=delegation_id,
            parent_task_id=fixture.parent_task_id,
            parent_principal="agent:eis.primary",
            role_name=parsed.role,
            role_version="1.0.0",
            role_principal=f"agent:eis.{parsed.role}",
            effective_capability_hash="a" * 64,
            capability_count=1,
            max_steps=10,
            max_tokens=60_000,
            deadline_seconds=120,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-synthesis-v1",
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
            steps_used=parsed.usage.steps,
            tokens_used=parsed.usage.tokens,
            tool_calls=parsed.usage.tool_calls,
            ended_at_ms=started + 1,
        )
    )
    return delegation_id


def _new_delegation_id(suffix: str) -> str:
    return "dlg_" + suffix * 32


def _synthesize(fixture: _Fixture, **overrides: Any):
    kwargs: dict[str, Any] = {
        "resolver": None,
        "gateway": fixture.gateway,
        "summarize": False,
    }
    kwargs.update(overrides)
    if kwargs["resolver"] is None:
        kwargs.pop("resolver")
    return asyncio.run(
        synthesize_delegations(
            fixture.syntheses,
            fixture.delegations,
            fixture.tasks,
            fixture.policy,
            fixture.parent_task_id,
            **kwargs,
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


def _synthesis_rows(database: SqliteDatabase) -> int:
    with database.connect() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM synthesis_events").fetchone()[0])


def test_debugging_synthesis_ranks_hypotheses_and_is_idempotent(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    _seed_result(
        fixture,
        _result(
            _new_delegation_id("1"),
            hypotheses=[
                _hypothesis(
                    1, "Constraint ordering", "Drop the constraint and rerun", confidence=0.6
                ),
                _hypothesis(2, "Stale schema cache", "Rerun on a fresh database", confidence=0.3),
            ],
            claims=[_claim(f"Fact {STATEMENT_MARKER}", evidence=(EVIDENCE_ONE,))],
        ),
    )
    _seed_result(
        fixture,
        _result(
            _new_delegation_id("2"),
            hypotheses=[
                _hypothesis(
                    1,
                    "Constraint ordering",
                    "Drop the constraint and rerun",
                    confidence=0.9,
                    evidence=(EVIDENCE_TWO,),
                )
            ],
        ),
    )
    outcome = _synthesize(fixture)
    assert outcome.record.status == "completed"
    assert outcome.record.result_count == 2
    assert outcome.aggregate is not None
    hypotheses = outcome.aggregate.hypotheses
    assert [item.rank for item in hypotheses] == [1, 2]
    assert hypotheses[0].statement == "Constraint ordering"
    assert hypotheses[0].confidence == 0.9
    assert hypotheses[0].sources == ("debugging",)
    assert hypotheses[0].discriminating_check == "Drop the constraint and rerun"
    assert hypotheses[0].uncertainties == ("Requires a fresh run.",)
    assert hypotheses[0].evidence_refs == (EVIDENCE_TWO,)
    assert hypotheses[1].confidence == 0.3

    first_id = outcome.record.synthesis_id
    repeat = _synthesize(fixture)
    assert repeat.record.synthesis_id == first_id
    assert repeat.aggregate is not None
    assert repeat.aggregate.output_sha256 == outcome.aggregate.output_sha256
    audit = _audit_text(fixture.database)
    assert "synthesis_started" in audit and "synthesis_terminated" in audit
    assert STATEMENT_MARKER not in audit
    assert AuditChainStore(fixture.database).status().ok


def test_conflicting_specialists_preserve_dissent_and_provenance(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    _seed_result(
        fixture,
        _result(
            _new_delegation_id("3"),
            claims=[
                _claim("The failure is caused by constraint ordering", evidence=(EVIDENCE_ONE,))
            ],
            hypotheses=[
                _hypothesis(1, "Constraint ordering", "Drop the constraint", confidence=0.6)
            ],
        ),
    )
    _seed_result(
        fixture,
        _result(
            _new_delegation_id("4"),
            role="security",
            claims=[
                _claim("The failure is caused by a vulnerable dependency", evidence=(EVIDENCE_ONE,))
            ],
            dissent=[
                {
                    "statement": "The dependency may be unreachable",
                    "evidence_refs": [EVIDENCE_THREE],
                    "confidence": 0.4,
                }
            ],
        ),
    )
    outcome = _synthesize(fixture)
    assert outcome.aggregate is not None
    assert len(outcome.aggregate.conflicts) == 1
    conflict = outcome.aggregate.conflicts[0]
    assert conflict.evidence_refs == (EVIDENCE_ONE,)
    assert conflict.sources == ("debugging", "security")
    assert conflict.statements == (
        "The failure is caused by a vulnerable dependency",
        "The failure is caused by constraint ordering",
    )
    assert conflict.note == "unresolved_shared_evidence_disagreement"
    assert len(outcome.aggregate.dissent) == 1
    dissent = outcome.aggregate.dissent[0]
    assert dissent.sources == ("security",)
    assert dissent.statements == ("The dependency may be unreachable",)
    # No hypothesis was promoted to a fact and no conflicting claim was dropped.
    assert {item.kind for item in outcome.aggregate.claims} == {"fact"}
    assert all(item.statement for item in outcome.aggregate.claims)
    assert outcome.record.conflict_count == 2


def test_duplicate_evidence_is_merged_deterministically(tmp_path: Path) -> None:
    fixture = _setup(tmp_path)
    for suffix, role in (("5", "debugging"), ("6", "security")):
        _seed_result(
            fixture,
            _result(
                _new_delegation_id(suffix),
                role=role,
                claims=[_claim(f"{role} claim", evidence=(EVIDENCE_ONE, EVIDENCE_TWO))],
            ),
        )
    first = _synthesize(fixture)
    second = _synthesize(fixture)
    assert first.aggregate is not None and second.aggregate is not None
    evidence = {item.reference: item for item in first.aggregate.evidence}
    assert set(evidence) == {EVIDENCE_ONE, EVIDENCE_TWO}
    assert evidence[EVIDENCE_ONE].sources == ("debugging", "security")
    assert len(evidence[EVIDENCE_ONE].delegation_ids) == 2
    assert evidence[EVIDENCE_ONE].delegation_ids == tuple(
        sorted(evidence[EVIDENCE_ONE].delegation_ids)
    )
    assert first.aggregate.output_sha256 == second.aggregate.output_sha256
    assert first.record.synthesis_id == second.record.synthesis_id


def test_unknown_evidence_mismatched_ids_tampered_and_unsupported_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unknown = _setup(tmp_path / "unknown")
    _seed_result(
        unknown,
        _result(
            _new_delegation_id("7"),
            claims=[_claim("Unknown evidence claim", evidence=(EVIDENCE_ONE,))],
        ),
    )
    with pytest.raises(SynthesisError) as exc:
        _synthesize(unknown, resolver=RejectingResolver(EVIDENCE_ONE))
    assert exc.value.code == "unknown_evidence"
    assert _synthesis_rows(unknown.database) == 0
    assert unknown.provider.calls == 0

    mismatched = _setup(tmp_path / "mismatch")
    _seed_result(
        mismatched,
        _result(
            _new_delegation_id("8"),
            claims=[_claim("Mismatch claim", evidence=(EVIDENCE_TWO,))],
        ),
        record_id=_new_delegation_id("9"),
    )
    with pytest.raises(SynthesisError) as exc:
        _synthesize(mismatched)
    assert exc.value.code == "result_association_mismatch"

    tampered = _setup(tmp_path / "tampered")
    tampered_id = _seed_result(
        tampered,
        _result(
            _new_delegation_id("a"),
            claims=[_claim("Tamper claim", evidence=(EVIDENCE_TWO,))],
        ),
    )
    with tampered.database.connect() as connection:
        connection.execute("DROP TRIGGER specialist_delegation_results_no_update")
        connection.execute(
            "UPDATE specialist_delegation_results SET payload_json = '{}' WHERE delegation_id = ?",
            (tampered_id,),
        )
    with pytest.raises(SynthesisError) as exc:
        _synthesize(tampered)
    assert exc.value.code == "result_tampered"
    assert _synthesis_rows(tampered.database) == 0

    unsupported = _setup(tmp_path / "unsupported")
    bad_payload = json.dumps(
        {
            **_result(_new_delegation_id("b"), claims=[_claim("Unsupported fact")]),
            "claims": [
                {
                    "kind": "fact",
                    "statement": "Unsupported fact",
                    "evidence_refs": [],
                    "confidence": 0.9,
                }
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    _seed_result(
        unsupported,
        _result(_new_delegation_id("b")),
        payload_json=bad_payload,
    )
    with pytest.raises(SynthesisError) as exc:
        _synthesize(unsupported)
    assert exc.value.code == "invalid_result"
    assert unsupported.provider.calls == 0


def test_policy_consent_and_budget_denials(tmp_path: Path) -> None:
    denied = _setup(tmp_path / "policy", allow_task=False)
    _seed_result(denied, _result(_new_delegation_id("c")))
    with pytest.raises(SynthesisError) as exc:
        _synthesize(denied)
    assert exc.value.code == "synthesis_denied_policy"
    assert _synthesis_rows(denied.database) == 0
    assert denied.provider.calls == 0

    no_consent = _setup(tmp_path / "consent", grant_consent=False)
    _seed_result(no_consent, _result(_new_delegation_id("d")))
    with pytest.raises(SynthesisError) as exc:
        _synthesize(no_consent, summarize=True)
    assert exc.value.code == "consent_denied"
    assert no_consent.provider.calls == 0
    record = no_consent.syntheses.list_syntheses()[0]
    assert record.status == "failed" and record.reason_code == "consent_denied"

    budget = _setup(tmp_path / "budget")
    _seed_result(budget, _result(_new_delegation_id("e")))
    with pytest.raises(SynthesisError) as exc:
        _synthesize(budget, summary_max_tokens=513)
    assert exc.value.code == "invalid_budget"
    assert _synthesis_rows(budget.database) == 0

    no_gateway = _setup(tmp_path / "gateway")
    _seed_result(no_gateway, _result(_new_delegation_id("f")))
    with pytest.raises(SynthesisError) as exc:
        _synthesize(no_gateway, gateway=None, summarize=True)
    assert exc.value.code == "provider_unavailable"
    assert no_gateway.provider.calls == 0

    ok = _setup(tmp_path / "ok")
    _seed_result(ok, _result(_new_delegation_id("0")))
    outcome = _synthesize(ok, summarize=True, summary_max_tokens=128)
    assert outcome.summary is not None and SUMMARY_MARKER in outcome.summary
    assert ok.provider.calls == 1
    assert outcome.record.summary_sha256 is not None
    assert SUMMARY_MARKER not in _audit_text(ok.database)
    assert len(ok.provider.requests[0].messages) == 2
    assert ok.provider.requests[0].max_tokens == 128
    repeat = _synthesize(ok, summarize=True, summary_max_tokens=128)
    assert repeat.record.synthesis_id == outcome.record.synthesis_id
    assert ok.provider.calls == 1


def test_restart_interrupted_and_repeated_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _setup(tmp_path)
    _seed_result(fixture, _result(_new_delegation_id("1")))
    original = SqliteSynthesisStore.record_synthesis_terminal

    def fail_terminal(self: SqliteSynthesisStore, *args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    monkeypatch.setattr(SqliteSynthesisStore, "record_synthesis_terminal", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        _synthesize(fixture)
    monkeypatch.setattr(SqliteSynthesisStore, "record_synthesis_terminal", original)

    restarted = SqliteSynthesisStore(fixture.database)
    running = restarted.list_syntheses()[0]
    assert running.status == "running"
    with pytest.raises(SynthesisError) as exc:
        _synthesize(fixture)
    assert exc.value.code == "synthesis_unverified"
    recovered = recover_synthesis(restarted, running.synthesis_id)
    assert recovered.status == "synthesis_unverified"
    assert recover_synthesis(restarted, running.synthesis_id) == recovered

    rerun = _synthesize(fixture)
    assert rerun.record.status == "completed"
    assert rerun.record.synthesis_id != running.synthesis_id
    repeated = _synthesize(fixture)
    assert repeated.record.synthesis_id == rerun.record.synthesis_id


def test_audit_failure_rolls_back_synthesis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = _setup(tmp_path / "broken")
    _seed_result(broken, _result(_new_delegation_id("2")))
    with broken.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        _synthesize(broken)
    assert _synthesis_rows(broken.database) == 0
    assert broken.provider.calls == 0

    interrupted = _setup(tmp_path / "interrupted")
    _seed_result(interrupted, _result(_new_delegation_id("3")))
    original = AuditChainStore.append_in

    def fail_terminal(self: AuditChainStore, connection: object, **kwargs: object) -> object:
        if kwargs.get("event_type") == "synthesis_terminated":
            raise AuditIntegrityError("audit unavailable")
        return original(self, connection, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AuditChainStore, "append_in", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        _synthesize(interrupted)
    monkeypatch.setattr(AuditChainStore, "append_in", original)
    record = interrupted.syntheses.list_syntheses()[0]
    assert record.status == "running"
    recovered = recover_synthesis(SqliteSynthesisStore(interrupted.database), record.synthesis_id)
    assert recovered.status == "synthesis_unverified"
    with interrupted.database.connect() as connection:
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute("UPDATE synthesis_events SET status = 'completed'")
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute("DELETE FROM synthesis_events")
        connection.rollback()
    assert AuditChainStore(interrupted.database).status().ok


def test_cli_synthesis_privacy_and_narrow_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _setup(tmp_path)
    _seed_result(
        fixture,
        _result(
            _new_delegation_id("4"),
            claims=[_claim(f"Fact {STATEMENT_MARKER}", evidence=(EVIDENCE_ONE,))],
            hypotheses=[
                _hypothesis(
                    1,
                    f"Hypothesis {STATEMENT_MARKER}",
                    f"Check {STATEMENT_MARKER}",
                    confidence=0.6,
                )
            ],
        ),
    )
    monkeypatch.setattr("eis.cli._synthesis_store", lambda: fixture.syntheses)
    monkeypatch.setattr(
        "eis.cli._synthesis_context",
        lambda policy_file: (
            fixture.syntheses,
            fixture.delegations,
            fixture.tasks,
            fixture.policy,
            fixture.gateway,
        ),
    )
    empty = runner.invoke(app, ["synthesis", "list"])
    assert empty.exit_code == 0 and "syntheses=none" in empty.output
    ran = runner.invoke(app, ["synthesis", "run", fixture.parent_task_id])
    assert ran.exit_code == 0, ran.output
    assert "status=completed" in ran.output
    assert STATEMENT_MARKER not in ran.output
    detailed = runner.invoke(app, ["synthesis", "run", fixture.parent_task_id, "--show-details"])
    assert detailed.exit_code == 0, detailed.output
    assert "hypothesis rank=1 confidence=0.60" in detailed.output
    assert f"Check {STATEMENT_MARKER}" in detailed.output
    synthesis_id = ran.output.split("synthesis_id=")[1].split()[0]
    status = runner.invoke(app, ["synthesis", "status", synthesis_id])
    assert status.exit_code == 0 and synthesis_id in status.output
    assert STATEMENT_MARKER not in status.output
    listed = runner.invoke(app, ["synthesis", "list", "--parent-task", fixture.parent_task_id])
    assert listed.exit_code == 0 and synthesis_id in listed.output

    orphan = fixture.syntheses.record_synthesis_start(
        SynthesisStart(
            synthesis_id="syn_" + "8" * 32,
            parent_task_id=fixture.parent_task_id,
            input_hash="a" * 64,
            result_count=0,
            claim_count=0,
            hypothesis_count=0,
            evidence_count=0,
            conflict_count=0,
            summary_requested=False,
            policy_decision_id="pd_" + "1" * 32,
            policy_version="m5-synthesis-v1",
            policy_hash="b" * 64,
            actor="user",
            started_at_ms=fixture.counter,
        )
    )
    recovered = runner.invoke(app, ["synthesis", "recover", orphan.synthesis_id])
    assert recovered.exit_code == 0
    assert "status=synthesis_unverified" in recovered.output


def test_migration_upgrade_and_wheel_packaging(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    legacy_path = tmp_path / "legacy.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{legacy_path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0026_specialist_delegations")
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with sqlite3.connect(legacy_path) as connection:
        assert (
            connection.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            == "0029_specialist_review_records"
        )
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        assert {"specialist_delegation_results", "synthesis_events"} <= tables
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        }
        assert {
            "specialist_delegation_results_no_update",
            "specialist_delegation_results_no_delete",
            "synthesis_events_no_update",
            "synthesis_events_no_delete",
            "synthesis_events_terminal_requires_start",
        } <= triggers
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "0027_primary_synthesis.py" in verify_wheel
    assert "eis/storage/synthesis.py" in verify_wheel
