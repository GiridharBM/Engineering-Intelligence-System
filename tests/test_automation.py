# SPDX-License-Identifier: Apache-2.0

"""M9 durable automation jobs, schedule evaluation, leases and worker (ADR-102)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.core.automation import (
    AutomationError,
    AutomationOutcome,
    AutomationStore,
    AutomationWorker,
    backoff_ms,
    next_due_ms,
)
from eis.core.policy_service import PolicyService
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink

runner = CliRunner()
PRIVATE = "AUTOMATION-PRIVATE-SENTINEL"
BASE_MS = 1_800_000_000_000  # fixed UTC epoch for deterministic schedules


def _policy(database: SqliteDatabase, *, allow: bool = True, define: bool = True) -> PolicyService:
    policy = Policy.from_dict(
        {
            "version": "m9-automation-v1",
            "default": "deny",
            "rules": [
                {
                    "id": "run",
                    "principal": "agent:eis.primary",
                    "action": "automation.run",
                    "resource": "project:demo",
                    "effect": "allow" if allow else "deny",
                },
                {
                    "id": "define",
                    "principal": "user",
                    "action": "automation.define",
                    "resource": "global",
                    "effect": "allow" if define else "deny",
                },
            ],
        }
    )
    return PolicyService(PolicyEngine(policy), SqlitePolicyDecisionSink(database))


def _store(tmp_path: Path, *, allow: bool = True) -> tuple[AutomationStore, PolicyService]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return AutomationStore(database), _policy(database, allow=allow)


def test_schedule_evaluation_and_backoff() -> None:
    assert next_due_ms("interval", "15", BASE_MS) == BASE_MS + 15 * 60_000
    assert next_due_ms("cron", "*/5 * * * *", BASE_MS) == BASE_MS + 5 * 60_000
    assert next_due_ms("cron", "0 2 * * *", BASE_MS) > BASE_MS
    assert backoff_ms(1) == 60_000 and backoff_ms(2) == 120_000 and backoff_ms(10) == 3_600_000
    for kind, expr in (
        ("interval", "0"),
        ("interval", "1441"),
        ("interval", "abc"),
        ("cron", "* * * *"),
        ("cron", "60 * * * *"),
        ("cron", "* * * * * *"),
        ("unknown", "1"),
    ):
        with pytest.raises(AutomationError) as exc:
            next_due_ms(kind, expr, BASE_MS)
        assert exc.value.code == "invalid_schedule"


def test_worker_daily_scan_restart_duplicate_suppression_and_approval_pause(tmp_path: Path) -> None:
    store, policy = _store(tmp_path)
    calls: list[str] = []

    def executor(job, run) -> AutomationOutcome:
        calls.append(job.name)
        return AutomationOutcome("completed", "scan_ok", "a" * 64)

    job = store.define_job("nightly-scan", "demo", "scan", "interval", "60", now_ms=BASE_MS)
    worker = AutomationWorker(store, worker_id="worker-a", policy=policy, executor=executor)
    assert worker.run_once(now_ms=BASE_MS)["scheduled"] == 1
    assert len(store.list_runs(name="nightly-scan")) == 1
    # Repeated worker ticks do not create duplicate runs for the same slot.
    assert worker.run_once(now_ms=BASE_MS + 1_000)["scheduled"] == 0
    assert len(store.list_runs(name="nightly-scan")) == 1
    # Next interval slot creates exactly one additional run record.
    assert worker.run_once(now_ms=BASE_MS + 60 * 60_000)["scheduled"] == 1
    assert len(store.list_runs(name="nightly-scan")) == 2
    assert calls == ["nightly-scan", "nightly-scan"]

    # Kill worker mid-job: expired lease is recovered and re-claimable.
    run = store.create_run(
        job, f"sched:{job.job_id}:{BASE_MS + 120 * 60_000}", now_ms=BASE_MS + 120 * 60_000
    )
    claimed = store.claim_run(
        run.run_id, "worker-dead", lease_ms=1000, now_ms=BASE_MS + 120 * 60_000
    )
    assert claimed.status == "running" and claimed.lease_owner == "worker-dead"
    assert store.recover_expired_leases(now_ms=BASE_MS + 120 * 60_000 + 2000) == (run.run_id,)
    assert store.latest_run(run.run_id).status == "recovered"
    assert (
        store.claim_run(run.run_id, "worker-b", now_ms=BASE_MS + 120 * 60_000 + 2000).status
        == "running"
    )

    # Consequential write actions pause before any executor runs.
    store.define_job("nightly-write", "demo", "write", "interval", "60", now_ms=BASE_MS)
    counts_before = len(calls)
    write_worker = AutomationWorker(store, policy=policy, executor=executor)
    assert write_worker.run_once(now_ms=BASE_MS + 120 * 60_000)["paused"] == 1
    assert len(calls) == counts_before
    assert any(r.status == "paused_for_approval" for r in store.list_runs(name="nightly-write"))


def test_retry_backoff_dead_letter_policy_and_append_only(tmp_path: Path) -> None:
    store, policy = _store(tmp_path)
    job = store.define_job(
        "flaky", "demo", "verify", "interval", "60", max_attempts=2, now_ms=BASE_MS
    )
    worker = AutomationWorker(
        store, policy=policy, executor=lambda _j, _r: AutomationOutcome("failed", "transient_error")
    )
    assert worker.run_once(now_ms=BASE_MS)["scheduled"] == 1
    run = store.create_run(job, "manual:once", now_ms=BASE_MS)
    claimed = store.claim_run(run.run_id, "worker-a", now_ms=BASE_MS)
    failed = store.finish_run(
        claimed, AutomationOutcome("failed", "transient_error"), now_ms=BASE_MS
    )
    assert failed.status == "failed" and failed.not_before == BASE_MS + backoff_ms(1)
    retried = store.claim_retry(run.run_id, "worker-a", now_ms=BASE_MS + backoff_ms(1))
    assert retried.attempt == 2
    dead = store.finish_run(
        retried, AutomationOutcome("failed", "transient_error"), now_ms=BASE_MS + backoff_ms(1)
    )
    assert dead.status == "dead_letter"

    denied_store, denied_policy = _store(tmp_path / "denied", allow=False)
    assert PRIVATE not in repr(store.list_runs())
    denied_store.define_job("blocked", "demo", "scan", "interval", "60", now_ms=BASE_MS)
    denied_worker = AutomationWorker(
        denied_store, policy=denied_policy, executor=lambda _j, _r: AutomationOutcome("completed")
    )
    assert denied_worker.run_once(now_ms=BASE_MS) == {
        "scheduled": 0,
        "event_runs": 0,
        "retried": 0,
        "paused": 0,
        "dead_letter": 0,
    }
    assert denied_store.list_runs(name="blocked") == ()
    no_policy_worker = AutomationWorker(
        store, executor=lambda _j, _r: AutomationOutcome("completed")
    )
    assert no_policy_worker.run_once(now_ms=BASE_MS + 24 * 60 * 60_000)["scheduled"] == 0

    store.set_enabled("flaky", False)
    assert "flaky" not in [j.name for j in store.active_jobs()]
    store.set_enabled("flaky", True)
    assert "flaky" in [j.name for j in store.active_jobs()]

    with sqlite3.connect(store._database.path) as connection:
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        }
        for table in (
            "automation_jobs",
            "automation_job_state",
            "automation_run_keys",
            "automation_runs",
            "automation_notifications",
        ):
            assert {f"{table}_no_update", f"{table}_no_delete"} <= triggers
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE automation_jobs SET project_id = 'other'")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM automation_runs")
        audit = connection.execute("SELECT payload_json FROM audit_events").fetchall()
        notes = connection.execute("SELECT kind FROM automation_notifications").fetchall()
    assert PRIVATE not in repr(audit)
    assert any(row[0] == "dead_letter" for row in notes)


def test_cli_job_and_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    defined = runner.invoke(
        app,
        ["job", "define", "nightly", "--project", "demo", "--action", "report", "--interval", "60"],
    )
    assert defined.exit_code == 0 and "schedule=interval:60" in defined.output
    listed = runner.invoke(app, ["job", "list"])
    assert listed.exit_code == 0 and "name=nightly" in listed.output
    paused = runner.invoke(app, ["job", "pause", "nightly"])
    assert paused.exit_code == 0 and "state=disabled" in paused.output
    assert runner.invoke(app, ["job", "resume", "nightly"]).exit_code == 0

    no_policy = runner.invoke(app, ["worker"])
    assert no_policy.exit_code == 0 and "scheduled=0" in no_policy.output
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "version": "m9-cli-v1",
                "default": "deny",
                "rules": [
                    {
                        "id": "run",
                        "principal": "agent:eis.primary",
                        "action": "automation.run",
                        "resource": "project:demo",
                        "effect": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    executed = runner.invoke(app, ["worker", "--policy-file", str(policy_path)])
    assert executed.exit_code == 0 and "scheduled=1" in executed.output
    runs = runner.invoke(app, ["job", "runs", "nightly"])
    assert runs.exit_code == 0 and "status=completed" in runs.output
    notifications = runner.invoke(app, ["job", "notifications"])
    assert notifications.exit_code == 0
    continuous = runner.invoke(app, ["worker", "--continuous"])
    assert continuous.exit_code == 1 and "continuous_mode_unsupported" in continuous.output


def test_event_triggers_templates_and_approval_resume(tmp_path: Path) -> None:
    from eis.core.automation import AUTOMATION_TEMPLATES

    store, policy = _store(tmp_path)
    calls: list[str] = []
    worker = AutomationWorker(
        store,
        policy=policy,
        executor=lambda job, _run: (
            calls.append(job.name),
            AutomationOutcome("completed", "ok", "b" * 64),
        )[1],
    )
    spec = AUTOMATION_TEMPLATES["nightly-scan"]
    store.define_job(
        "nightly",
        "demo",
        str(spec["action"]),
        str(spec["schedule_kind"]),
        str(spec["schedule_expr"]),
    )
    first = store.trigger_event("nightly", "commit-abc", now_ms=BASE_MS)
    duplicate = store.trigger_event("nightly", "commit-abc", now_ms=BASE_MS + 10)
    assert duplicate.run_id == first.run_id
    assert worker.run_once(now_ms=BASE_MS)["event_runs"] == 1
    # One run for the event key plus one for the initial scheduled slot.
    assert len(store.list_runs(name="nightly")) == 2
    assert store.latest_run(first.run_id).status == "completed"
    assert calls == ["nightly", "nightly"]

    write_job = store.define_job("deploy", "demo", "write", "interval", "60", now_ms=BASE_MS)
    write_run = store.create_run(write_job, "manual:write", now_ms=BASE_MS)
    claimed = store.claim_run(write_run.run_id, "worker-a", now_ms=BASE_MS)
    paused = store.finish_run(
        claimed, AutomationOutcome("paused_for_approval", "approval_required"), now_ms=BASE_MS
    )
    assert paused.status == "paused_for_approval"
    with pytest.raises(AutomationError) as exc:
        store.resume_paused(paused.run_id, now_ms=BASE_MS + 1)
    assert exc.value.code == "resume_requires_a3_approval"

    report_job = store.define_job("health", "demo", "report", "interval", "60", now_ms=BASE_MS)
    report_run = store.create_run(report_job, "manual:resume", now_ms=BASE_MS)
    claimed_report = store.claim_run(report_run.run_id, "worker-a", now_ms=BASE_MS)
    paused_report = store.finish_run(
        claimed_report,
        AutomationOutcome("paused_for_approval", "approval_required"),
        now_ms=BASE_MS,
    )
    resumed = store.resume_paused(paused_report.run_id, now_ms=BASE_MS + 1)
    assert resumed.status == "queued" and resumed.reason_code == "approved_resume"
    assert worker.run_once(now_ms=BASE_MS + 1)["event_runs"] == 1
    assert store.latest_run(report_run.run_id).status == "completed"


def test_cli_templates_events_and_resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    templates = runner.invoke(app, ["job", "templates"])
    assert templates.exit_code == 0 and "template=nightly-scan" in templates.output
    applied = runner.invoke(app, ["job", "apply", "nightly-scan", "--project", "demo"])
    assert applied.exit_code == 0 and "name=nightly-scan" in applied.output
    triggered = runner.invoke(app, ["job", "trigger", "nightly-scan", "--event", "ev-1"])
    assert triggered.exit_code == 0 and "status=queued" in triggered.output
    run_id = triggered.output.split("run_id=")[1].split()[0]
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "version": "m9-cli-v2",
                "default": "deny",
                "rules": [
                    {
                        "id": "run",
                        "principal": "agent:eis.primary",
                        "action": "automation.run",
                        "resource": "project:demo",
                        "effect": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    worked = runner.invoke(app, ["worker", "--policy-file", str(policy_path)])
    assert worked.exit_code == 0 and "event_runs=1" in worked.output
    runs = runner.invoke(app, ["job", "runs", "nightly-scan"])
    assert runs.exit_code == 0 and run_id in runs.output
    resumed = runner.invoke(app, ["job", "resume-run", run_id])
    assert resumed.exit_code == 1 and "run_not_paused" in resumed.output
    notes = runner.invoke(app, ["job", "notifications"])
    assert notes.exit_code == 0


def test_migration_0041_to_0042_preserves_records(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    database = tmp_path / "upgrade.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0041_skill_evolution")
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO skill_evolution_state "
                "(state_id, skill_name, state, created_at, audit_seq) VALUES "
                "('evo_st_' || ?, 'root-cause-analysis', 'frozen', 1, 1)",
                ("a" * 32,),
            )
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0042_automation_jobs"
        )
        assert (
            connection.execute("SELECT state FROM skill_evolution_state").fetchone()[0] == "frozen"
        )
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {"automation_jobs", "automation_runs", "automation_run_keys"} <= tables
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "eis/storage/migrations/versions/0042_automation_jobs.py" in verify_wheel
