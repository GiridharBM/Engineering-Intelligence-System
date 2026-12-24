# SPDX-License-Identifier: Apache-2.0

"""M8 controlled skill evolution gates, watchdog, rollback and audit (ADR-100/101)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.skill_evolution import (
    MIN_AUTO_EXECUTIONS,
    MIN_SAMPLE_PER_ARM,
    EvolutionClassification,
    EvolutionError,
    EvolutionProposal,
    ExecutionObservation,
    PackageSnapshot,
    PermissionDiff,
    SqliteEvolutionStore,
    assess_watchdog,
    classify_change,
    decide_evolution,
    execute_rollback,
    mutation_check,
    non_inferior,
    static_suite_passes,
    wilson_interval,
)
from eis.core.skill_packages import activate_skill, quarantine_and_validate
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.skills import SkillPackageStore

runner = CliRunner()
PRIVATE = "EVOLUTION-PRIVATE-RATIONALE"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _snapshot(**overrides: object) -> PackageSnapshot:
    entries = {
        "SKILL.md": _digest("base-skill"),
        "eis-manifest.json": _digest("base-manifest"),
        "evaluations/cases.json": _digest("case-v1"),
    }
    manifest: dict[str, object] = {
        "manifest_version": "eis-skill-manifest-v1",
        "name": "root-cause-analysis",
        "version": "1.0.0",
        "capabilities": ["knowledge.read"],
    }
    frontmatter: dict[str, object] = {
        "name": "root-cause-analysis",
        "description": "base description",
        "allowed-tools": ["project.read"],
    }
    if "entries" in overrides:
        entries.update(overrides["entries"])  # type: ignore[arg-type]
    if "remove_entries" in overrides:
        for name in overrides["remove_entries"]:  # type: ignore[union-attr]
            entries.pop(name, None)
    if "manifest" in overrides:
        manifest.update(overrides["manifest"])  # type: ignore[arg-type]
    if "frontmatter" in overrides:
        frontmatter.update(overrides["frontmatter"])  # type: ignore[arg-type]
    return PackageSnapshot(entries, manifest, frontmatter)


def _proposal(
    store: SqliteEvolutionStore,
    classification: str = "E0",
    *,
    permission_diff: dict[str, list[str]] | None = None,
    mutation_passed: bool = True,
) -> EvolutionProposal:
    diff_data = permission_diff or {
        "added_capabilities": [],
        "removed_capabilities": [],
        "added_tools": [],
        "added_files": [],
        "added_scripts": [],
        "changed_security_fields": [],
    }
    return store.record_proposal(
        "root-cause-analysis",
        base_version="1.0.0",
        candidate_hash=_digest("candidate"),
        diff_hash=_digest("diff"),
        classification=classify_change(
            _snapshot(),
            _snapshot(frontmatter={"description": "new description"}),
        )
        if classification == "E0"
        else EvolutionClassification(
            change_class=classification,  # type: ignore[arg-type]
            permission_diff=PermissionDiff(
                added_capabilities=tuple(diff_data["added_capabilities"]),
                removed_capabilities=tuple(diff_data["removed_capabilities"]),
                added_tools=tuple(diff_data["added_tools"]),
                added_files=tuple(diff_data["added_files"]),
                added_scripts=tuple(diff_data["added_scripts"]),
                changed_security_fields=tuple(diff_data["changed_security_fields"]),
            ),
            rationale_code="test",
            watchdog_executions=20,
        ),
        mutation_passed=mutation_passed,
        actor="user",
    )


def test_classification_permission_gates_and_statistics() -> None:
    base = _snapshot()
    editorial = _snapshot(frontmatter={"description": "clearer description"})
    assert classify_change(base, editorial).change_class == "E1"

    expanded = _snapshot(manifest={"capabilities": ["knowledge.read", "project.write"]})
    cls = classify_change(base, expanded)
    assert cls.change_class == "E3" and cls.permission_diff.added_capabilities == ("project.write",)
    decision = decide_evolution(
        cls,
        active_successes=40,
        active_trials=40,
        candidate_successes=40,
        candidate_trials=40,
        active_executions=100,
    )
    assert decision.decision == "blocked" and decision.reason_code == "permission_expansion"
    assert decision.human_approval_required is True

    scripts = _snapshot(
        entries={"scripts/helper.py": _digest("exec")},
        manifest={"entrypoint": "scripts/helper.py"},
    )
    exe_cls = classify_change(base, scripts)
    assert exe_cls.change_class == "E4"
    exe_no_t2 = decide_evolution(
        exe_cls, active_successes=40, active_trials=40, candidate_successes=40, candidate_trials=40
    )
    assert exe_no_t2.decision == "blocked" and exe_no_t2.reason_code == "t2_evaluation_required"
    exe_approved = decide_evolution(
        exe_cls,
        active_successes=40,
        active_trials=40,
        candidate_successes=40,
        candidate_trials=40,
        t2_evaluation_passed=True,
    )
    assert exe_approved.decision == "requires_approval" and exe_approved.t2_required is True

    policy_change = _snapshot(manifest={"policy": "permissive"})
    assert classify_change(base, policy_change).change_class == "E5"

    with pytest.raises(EvolutionError) as exc:
        classify_change(base, _snapshot(remove_entries=["evaluations/cases.json"]))
    assert exc.value.code == "evaluation_modified"
    with pytest.raises(EvolutionError):
        classify_change(base, _snapshot(entries={"evaluations/cases.json": _digest("tampered")}))

    assert mutation_check(editorial, static_suite_passes) is True
    low, high = wilson_interval(30, 30)
    assert 0.8 < low <= high <= 1.0
    assert non_inferior(2, 2, 1.0) == (False, None, None)
    assert non_inferior(30, 30, 1.0)[0] is False  # Wilson lower bound < 0.95
    assert non_inferior(40, 40, 0.9)[0] is True
    e1 = classify_change(base, editorial)
    small = decide_evolution(
        e1,
        active_successes=20,
        active_trials=20,
        candidate_successes=20,
        candidate_trials=20,
        active_executions=MIN_AUTO_EXECUTIONS - 1,
    )
    assert small.decision == "requires_approval" and small.reason_code == "insufficient_samples"
    too_few = decide_evolution(
        e1,
        active_successes=20,
        active_trials=20,
        candidate_successes=20,
        candidate_trials=MIN_SAMPLE_PER_ARM - 1,
        active_executions=50,
    )
    assert too_few.reason_code == "insufficient_samples"
    auto = decide_evolution(
        e1,
        active_successes=38,
        active_trials=40,
        candidate_successes=40,
        candidate_trials=40,
        active_executions=50,
    )
    assert auto.decision == "auto_activate" and auto.wilson_low is not None
    degraded = decide_evolution(
        e1,
        active_successes=40,
        active_trials=40,
        candidate_successes=30,
        candidate_trials=40,
        active_executions=50,
    )
    assert degraded.decision == "requires_approval" and degraded.reason_code == "not_non_inferior"
    assert (
        decide_evolution(
            e1,
            active_successes=1,
            active_trials=1,
            candidate_successes=1,
            candidate_trials=1,
            critical_failures=1,
        ).reason_code
        == "critical_failure"
    )


def test_evolution_store_controls_audit_and_rate_limits(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SqliteEvolutionStore(database)
    proposal = _proposal(store)
    assert store.get_proposal(proposal.proposal_id).candidate_hash == proposal.candidate_hash

    with pytest.raises(EvolutionError) as exc:
        _proposal(store)
    assert exc.value.code == "active_proposal_exists"

    decision = store.record_decision(
        proposal,
        decide_evolution(
            classify_change(_snapshot(), _snapshot(frontmatter={"description": "changed"})),
            active_successes=1,
            active_trials=1,
            candidate_successes=1,
            candidate_trials=1,
            active_executions=0,
        ),
        actor="system",
    )
    assert decision.decision == "requires_approval" and decision.audit_seq > proposal.audit_seq

    store.set_state("frozen", skill_name=proposal.skill_name)
    assert store.is_frozen(proposal.skill_name) is True
    frozen = decide_evolution(
        classify_change(_snapshot(), _snapshot(frontmatter={"description": "changed"})),
        active_successes=40,
        active_trials=40,
        candidate_successes=40,
        candidate_trials=40,
        active_executions=50,
        frozen=store.is_frozen(proposal.skill_name),
    )
    assert frozen.decision == "blocked" and frozen.reason_code == "skill_frozen"
    store.set_state("active", skill_name=proposal.skill_name)
    assert store.is_frozen(proposal.skill_name) is False

    store.set_state("kill_switch_on")
    assert store.kill_switch_active() is True
    with pytest.raises(EvolutionError) as exc:
        _proposal(store)
    assert exc.value.code == "evolution_disabled"
    store.set_state("kill_switch_off")
    assert store.kill_switch_active() is False

    with sqlite3.connect(database.path) as connection:
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        }
        for table in (
            "skill_evolution_proposals",
            "skill_evolution_decisions",
            "skill_evolution_watchdog",
            "skill_evolution_state",
        ):
            assert {f"{table}_no_update", f"{table}_no_delete"} <= triggers
        for table in (
            "skill_evolution_proposals",
            "skill_evolution_decisions",
            "skill_evolution_state",
        ):
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(f"UPDATE {table} SET created_at = 999")
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(f"DELETE FROM {table}")
        events = connection.execute("SELECT payload_json FROM audit_events").fetchall()
    assert PRIVATE not in repr(events)
    assert proposal.candidate_hash in repr(events)


def test_watchdog_rollback_and_previous_version_pointer(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    skills = SkillPackageStore(database)
    evolution = SqliteEvolutionStore(database)
    zip_path = tmp_path / "base.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr(
            "SKILL.md", "---\nname: root-cause-analysis\ndescription: base\n---\nBody\n"
        )
        archive.writestr(
            "eis-manifest.json",
            json.dumps(
                {
                    "manifest_version": "eis-skill-manifest-v1",
                    "name": "root-cause-analysis",
                    "version": "1.0.0",
                    "capabilities": ["knowledge.read"],
                }
            ),
        )
    package, _report = quarantine_and_validate(zip_path, tmp_path / "quarantine", skills)
    activate_skill(skills, package.package_id)
    assert skills.get_active_pointer("root-cause-analysis").package_id == package.package_id

    proposal = _proposal(evolution)
    baseline = [ExecutionObservation(verification_passed=True, duration_ms=100) for _ in range(20)]
    regression = [ExecutionObservation(verification_passed=False, duration_ms=100)]
    result = assess_watchdog(baseline, regression, change_class="E0")
    assert result.outcome == "rolled_back" and result.reason_code == "verification_regression"
    watchdog_id = execute_rollback(
        evolution,
        skills,
        "root-cause-analysis",
        proposal.proposal_id,
        base_package_id=package.package_id,
        result=result,
    )
    assert watchdog_id.startswith("evo_wd_")
    assert skills.get_active_pointer("root-cause-analysis").package_id == package.package_id

    critical = assess_watchdog(
        baseline,
        [ExecutionObservation(verification_passed=True, critical_failure=True)],
        change_class="E0",
    )
    assert critical.reason_code == "critical_failure"
    missing_target = execute_rollback(
        evolution,
        skills,
        "root-cause-analysis",
        proposal.proposal_id,
        base_package_id="pkg_" + "0" * 32,
        result=critical,
    )
    assert missing_target.startswith("evo_wd_")
    assert skills.get_active_pointer("root-cause-analysis") is None

    healthy = assess_watchdog(baseline, baseline, change_class="E0")
    assert healthy.outcome == "healthy"


def test_cli_evolution_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    base = tmp_path / "base"
    candidate = tmp_path / "candidate"
    for directory, desc, caps in (
        (base, "base description", ["knowledge.read"]),
        (candidate, "clearer description", ["knowledge.read", "project.write"]),
    ):
        directory.mkdir()
        (directory / "SKILL.md").write_text(
            f"---\nname: root-cause-analysis\ndescription: {desc}\n"
            "allowed-tools: project.read\n---\nBody\n",
            encoding="utf-8",
        )
        (directory / "eis-manifest.json").write_text(
            json.dumps(
                {
                    "manifest_version": "eis-skill-manifest-v1",
                    "name": "root-cause-analysis",
                    "version": "1.0.0",
                    "capabilities": caps,
                }
            ),
            encoding="utf-8",
        )
        (directory / "evaluations").mkdir()
        (directory / "evaluations" / "cases.json").write_text("{}", encoding="utf-8")

    proposed = runner.invoke(
        app,
        [
            "skill",
            "propose",
            "root-cause-analysis",
            "--base",
            str(base),
            "--candidate",
            str(candidate),
            "--trigger",
            PRIVATE,
        ],
    )
    assert proposed.exit_code == 0 and "class=E3" in proposed.output
    assert PRIVATE not in proposed.output
    proposal_id = proposed.output.split("proposal_id=")[1].split()[0]

    listed = runner.invoke(app, ["skill", "proposals", "root-cause-analysis"])
    assert listed.exit_code == 0 and proposal_id in listed.output

    decided = runner.invoke(
        app,
        [
            "skill",
            "decide",
            proposal_id,
            "--active-successes",
            "40",
            "--active-trials",
            "40",
            "--candidate-successes",
            "40",
            "--candidate-trials",
            "40",
            "--active-executions",
            "100",
        ],
    )
    assert (
        decided.exit_code == 0 and "decision=blocked reason=permission_expansion" in decided.output
    )

    frozen = runner.invoke(app, ["skill", "freeze", "root-cause-analysis"])
    assert frozen.exit_code == 0 and "state=frozen" in frozen.output
    status = runner.invoke(app, ["skill", "evolution-status", "root-cause-analysis"])
    assert status.exit_code == 0 and "frozen=true" in status.output
    unfrozen = runner.invoke(app, ["skill", "freeze", "root-cause-analysis", "--unfreeze"])
    assert unfrozen.exit_code == 0 and "state=active" in unfrozen.output

    switch = runner.invoke(app, ["skill", "kill-switch", "--on"])
    assert switch.exit_code == 0 and "kill_switch_on" in switch.output
    assert runner.invoke(app, ["skill", "kill-switch", "--off"]).exit_code == 0

    watchdog = runner.invoke(
        app,
        [
            "skill",
            "watchdog",
            "root-cause-analysis",
            proposal_id,
            "--baseline-pass",
            "20",
            "--baseline-total",
            "20",
            "--recent-pass",
            "10",
            "--recent-total",
            "20",
        ],
    )
    assert watchdog.exit_code == 0 and "outcome=rolled_back" in watchdog.output


def test_recorded_observations_and_dashboard_data(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from eis.core.skill_evolution import evolution_summary, observations_from_executions

    records = [
        SimpleNamespace(status="completed", reason_code=None, duration_ms=100),
        SimpleNamespace(status="failed", reason_code="critical_failure", duration_ms=120),
        SimpleNamespace(status="failed", reason_code="policy_denied", duration_ms=130),
    ]
    observations = observations_from_executions(records)
    assert (observations[0].verification_passed, observations[1].critical_failure) == (True, True)
    assert observations[2].policy_denied is True
    result = assess_watchdog(observations[:1], observations[1:], change_class="E0")
    assert result.outcome == "rolled_back" and result.reason_code == "critical_failure"

    store = SqliteEvolutionStore(SqliteDatabase(tmp_path / "dash.sqlite3"))
    proposal = _proposal(store)
    store.record_decision(
        proposal,
        decide_evolution(
            classify_change(_snapshot(), _snapshot(frontmatter={"description": "changed"})),
            active_successes=1,
            active_trials=1,
            candidate_successes=1,
            candidate_trials=1,
            active_executions=0,
        ),
    )
    store.set_state("frozen", skill_name=proposal.skill_name)
    summary = evolution_summary(store, proposal.skill_name)
    assert summary["proposals_total"] == 1
    assert summary["frozen"] is True and summary["kill_switch"] is False
    assert "requires_approval:insufficient_samples" in summary["decisions"]  # type: ignore[operator]


def test_cli_watchdog_from_records_and_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    store = SqliteEvolutionStore(default_database(load_settings(require_provider=False)))
    proposal = _proposal(store)
    watched = runner.invoke(
        app,
        ["skill", "watchdog", "root-cause-analysis", proposal.proposal_id, "--from-records"],
    )
    assert watched.exit_code == 0
    assert "outcome=rolled_back" in watched.output
    assert "reason=observation_unavailable" in watched.output

    dashboard = runner.invoke(app, ["skill", "evolution-dashboard", "root-cause-analysis"])
    assert dashboard.exit_code == 0
    payload = json.loads(dashboard.output)
    assert payload["proposals_total"] == 1
    assert "rolled_back:observation_unavailable" in payload["watchdog"]


def test_migration_0040_to_0041_preserves_records(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    database = tmp_path / "upgrade.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0040_accepted_risks")
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO accepted_risks "
                "(id, project_id, item_key, rationale, approver, expires_at, created_at, "
                "policy_decision_id, audit_seq) VALUES "
                "('risk_' || ?, 'demo', 'gitleaks', 'x', 'op', 999999, 1, 'dec', 1)",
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
        assert connection.execute("SELECT item_key FROM accepted_risks").fetchone()[0] == "gitleaks"
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "skill_evolution_proposals",
            "skill_evolution_decisions",
            "skill_evolution_watchdog",
            "skill_evolution_state",
        } <= tables
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "eis/storage/migrations/versions/0041_skill_evolution.py" in verify_wheel
