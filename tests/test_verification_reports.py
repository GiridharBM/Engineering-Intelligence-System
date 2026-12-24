# SPDX-License-Identifier: Apache-2.0

"""Evidence-linked security/readiness reports, accepted risks and export preview (ADR-098/099)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.policy_service import PolicyService
from eis.core.verification_reports import (
    READINESS_ITEMS,
    AcceptedRiskStore,
    ReportError,
    build_report,
    export_preview,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

runner = CliRunner()
PRIVATE = "REPORT-PRIVATE-RATIONALE-SENTINEL"


def _insert_run(
    database: SqliteDatabase,
    scanner: str,
    *,
    status: str = "completed",
    reason: str = "tests_passed",
    finding_severity: str | None = None,
    started_at: int = 1000,
) -> str:
    run_id = "vrun_" + hashlib_hex(scanner)
    with database.session(immediate=True) as connection:
        connection.execute(
            """
            INSERT INTO verification_runs
            (id, project_id, scanner_id, scanner_sha256, profile_id, principal,
             policy_decision_id, policy_version, policy_hash, max_output_bytes,
             timeout_seconds, started_at)
            VALUES (?, 'demo', ?, ?, ?, 'agent:eis.primary', 'dec', 'v1', ?, 1024, 60, ?)
            """,
            (run_id, scanner, "a" * 64, scanner, "b" * 64, started_at),
        )
        if status != "running":
            connection.execute(
                """
                INSERT INTO verification_run_outcomes
                (run_id, status, reason_code, coverage_json, output_sha256, output_bytes,
                 finding_count, ended_at, duration_ms)
                VALUES (?, ?, ?, ?, ?, 12, ?, 1001, 1)
                """,
                (
                    run_id,
                    status,
                    reason,
                    json.dumps(
                        {
                            "limitations": [],
                            "scanned_files": 0,
                            "skipped_files": 0,
                            "truncated": False,
                        }
                    ),
                    "c" * 64,
                    1 if finding_severity else 0,
                ),
            )
        if finding_severity:
            connection.execute(
                """
                INSERT INTO verification_findings
                (run_id, fingerprint, scanner, rule_id, severity, category, file_path,
                 line, title, evidence_ref)
                VALUES (?, ?, ?, 'safe.rule', ?, 'secret', 'src/a.py', 1, 'safe title', 'ref')
                """,
                (run_id, "d" * 64, scanner, finding_severity),
            )
    return run_id


def hashlib_hex(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode()).hexdigest()[:32]


def _fixture(tmp_path: Path, *, allow_risk: bool = True) -> tuple[SqliteDatabase, PolicyService]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    policy = Policy.from_dict(
        {
            "version": "m7-report-v1",
            "default": "deny",
            "rules": [
                {
                    "id": "risk",
                    "principal": "user",
                    "action": "project.risk_accept",
                    "resource": "project:demo",
                    "effect": "allow" if allow_risk else "deny",
                }
            ],
        }
    )
    service = PolicyService(PolicyEngine(policy), SqlitePolicyDecisionSink(database))
    return database, service


def test_report_states_evidence_and_export_preview(tmp_path: Path) -> None:
    database, _policy = _fixture(tmp_path)
    store = SqliteVerificationStore(database)
    risks = AcceptedRiskStore(database)
    now = int(time.time() * 1000)

    empty = build_report(store, risks, "demo", assessed_commit="abc1234", now_ms=now)
    assert empty.commit_disclosed is True and empty.assessed_commit == "abc1234"
    assert all(item.state == "not_assessed" for item in empty.items)
    assert len(empty.untested) == len(READINESS_ITEMS)
    assert "partial_coverage" in empty.limitations

    _insert_run(database, "gitleaks", finding_severity="high")
    _insert_run(database, "pytest", status="failed", reason="tests_failed", started_at=1001)
    _insert_run(database, "semgrep", status="running", reason=None, started_at=1002)
    accepted = risks.accept(
        "demo",
        "pytest",
        rationale=PRIVATE,
        approver="operator",
        expires_at=now + 3_600_000,
        now_ms=now,
    )
    report = build_report(store, risks, "demo", now_ms=now)
    states = {item.key: item.state for item in report.items}
    assert states["gitleaks"] == "passed"
    assert states["pytest"] == "accepted_risk"
    assert states["semgrep"] == "in_progress"
    assert states["trivy"] == "not_assessed"
    assert report.coverage == ("gitleaks",)
    assert report.severity_counts["high"] == 1 and report.finding_total == 1
    assert report.accepted_risk_count == 1
    assert "assessed_commit_unknown" in report.limitations
    assert "accepted_risk_active" in report.limitations

    preview = export_preview(report)
    assert preview["export_performed"] is False and preview["c2_consent_required"] is True
    assert preview["redaction"] == "metadata_only"
    assert len(preview["report_hash"]) == 64
    assert PRIVATE not in json.dumps(preview)
    assert "operator" not in json.dumps(preview)
    assert "safe title" not in json.dumps(preview)
    assert "src/a.py" not in json.dumps(preview)

    expired = build_report(store, risks, "demo", now_ms=now + 3_600_001)
    assert {item.key: item.state for item in expired.items}["pytest"] == "failed"
    assert expired.accepted_risk_count == 0
    assert accepted.risk_id.startswith("risk_")


def test_accepted_risk_validation_policy_and_append_only(tmp_path: Path) -> None:
    database, _policy = _fixture(tmp_path)
    risks = AcceptedRiskStore(database)
    now = int(time.time() * 1000)
    with pytest.raises(ReportError):
        risks.accept(
            "demo", "unknown", rationale="x", approver="op", expires_at=now + 1000, now_ms=now
        )
    for kwargs in (
        {"item_key": "bad key", "rationale": "x", "approver": "op", "expires_at": now + 1000},
        {"item_key": "gitleaks", "rationale": "", "approver": "op", "expires_at": now + 1000},
        {"item_key": "gitleaks", "rationale": "x", "approver": "", "expires_at": now + 1000},
        {"item_key": "gitleaks", "rationale": "x", "approver": "op", "expires_at": now},
    ):
        with pytest.raises(ReportError):
            risks.accept("demo", now_ms=now, **kwargs)  # type: ignore[arg-type]

    denied_db, denied_policy = _fixture(tmp_path / "denied", allow_risk=False)
    with pytest.raises(ReportError):
        AcceptedRiskStore(denied_db).accept(
            "demo",
            "gitleaks",
            rationale="x",
            approver="op",
            expires_at=now + 1000,
            policy=denied_policy,
            now_ms=now,
        )

    risk = risks.accept(
        "demo", "gitleaks", rationale="x", approver="op", expires_at=now + 1000, now_ms=now
    )
    assert risks.list_active("demo", now_ms=now)["gitleaks"].risk_id == risk.risk_id
    with sqlite3.connect(database.path) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE accepted_risks SET rationale = 'changed'")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM accepted_risks")
        audit = connection.execute("SELECT payload_json FROM audit_events").fetchall()
    assert PRIVATE not in repr(audit)


def test_cli_reports_risk_export_and_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    database.migrate()
    _insert_run(database, "gitleaks", finding_severity="medium")

    security = runner.invoke(app, ["report", "security", "demo", "--commit", "abc1234"])
    assert security.exit_code == 0
    assert "assessed_commit=abc1234" in security.output
    assert "item=gitleaks state=passed" in security.output
    assert "severity_counts=critical=0,high=0,info=0,low=0,medium=1" in security.output
    readiness = runner.invoke(app, ["report", "readiness", "demo"])
    assert readiness.exit_code == 0 and "report=readiness" in readiness.output
    bad_kind = runner.invoke(app, ["report", "other", "demo"])
    assert bad_kind.exit_code == 1 and "unsupported_kind" in bad_kind.output

    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "version": "m7-risk-cli-v1",
                "default": "deny",
                "rules": [
                    {
                        "id": "risk",
                        "principal": "user",
                        "action": "project.risk_accept",
                        "resource": "project:demo",
                        "effect": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    accepted = runner.invoke(
        app,
        [
            "risk-accept",
            "demo",
            "trivy",
            "--rationale",
            PRIVATE,
            "--approver",
            "operator",
            "--expires-in-hours",
            "24",
            "--policy-file",
            str(policy_path),
        ],
    )
    assert accepted.exit_code == 0 and "item=trivy" in accepted.output
    listed = runner.invoke(app, ["risks", "demo"])
    assert listed.exit_code == 0 and PRIVATE in listed.output
    report_after = runner.invoke(app, ["report", "readiness", "demo"])
    assert "accepted_risk_count=1" in report_after.output
    assert PRIVATE not in report_after.output

    denied = runner.invoke(
        app,
        [
            "risk-accept",
            "demo",
            "trivy",
            "--rationale",
            "x",
            "--approver",
            "op",
            "--expires-in-hours",
            "1",
        ],
    )
    assert denied.exit_code == 1 and "policy_denied" in denied.output

    preview = runner.invoke(app, ["export", "demo", "--preview"])
    assert preview.exit_code == 0
    payload = json.loads(preview.output)
    assert payload["export_performed"] is False and payload["c2_consent_required"] is True
    assert PRIVATE not in preview.output and "operator" not in preview.output
    full = runner.invoke(app, ["export", "demo"])
    assert full.exit_code == 1 and "c2_approval_required" in full.output
    items = runner.invoke(app, ["readiness-items"])
    assert items.exit_code == 0 and len(items.output.strip().splitlines()) == len(READINESS_ITEMS)


def test_migration_0039_to_0040_preserves_records(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    database = tmp_path / "upgrade.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0039_container_build_runner")
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO verification_runs "
                "(id, project_id, scanner_id, scanner_sha256, profile_id, principal, "
                "policy_decision_id, policy_version, policy_hash, max_output_bytes, "
                "timeout_seconds, started_at) VALUES "
                "('vrun_' || ? || ?, 'demo', 'container-build', ?, 'container-build', "
                "'agent:eis.primary', 'dec', 'v1', ?, 1024, 60, 1)",
                ("a" * 16, "a" * 16, "a" * 64, "b" * 64),
            )
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0041_skill_evolution"
        )
        assert (
            connection.execute(
                "SELECT scanner_id FROM verification_runs WHERE id = 'vrun_' || ? || ?",
                ("a" * 16, "a" * 16),
            ).fetchone()[0]
            == "container-build"
        )
        triggers = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        }
        assert {"accepted_risks_no_update", "accepted_risks_no_delete"} <= triggers
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "eis/storage/migrations/versions/0040_accepted_risks.py" in verify_wheel
