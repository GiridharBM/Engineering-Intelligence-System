# SPDX-License-Identifier: Apache-2.0

"""Bounded local integrity monitor and protected-path gating (ADR-083)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from eis.api import create_app
from eis.cli import app
from eis.core.audit_anchor import (
    AnchorReceipt,
    AnchorUnavailable,
    AuditAnchorService,
    compute_receipt_hash,
)
from eis.core.execution import ExecutionGateway
from eis.core.integrity import (
    IntegrityError,
    check_integrity,
    integrity_summary,
    require_integrity,
)
from eis.core.model_plan import WRITE_PROPOSAL_TOOL, PlanStep
from eis.core.policy_service import PolicyService
from eis.policy import PolicyEngine, load_policy
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase
from eis.storage.plans import PlanStore
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.sessions import SessionTaskStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SENTINEL = "INTEGRITY-PAYLOAD-SENTINEL"
NEW_CONTENT = "new-approved-content-marker"
runner = CliRunner()


class FakeAnchorSink:
    def __init__(self) -> None:
        self.anchors: list[str] = []
        self.accept = True
        self.unavailable = False

    def submit(self, anchor: object) -> AnchorReceipt:
        if self.unavailable:
            raise AnchorUnavailable("backend down")
        self.anchors.append(anchor.anchor_hash)  # type: ignore[attr-defined]
        received = anchor.created_at_ms  # type: ignore[attr-defined]
        external_ref = "ext_" + "1" * 32
        return AnchorReceipt(
            external_ref=external_ref,
            received_at_ms=received,
            receipt_hash=compute_receipt_hash(
                anchor_hash=anchor.anchor_hash,  # type: ignore[attr-defined]
                external_ref=external_ref,
                received_at_ms=received,
                external_version="v1",
            ),
            external_version="v1",
        )

    def verify(self, anchor: object, receipt: AnchorReceipt) -> bool:
        if self.unavailable:
            raise AnchorUnavailable("backend down")
        return self.accept and anchor.anchor_hash in self.anchors  # type: ignore[attr-defined]


def _chain_database(tmp_path: Path, events: int = 3) -> tuple[SqliteDatabase, AuditChainStore]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    chain = AuditChainStore(database)
    for index in range(events):
        chain.append(
            event_type="test_event",
            actor="test",
            subject_type="test",
            subject_id=f"sub_{index}",
            payload={"index": index, "marker": SENTINEL},
        )
    return database, chain


def _corrupt(database: SqliteDatabase, statement: str, parameters: tuple[object, ...] = ()) -> None:
    with database.connect() as connection:
        for trigger in (
            "audit_no_update",
            "audit_no_delete",
        ):
            connection.execute(f"DROP TRIGGER IF EXISTS {trigger}")
        connection.execute(statement, parameters)


def test_valid_database_and_chain(tmp_path: Path) -> None:
    database, _chain = _chain_database(tmp_path)
    report = check_integrity(database, deep=True)
    assert report.status == "ok"
    assert report.ok
    assert report.chain_ok and report.database_ok
    assert report.chain_event_count == 3
    assert report.reference_errors == 0
    assert report.anchor_status == "not_configured"
    summary = integrity_summary(report)
    assert "status=ok" in summary and "chain_ok=true" in summary
    assert SENTINEL not in summary
    assert str(tmp_path) not in summary
    restarted = check_integrity(SqliteDatabase(database.path), deep=True)
    assert restarted.status == "ok"


def test_modified_missing_reordered_and_truncated_events(tmp_path: Path) -> None:
    modified, _ = _chain_database(tmp_path / "modified")
    _corrupt(modified, "UPDATE audit_events SET payload_json = '{}' WHERE seq = 2")
    report = check_integrity(modified, deep=True)
    assert report.status == "failed"
    assert not report.chain_ok
    assert any(item.code == "audit_chain_invalid" for item in report.findings)

    missing, _ = _chain_database(tmp_path / "missing")
    _corrupt(missing, "DELETE FROM audit_events WHERE seq = 2")
    report = check_integrity(missing)
    assert report.status == "failed" and report.chain_failed_seq == 3

    reordered, _ = _chain_database(tmp_path / "reordered")
    _corrupt(reordered, "UPDATE audit_events SET seq = 99 WHERE seq = 3")
    report = check_integrity(reordered)
    assert report.status == "failed"

    truncated, _ = _chain_database(tmp_path / "truncated")
    _corrupt(truncated, "DELETE FROM audit_events WHERE seq = 3")
    report = check_integrity(truncated)
    # A valid prefix cannot prove tail truncation; without an external anchor
    # the monitor says so honestly instead of reporting a false failure.
    assert report.chain_ok
    assert report.anchor_status == "not_configured"
    assert any(item.code == "external_anchor_not_configured" for item in report.findings)


def test_anchor_mismatch_and_unavailable_external_verification(tmp_path: Path) -> None:
    database, _chain = _chain_database(tmp_path)
    sink = FakeAnchorSink()
    service = AuditAnchorService(events=AuditChainStore(database), sink=sink)
    report = check_integrity(database, anchor_service=service)
    assert report.anchor_status == "unavailable"
    assert any(item.code == "external_anchor_unavailable" for item in report.findings)

    service.create(actor="test")
    report = check_integrity(database, anchor_service=service)
    assert report.anchor_status == "verified"
    assert report.status == "ok"

    sink.accept = False
    report = check_integrity(database, anchor_service=service)
    assert report.anchor_status == "mismatch"
    assert report.status == "failed"
    assert any(item.code == "external_anchor_mismatch" for item in report.findings)

    sink.accept = True
    sink.unavailable = True
    report = check_integrity(database, anchor_service=service)
    assert report.anchor_status == "unavailable"
    assert report.status == "degraded"


def test_missing_references_and_corruption_are_safe(tmp_path: Path) -> None:
    database, _chain = _chain_database(tmp_path / "reference")
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO task_specialist_links (task_id, kind, record_id, created_at) "
            "VALUES (?, 'delegation', ?, 1)",
            ("tsk_" + "1" * 32, "dlg_" + "2" * 32),
        )
    report = check_integrity(database, deep=True)
    assert report.status == "failed"
    assert report.reference_errors == 1
    assert any(item.code == "task_link_target_missing" for item in report.findings)
    with pytest.raises(IntegrityError) as exc:
        require_integrity(database)
    assert exc.value.code == "integrity_check_failed"

    corrupt, _ = _chain_database(tmp_path / "corrupt")
    path = Path(corrupt.path)
    raw = bytearray(path.read_bytes())
    raw[:16] = b"not-a-database!!"
    path.write_bytes(bytes(raw))
    report = check_integrity(SqliteDatabase(path), deep=True)
    assert report.status == "failed"
    assert not report.chain_ok
    assert any(item.code == "audit_chain_unreadable" for item in report.findings)
    assert str(path) not in integrity_summary(report)


def test_cli_integrity_check_output_and_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    from eis.config import load_settings
    from eis.storage.db import default_database

    database = default_database(load_settings(require_provider=False))
    chain = AuditChainStore(database)
    chain.append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": SENTINEL},
    )
    valid = runner.invoke(app, ["integrity", "check", "--deep"])
    assert valid.exit_code == 0, valid.output
    assert "status=ok" in valid.output
    assert SENTINEL not in valid.output

    with database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    broken = runner.invoke(app, ["integrity", "check"])
    assert broken.exit_code == 1
    assert "status=failed" in broken.output
    assert "finding code=audit_chain_invalid severity=error" in broken.output
    assert SENTINEL not in broken.output
    assert str(tmp_path) not in broken.output


def _write_policy(path: Path) -> Path:
    rules = [
        {
            "id": "agent-propose",
            "principal": "agent:eis.primary",
            "action": "project.propose",
            "resource": "project:demo",
            "effect": "allow",
        },
        {
            "id": "agent-read",
            "principal": "agent:eis.primary",
            "action": "project.read",
            "resource": "path:demo/app.py",
            "effect": "allow",
        },
        {
            "id": "user-read",
            "principal": "user",
            "action": "project.read",
            "resource": "path:demo/app.py",
            "effect": "allow",
        },
        {
            "id": "user-write",
            "principal": "user",
            "action": "project.write",
            "resource": "path:demo/app.py",
            "effect": "allow",
        },
    ]
    path.write_text(
        json.dumps({"version": "integrity-test-v1", "default": "deny", "rules": rules}),
        encoding="utf-8",
    )
    return path


def _prepare_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[TestClient, SqliteDatabase, object]:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("old-content\n", encoding="utf-8")
    data = tmp_path / "eis"
    (data / "db").mkdir(parents=True)
    policy_path = _write_policy(tmp_path / "policy.json")
    monkeypatch.setenv("EIS_DATA_DIR", str(data))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(data))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("EIS_POLICY_FILE", str(policy_path))
    database = SqliteDatabase(data / "db" / "eis.sqlite3")
    sessions = SessionTaskStore(database)
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    audit = AuditChainStore(database)
    approvals = ApprovalStore(database)
    policy = PolicyService(
        PolicyEngine(load_policy(policy_path)), SqlitePolicyDecisionSink(database)
    )
    session = sessions.create_session(title="integrity", project_id="demo", actor="test")
    task = sessions.create_task(
        session_id=session.session_id,
        goal="update app",
        goal_hash=hashlib.sha256(b"update app").hexdigest(),
        principal="agent:eis.primary",
        policy_version=policy.policy_version,
        runtime_version="test",
        actor="test",
    )
    task = sessions.transition_task(task.task_id, expected_state="created", new_state="running")
    gateway = ExecutionGateway(
        project_roots={"demo": root},
        trusted_projects=frozenset(),
        backup_dir=data / "backups",
        policy=policy,
        approvals=approvals,
        integrity=audit,
    )
    approval = gateway.propose_write(
        project_id="demo",
        task_id=task.task_id,
        relative_path="app.py",
        new_content=NEW_CONTENT,
        on_behalf_of="agent:eis.primary",
        summary="Update app",
    )
    plans = PlanStore(database)
    plan = plans.create_plan(
        task_id=task.task_id,
        project_id="demo",
        policy_version=policy.policy_version,
        policy_hash=policy.policy_hash,
        plan_hash="b" * 64,
        steps=[
            PlanStep(
                id="propose",
                tool=WRITE_PROPOSAL_TOOL,
                arguments={"path": "app.py", "content": NEW_CONTENT, "summary": "Update app"},
                depends_on=(),
            )
        ],
        actor="test",
    )
    plan = plans.transition_plan(plan.plan_id, expected_state="created", new_state="running")
    steps = plans.list_steps(plan.plan_id)
    sessions.block_plan_task_for_approval(
        task.task_id, plan.plan_id, steps[0].step_id, approval.approval_id
    )
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    return client, database, approval


def test_broken_integrity_blocks_approval_and_execution_before_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, approval = _prepare_approval(tmp_path, monkeypatch)
    with database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    body = {"decision": "approve", "digest": approval.request_digest}  # type: ignore[attr-defined]
    response = client.post(
        f"/api/v1/approvals/{approval.approval_id}/decision",  # type: ignore[attr-defined]
        json=body,
        headers=AUTH,
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "integrity_check_failed"
    executed = client.post(
        f"/api/v1/approvals/{approval.approval_id}/execute",  # type: ignore[attr-defined]
        json={"digest": approval.request_digest},  # type: ignore[attr-defined]
        headers=AUTH,
    )
    assert executed.status_code == 503
    assert (
        ApprovalStore(database).get(approval.approval_id).status  # type: ignore[attr-defined,union-attr]
        == "pending"
    )
    granted = runner.invoke(
        app,
        [
            "approval",
            "grant",
            approval.approval_id,  # type: ignore[attr-defined]
            "--digest",
            approval.request_digest,  # type: ignore[attr-defined]
        ],
        input="y\n",
    )
    assert granted.exit_code == 1
    assert "integrity_error: integrity_check_failed" in granted.output
    assert (
        ApprovalStore(database).get(approval.approval_id).status  # type: ignore[attr-defined,union-attr]
        == "pending"
    )
