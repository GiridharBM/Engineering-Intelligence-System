# SPDX-License-Identifier: Apache-2.0

"""M4 built-in declarative skills and durable invocation records."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.adapters.models.base import (
    CompletionRequest,
    CompletionResponse,
    ProviderError,
    TokenUsage,
)
from eis.cli import app
from eis.config import ConsentRecord
from eis.core import builtin_skills as builtin_module
from eis.core.audit_chain import AuditIntegrityError
from eis.core.builtin_skills import (
    BUILTIN_SKILL_SPECS,
    BuiltinSkillError,
    builtin_skill_for_name,
    load_builtin_catalog,
    load_builtin_skill,
)
from eis.core.consent import ConsentGate
from eis.core.model_gateway import ModelGateway
from eis.core.policy_service import PolicyService
from eis.core.project_tools import ReadOnlyProjectTools
from eis.core.runtime import RuntimeStateError, SessionTaskRuntime
from eis.core.skill_invocations import effective_capability_hash
from eis.core.skill_packages import (
    activate_skill,
    quarantine_and_validate,
    validate_package_bytes,
)
from eis.core.task_approval import RegisteredProjectWriteProposer
from eis.policy import Policy, PolicyEngine
from eis.storage.approvals import ApprovalStore
from eis.storage.audit import SqliteAuditSink
from eis.storage.audit_chain import AuditChainStore
from eis.storage.consents import ConsentStore
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.sessions import SessionTaskStore
from eis.storage.skills import SkillPackageStore

ROOT = Path(__file__).resolve().parents[1]
BUILTIN_ROOT = ROOT / "skills" / "builtins"
runner = CliRunner()
GOAL = "private-goal-sentinel"
FILE_CONTENT = "private-file-content-sentinel"
RESPONSE_MARKER = "private-response-sentinel"
API_KEY_SENTINEL = "sk-" + "test-" + "abcdefghijklmnop" + "1234567890"
INSTRUCTION_SENTINEL = "SKILL-INSTRUCTION-SENTINEL"


def answer(text: str) -> str:
    return json.dumps({"kind": "answer", "content": text}, separators=(",", ":"))


def tool_call(tool: str, arguments: dict[str, object] | None = None) -> str:
    return json.dumps(
        {"kind": "tool_call", "tool": tool, "arguments": arguments or {}},
        separators=(",", ":"),
    )


def write_proposal(path: str, content: str, summary: str) -> str:
    return json.dumps(
        {
            "kind": "write_proposal",
            "path": path,
            "content": content,
            "summary": summary,
        },
        separators=(",", ":"),
    )


class ScriptedProvider:
    name = "openai"
    model = "test-model"

    def __init__(self, steps: list[object]) -> None:
        self._steps = steps
        self.calls = 0
        self.requests: list[CompletionRequest] = []

    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        self.calls += 1
        self.requests.append(request)
        item = self._steps[min(self.calls - 1, len(self._steps) - 1)]
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            result = item(request)
            if asyncio.iscoroutine(result):
                return await result  # type: ignore[misc, no-any-return]
        assert isinstance(item, str)
        return CompletionResponse(
            text=item,
            provider=self.name,
            model=self.model,
            finish_reason="stop",
            usage=TokenUsage(1, 2, 3),
        )


class BlockingProvider:
    name = "openai"
    model = "test-model"

    def __init__(self) -> None:
        self.calls = 0
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        del request
        self.calls += 1
        self.started.set()
        await self.release.wait()
        return CompletionResponse(
            text=answer("blocked-answer"),
            provider=self.name,
            model=self.model,
            finish_reason="stop",
            usage=TokenUsage(1, 2, 3),
        )


class SlowProvider(ScriptedProvider):
    async def complete(self, request: CompletionRequest) -> CompletionResponse:
        self.calls += 1
        self.requests.append(request)
        await asyncio.sleep(0.2)
        return CompletionResponse(
            text=answer("late-answer"),
            provider=self.name,
            model=self.model,
            finish_reason="stop",
            usage=TokenUsage(1, 2, 3),
        )


@dataclass
class Fixture:
    database: SqliteDatabase
    store: SessionTaskStore
    runtime: SessionTaskRuntime
    provider: ScriptedProvider
    consent: ConsentStore
    policy: PolicyService
    audit: AuditChainStore
    root: Path | None = None


def _policy(
    *,
    project: bool,
    allow_task: bool = True,
    allow_read: bool = False,
    allow_cancel: bool = True,
    allow_propose: bool = False,
) -> Policy:
    resource = "project:demo" if project else "global"
    rules: list[dict[str, str]] = []
    if allow_task:
        rules.append(
            {
                "id": "allow-task",
                "principal": "agent:eis.primary",
                "action": "task.run",
                "resource": resource,
                "effect": "allow",
            }
        )
    if allow_cancel:
        rules.append(
            {
                "id": "allow-cancel",
                "principal": "agent:eis.primary",
                "action": "task.cancel",
                "resource": resource,
                "effect": "allow",
            }
        )
    if allow_read:
        rules.extend(
            [
                {
                    "id": "allow-read",
                    "principal": "agent:eis.primary",
                    "action": "project.read",
                    "resource": "path:demo/app.py",
                    "effect": "allow",
                },
                {
                    "id": "allow-list",
                    "principal": "agent:eis.primary",
                    "action": "project.list",
                    "resource": "global",
                    "effect": "allow",
                },
            ]
        )
    if allow_propose:
        rules.extend(
            [
                {
                    "id": "allow-propose",
                    "principal": "agent:eis.primary",
                    "action": "project.propose",
                    "resource": "project:demo",
                    "effect": "allow",
                },
                {
                    "id": "allow-user-read",
                    "principal": "user",
                    "action": "project.read",
                    "resource": "path:demo/app.py",
                    "effect": "allow",
                },
                {
                    "id": "allow-user-write",
                    "principal": "user",
                    "action": "project.write",
                    "resource": "path:demo/app.py",
                    "effect": "allow",
                },
            ]
        )
    return Policy.from_dict({"version": "builtin-skill-test-v1", "default": "deny", "rules": rules})


def _setup(
    tmp_path: Path,
    steps: list[object] | None = None,
    *,
    provider: ScriptedProvider | None = None,
    grant_consent: bool = True,
    project: bool = False,
    allow_task: bool = True,
    allow_read: bool = False,
    allow_propose: bool = False,
) -> Fixture:
    root: Path | None = None
    if project:
        root = tmp_path / "project"
        root.mkdir()
        (root / "app.py").write_text(FILE_CONTENT, encoding="utf-8")
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SessionTaskStore(database)
    policy = PolicyService(
        PolicyEngine(
            _policy(
                project=project,
                allow_task=allow_task,
                allow_read=allow_read,
                allow_propose=allow_propose,
            )
        ),
        SqlitePolicyDecisionSink(database),
    )
    consent = ConsentStore(database)
    if grant_consent:
        consent.grant(
            ConsentRecord(
                consent_id="cns_builtin",
                provider="openai",
                data_classes=frozenset({"C0", "C1"}),  # type: ignore[arg-type]
                purpose="builtin skill invocation tests",
            )
        )
    active_provider: ScriptedProvider = provider or ScriptedProvider(
        steps or [answer(RESPONSE_MARKER)]
    )
    audit = AuditChainStore(database)
    tools = None
    write_proposals = None
    if project:
        roots = ProjectRootStore(database)
        roots.register("demo", root or tmp_path, actor="test")
        tools = ReadOnlyProjectTools(project_roots=roots, policy=policy, audit=audit)
        approvals = ApprovalStore(database)
        write_proposals = RegisteredProjectWriteProposer(
            roots=roots,
            policy=policy,
            approvals=approvals,
            integrity=audit,
            backup_dir=tmp_path / "backups",
        )
    runtime = SessionTaskRuntime(
        store,
        policy,
        ModelGateway(active_provider, ConsentGate(lookup=consent), SqliteAuditSink(database)),
        project_tools=tools,
        write_proposals=write_proposals,
    )
    return Fixture(database, store, runtime, active_provider, consent, policy, audit, root)


def _rows(database: SqliteDatabase, table: str) -> list[dict[str, object]]:
    with database.connect() as connection:
        return [dict(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")]


def _audit_blob(database: SqliteDatabase) -> str:
    return json.dumps(_rows(database, "audit_events"))


def _package(tmp_path: Path, name: str, *, entrypoint: str | None = None) -> Path:
    skill_md = (
        f"---\nname: {name}\ndescription: Demo skill\n---\n# Demo\nGuidance only.\n"
    ).encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": name,
            "version": "1.0.0",
            "capabilities": ["project.read"],
            "entrypoint": entrypoint,
        }
    ).encode()
    path = tmp_path / f"{name}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
        if entrypoint:
            archive.writestr(entrypoint, b"print('no')\n")
    return path


def test_builtin_catalog_is_pinned_validated_and_declarative() -> None:
    catalog = load_builtin_catalog()
    expected = [
        "root-cause-analysis",
        "architecture-review",
        "security-audit",
        "test-strategy-generation",
        "production-readiness-assessment",
    ]
    assert [skill.name for skill in catalog] == expected
    assert [spec.name for spec in BUILTIN_SKILL_SPECS] == expected
    assert len(catalog) == 5
    for skill, spec in zip(catalog, BUILTIN_SKILL_SPECS, strict=True):
        assert skill.skill_id == f"builtin:{spec.name}"
        assert skill.version == "1.0.0"
        assert skill.package_hash == spec.package_hash
        assert len(skill.package_hash) == 64
        assert skill.capabilities == ()
        assert skill.description
        assert 50 < len(skill.instructions) <= 6_000
        directory = BUILTIN_ROOT / spec.name
        assert sorted(item.name for item in directory.iterdir()) == [
            "SKILL.md",
            "eis-manifest.json",
        ]
        assert all(item.is_file() for item in directory.iterdir())
        manifest = json.loads((directory / "eis-manifest.json").read_text(encoding="utf-8"))
        assert manifest == {
            "manifest_version": "eis-skill-manifest-v1",
            "name": spec.name,
            "version": "1.0.0",
            "capabilities": [],
        }
        skill_md = (directory / "SKILL.md").read_bytes()
        archive = builtin_module._build_package_archive(
            skill_md, (directory / "eis-manifest.json").read_bytes()
        )
        assert hashlib.sha256(archive).hexdigest() == spec.package_hash
        validation = validate_package_bytes(archive)
        assert validation.trust_class == "quarantined-declarative"
        assert validation.entry_names == ("SKILL.md", "eis-manifest.json")
        assert validation.entrypoint is None
        assert validation.entrypoint_present is False
        assert validation.capabilities == ()
        assert all(stage.status == "pass" for stage in validation.stages)


def test_builtin_tamper_extra_files_and_unknown_selection_fail_closed(
    tmp_path: Path,
) -> None:
    copied = tmp_path / "builtins"
    shutil.copytree(BUILTIN_ROOT, copied)
    target = copied / "root-cause-analysis" / "SKILL.md"
    target.write_text(target.read_text(encoding="utf-8") + "\ntampered\n", encoding="utf-8")
    with pytest.raises(BuiltinSkillError) as excinfo:
        load_builtin_skill("root-cause-analysis", root=copied)
    assert excinfo.value.code == "builtin_integrity_failed"

    copied2 = tmp_path / "builtins2"
    shutil.copytree(BUILTIN_ROOT, copied2)
    (copied2 / "security-audit" / "run.sh").write_text("echo no\n", encoding="utf-8")
    with pytest.raises(BuiltinSkillError) as excinfo:
        load_builtin_skill("security-audit", root=copied2)
    assert excinfo.value.code == "builtin_integrity_failed"

    for selector in ("missing-skill", "../etc/passwd", "Root-Cause-Analysis", "a/b"):
        with pytest.raises(BuiltinSkillError) as excinfo:
            builtin_skill_for_name(selector)
        assert excinfo.value.code == "unknown_builtin_skill"

    fx = _setup(tmp_path / "runtime")
    session = fx.runtime.create_session(title="Tamper", project_id=None)
    original_root = builtin_module._resource_root
    builtin_module._resource_root = lambda: copied  # type: ignore[assignment]
    try:
        with pytest.raises(BuiltinSkillError) as excinfo:
            fx.runtime.create_task(session.session_id, GOAL, skill="root-cause-analysis")
    finally:
        builtin_module._resource_root = original_root
    assert excinfo.value.code == "builtin_integrity_failed"
    assert fx.provider.calls == 0
    assert fx.store.list_tasks(session.session_id) == ()
    assert _rows(fx.database, "skill_invocations") == []


def test_tampered_builtin_after_task_creation_blocks_before_model_work(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path)
    session = fx.runtime.create_session(title="Tamper at run", project_id=None)
    task = fx.runtime.create_task(session.session_id, GOAL, skill="architecture-review")
    assert fx.store.get_invocation_for_task(task.task_id) is not None
    copied = tmp_path / "tampered"
    shutil.copytree(BUILTIN_ROOT, copied)
    target = copied / "architecture-review" / "SKILL.md"
    target.write_text(target.read_text(encoding="utf-8") + "\nedited\n", encoding="utf-8")
    original_root = builtin_module._resource_root
    builtin_module._resource_root = lambda: copied  # type: ignore[assignment]
    try:
        outcome = asyncio.run(fx.runtime.run_task(task.task_id))
    finally:
        builtin_module._resource_root = original_root
    assert outcome.task.state == "failed"
    assert outcome.task.stop_reason == "builtin_integrity_failed"
    assert fx.provider.calls == 0
    invocation = fx.store.get_invocation_for_task(task.task_id)
    assert invocation is not None
    assert invocation.status == "failed"
    assert invocation.reason_code == "builtin_integrity_failed"
    assert invocation.output_sha256 is None


def test_skill_instructions_enter_only_model_request_with_redaction_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    response_text = answer(RESPONSE_MARKER)
    fx = _setup(tmp_path, [response_text])
    real_loader = builtin_skill_for_name

    def patched_loader(selector: str) -> builtin_module.BuiltinSkill:
        skill = real_loader(selector)
        return replace(
            skill,
            instructions=(
                skill.instructions + f"\n{INSTRUCTION_SENTINEL} api_key={API_KEY_SENTINEL}"
            ),
        )

    monkeypatch.setattr("eis.core.runtime.builtin_skill_for_name", patched_loader)
    session = fx.runtime.create_session(title="Skill request", project_id=None)
    outcome = asyncio.run(
        fx.runtime.submit_task(
            session.session_id, GOAL, principal="agent:eis.primary", skill="root-cause-analysis"
        )
    )

    assert outcome.task.state == "blocked"
    assert outcome.task.stop_reason == "human_review_required"
    assert outcome.proposal_text == RESPONSE_MARKER
    assert fx.provider.calls == 1
    request = fx.provider.requests[0]
    guidance = [m for m in request.messages if m.role == "system" and "guidance" in m.content]
    assert len(guidance) == 1
    assert "Root Cause Analysis" in guidance[0].content
    assert INSTRUCTION_SENTINEL in guidance[0].content
    assert API_KEY_SENTINEL not in guidance[0].content
    assert "[REDACTED:" in guidance[0].content
    assert (
        "Selected built-in skill builtin:root-cause-analysis version 1.0.0" in guidance[0].content
    )
    assert all(message.content for message in request.messages)
    # Redaction is also applied by the gateway before transport.
    assert all(API_KEY_SENTINEL not in m.content for m in request.messages)
    assert all("SKILL-INSTRUCTION-SENTINEL" not in m.content for m in request.messages[2:])

    invocation = outcome.skill_invocation
    assert invocation is not None
    assert invocation.status == "completed"
    assert invocation.reason_code == "human_review_required"
    assert invocation.skill_id == "builtin:root-cause-analysis"
    assert invocation.skill_name == "root-cause-analysis"
    assert invocation.version == "1.0.0"
    assert invocation.package_hash == BUILTIN_SKILL_SPECS[0].package_hash
    assert invocation.effective_capability_hash == effective_capability_hash(())
    assert invocation.input_sha256 == hashlib.sha256(GOAL.encode()).hexdigest()
    assert invocation.input_bytes == len(GOAL.encode())
    assert invocation.output_sha256 == hashlib.sha256(response_text.encode()).hexdigest()
    assert invocation.output_bytes == len(response_text.encode())
    assert invocation.started_at_ms <= (invocation.ended_at_ms or 0)
    assert invocation.task_id == outcome.task.task_id
    assert invocation.session_id == session.session_id
    assert fx.store.get_invocation_for_task(outcome.task.task_id) == invocation

    invocation_blob = json.dumps(_rows(fx.database, "skill_invocations"))
    audit_blob = _audit_blob(fx.database)
    database_blob = fx.database.path.read_bytes().decode("utf-8", errors="replace")
    for marker in (
        RESPONSE_MARKER,
        INSTRUCTION_SENTINEL,
        API_KEY_SENTINEL,
        "Root Cause Analysis",
    ):
        assert marker not in invocation_blob
        assert marker not in audit_blob
        assert marker not in database_blob
    assert GOAL not in invocation_blob
    assert GOAL not in audit_blob
    assert GOAL not in database_blob.replace(GOAL, "", 1)  # existing local task input only
    events = [row["event_type"] for row in _rows(fx.database, "audit_events")]
    assert events.count("skill_invocation_started") == 1
    assert events.count("skill_invocation_terminated") == 1
    assert events.index("skill_invocation_started") < events.index("model_call")
    assert events.index("model_call") < events.index("skill_invocation_terminated")
    with fx.database.connect() as connection:
        egress = [dict(row) for row in connection.execute("SELECT * FROM egress_decisions")]
        calls = [dict(row) for row in connection.execute("SELECT * FROM model_calls")]
    assert egress and egress[-1]["data_class"] == "C1" and egress[-1]["decision"] == "allow"
    assert calls and calls[-1]["request_hash"] == request.request_hash
    assert fx.audit.status().ok

    monkeypatch.setattr("eis.cli._session_runtime", lambda policy_file=None: fx.runtime)
    monkeypatch.setattr("eis.cli._session_store", lambda: fx.store)
    submitted = runner.invoke(
        app,
        [
            "task",
            "submit",
            session.session_id,
            "--goal",
            GOAL,
            "--skill",
            "root-cause-analysis",
        ],
    )
    assert submitted.exit_code == 0, submitted.output
    assert "skill_id=builtin:root-cause-analysis" in submitted.output
    assert "status=completed reason_code=human_review_required" in submitted.output
    assert "invocation_id=siv_" in submitted.output
    assert "skill_name=root-cause-analysis version=1.0.0" in submitted.output
    for marker in (
        GOAL,
        RESPONSE_MARKER,
        INSTRUCTION_SENTINEL,
        API_KEY_SENTINEL,
        "Root Cause Analysis",
    ):
        assert marker not in submitted.output
    listed = runner.invoke(app, ["skill", "invocations", "--task", outcome.task.task_id])
    assert listed.exit_code == 0, listed.output
    assert outcome.task.task_id in listed.output
    assert "output_sha256=" + (invocation.output_sha256 or "") in listed.output
    for marker in (GOAL, RESPONSE_MARKER, INSTRUCTION_SENTINEL, API_KEY_SENTINEL):
        assert marker not in listed.output
    builtins = runner.invoke(app, ["skill", "builtins"])
    assert builtins.exit_code == 0
    assert all(
        name in builtins.output
        for name in (
            "root-cause-analysis",
            "architecture-review",
            "security-audit",
            "test-strategy-generation",
            "production-readiness-assessment",
        )
    )
    assert "Root Cause Analysis" not in builtins.output
    for marker in (GOAL, RESPONSE_MARKER, INSTRUCTION_SENTINEL, API_KEY_SENTINEL):
        assert marker not in caplog.text


def test_consent_denial_blocks_model_work_and_records_terminal_failure(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path, [answer("never")], grant_consent=False)
    session = fx.runtime.create_session(title="Consent", project_id=None)
    outcome = asyncio.run(fx.runtime.submit_task(session.session_id, GOAL, skill="security-audit"))

    assert outcome.task.state == "failed"
    assert outcome.task.stop_reason == "consent_denied"
    assert fx.provider.calls == 0
    invocation = outcome.skill_invocation
    assert invocation is not None
    assert invocation.status == "failed"
    assert invocation.reason_code == "consent_denied"
    assert invocation.output_sha256 is None and invocation.output_bytes == 0
    assert _rows(fx.database, "model_calls")[-1]["status"] == "consent_denied"
    assert _rows(fx.database, "egress_decisions")[-1]["decision"] == "deny"
    events = [row["event_type"] for row in _rows(fx.database, "audit_events")]
    assert events.count("skill_invocation_started") == 1
    assert events.count("skill_invocation_terminated") == 1
    assert "tool_invocation_started" not in events


def test_skill_selection_does_not_expand_capability_or_bypass_policy(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path, [tool_call("project.read_text", {"path": "app.py"})], project=True)
    session = fx.runtime.create_session(title="Denied tool", project_id="demo")
    outcome = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="test-strategy-generation")
    )
    assert outcome.task.state == "failed"
    assert outcome.task.stop_reason == "policy_denied"
    assert fx.provider.calls == 1
    invocation = outcome.skill_invocation
    assert invocation is not None
    assert invocation.status == "failed"
    assert invocation.reason_code == "policy_denied"
    assert invocation.output_sha256 is not None
    events = [row["event_type"] for row in _rows(fx.database, "audit_events")]
    assert "tool_invocation_denied" in events
    assert "tool_invocation_started" not in events
    assert FILE_CONTENT not in _audit_blob(fx.database)
    assert _rows(fx.database, "skill_grants") == []
    assert _rows(fx.database, "skill_active_versions") == []


def test_skill_selection_preserves_write_proposal_boundary(tmp_path: Path) -> None:
    content = "proposed-content-sentinel\n"
    response_text = write_proposal("app.py", content, "Update app.py")
    fx = _setup(
        tmp_path,
        [response_text],
        project=True,
        allow_propose=True,
    )
    session = fx.runtime.create_session(title="Proposal", project_id="demo")
    outcome = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="production-readiness-assessment")
    )
    assert outcome.task.state == "blocked"
    assert outcome.task.stop_reason == "approval_required"
    assert outcome.approval_id is not None
    assert outcome.approval_digest is not None
    assert (fx.root / "app.py").read_text(encoding="utf-8") == FILE_CONTENT  # type: ignore[union-attr]
    invocation = outcome.skill_invocation
    assert invocation is not None
    assert invocation.status == "completed"
    assert invocation.reason_code == "approval_required"
    assert invocation.output_sha256 == hashlib.sha256(response_text.encode()).hexdigest()
    assert content not in _audit_blob(fx.database)
    assert content not in json.dumps(_rows(fx.database, "skill_invocations"))
    assert any(
        row["event_type"] == "approval_requested" for row in _rows(fx.database, "audit_events")
    )


def test_provider_failure_is_terminal_and_requires_explicit_new_submission(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path, [ProviderError("down"), answer("recovered")])
    session = fx.runtime.create_session(title="Provider failure", project_id=None)
    failed = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="root-cause-analysis")
    )
    assert failed.task.state == "failed"
    assert failed.task.stop_reason == "provider_error"
    assert fx.provider.calls == 1
    invocation = failed.skill_invocation
    assert invocation is not None
    assert invocation.status == "failed"
    assert invocation.reason_code == "provider_error"
    assert invocation.output_sha256 is None

    resumed = asyncio.run(fx.runtime.resume_task(failed.task.task_id))
    assert resumed.task.state == "failed"
    assert resumed.skill_invocation == invocation
    assert fx.provider.calls == 1
    assert len(_rows(fx.database, "skill_invocations")) == 2

    recovered = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="root-cause-analysis")
    )
    assert recovered.task.state == "blocked"
    assert fx.provider.calls == 2
    assert recovered.skill_invocation is not None
    assert recovered.skill_invocation.status == "completed"
    assert len(_rows(fx.database, "skill_invocations")) == 4


def test_timeout_after_start_records_terminal_failure_without_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = SlowProvider([])
    fx = _setup(tmp_path, provider=provider)
    monkeypatch.setattr("eis.core.runtime.RUN_WALL_TIME_SECONDS", 0.01)
    session = fx.runtime.create_session(title="Timeout", project_id=None)
    outcome = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="architecture-review")
    )
    assert outcome.task.state == "failed"
    assert outcome.task.stop_reason == "wall_time_exceeded"
    assert provider.calls == 1
    invocation = outcome.skill_invocation
    assert invocation is not None
    assert invocation.status == "failed"
    assert invocation.reason_code == "wall_time_exceeded"
    assert invocation.output_sha256 is None
    events = [row["event_type"] for row in _rows(fx.database, "audit_events")]
    assert events.index("skill_invocation_started") < events.index("skill_invocation_terminated")


def test_cancellation_marks_run_cancelled_and_blocks_later_side_effects(
    tmp_path: Path,
) -> None:
    provider = BlockingProvider()
    fx = _setup(tmp_path)
    # Install the blocking provider through a fresh gateway on the same durable store.
    fx.runtime = SessionTaskRuntime(
        fx.store,
        fx.policy,
        ModelGateway(provider, ConsentGate(lookup=fx.consent), SqliteAuditSink(fx.database)),
    )
    session = fx.runtime.create_session(title="Cancel", project_id=None)
    task = fx.runtime.create_task(session.session_id, GOAL, skill="security-audit")

    async def scenario() -> object:
        running = asyncio.create_task(fx.runtime.run_task(task.task_id))
        await provider.started.wait()
        cancelled = fx.runtime.cancel_task(task.task_id, actor="test")
        provider.release.set()
        return cancelled, await running

    cancelled, outcome = asyncio.run(scenario())  # type: ignore[misc]
    assert cancelled.task.state == "cancelled"  # type: ignore[union-attr]
    assert outcome.task.state == "cancelled"
    assert provider.calls == 1
    invocation = fx.store.get_invocation_for_task(task.task_id)
    assert invocation is not None
    assert invocation.status == "cancelled"
    assert invocation.reason_code == "cancelled"
    rows = [
        row
        for row in _rows(fx.database, "skill_invocations")
        if row["invocation_id"] == invocation.invocation_id
    ]
    assert sorted(row["phase"] for row in rows) == ["started", "terminated"]
    assert fx.audit.status().ok


def test_broken_chain_blocks_before_model_work_and_rolls_back_start(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path, [answer(RESPONSE_MARKER)])
    session = fx.runtime.create_session(title="Broken", project_id=None)
    with fx.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")

    with pytest.raises(AuditIntegrityError):
        fx.runtime.create_task(session.session_id, GOAL, skill="root-cause-analysis")
    assert fx.provider.calls == 0
    assert fx.store.list_tasks(session.session_id) == ()
    assert _rows(fx.database, "skill_invocations") == []

    # Recreate a healthy chain in a fresh fixture and break it after task creation.
    fx2 = _setup(tmp_path / "second", [answer(RESPONSE_MARKER)])
    session2 = fx2.runtime.create_session(title="Broken after", project_id=None)
    task = fx2.runtime.create_task(session2.session_id, GOAL, skill="root-cause-analysis")
    with fx2.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        asyncio.run(fx2.runtime.run_task(task.task_id))
    assert fx2.provider.calls == 0
    assert fx2.store.get_task(task.task_id).state == "created"  # type: ignore[union-attr]
    invocation = fx2.store.get_invocation_for_task(task.task_id)
    assert invocation is not None and invocation.status == "running"
    assert len(_rows(fx2.database, "skill_invocations")) == 1


def test_terminal_audit_failure_rolls_back_and_interrupt_resume_never_resends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path, [answer(RESPONSE_MARKER)])
    original_append = fx.store._chain.append_in

    def fail_terminal(connection, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get("event_type") == "skill_invocation_terminated":
            raise AuditIntegrityError("audit unavailable")
        return original_append(connection, **kwargs)

    monkeypatch.setattr(fx.store._chain, "append_in", fail_terminal)
    session = fx.runtime.create_session(title="Terminal audit", project_id=None)
    with pytest.raises(AuditIntegrityError):
        asyncio.run(fx.runtime.submit_task(session.session_id, GOAL, skill="root-cause-analysis"))
    assert fx.provider.calls == 1
    task = fx.store.list_tasks(session.session_id)[0]
    assert task.state == "running"
    invocation = fx.store.get_invocation_for_task(task.task_id)
    assert invocation is not None and invocation.status == "running"
    assert (
        len(
            [row for row in _rows(fx.database, "skill_invocations") if row["phase"] == "terminated"]
        )
        == 0
    )

    monkeypatch.setattr(fx.store._chain, "append_in", original_append)
    resumed = asyncio.run(fx.runtime.resume_task(task.task_id))
    assert resumed.task.state == "failed"
    assert resumed.task.stop_reason == "interrupted"
    assert fx.provider.calls == 1
    interrupted = fx.store.get_invocation_for_task(task.task_id)
    assert interrupted is not None
    assert interrupted.status == "interrupted"
    assert interrupted.reason_code == "interrupted"
    assert len(_rows(fx.database, "skill_invocations")) == 2
    again = asyncio.run(fx.runtime.resume_task(task.task_id))
    assert again.skill_invocation == interrupted
    assert fx.provider.calls == 1
    assert len(_rows(fx.database, "skill_invocations")) == 2


def test_process_interruption_and_explicit_resume_without_duplicate_call(
    tmp_path: Path,
) -> None:
    fx = _setup(tmp_path, [answer(RESPONSE_MARKER)])
    session = fx.runtime.create_session(title="Interrupted", project_id=None)
    task = fx.runtime.create_task(session.session_id, GOAL, skill="test-strategy-generation")
    fx.store.transition_task(
        task.task_id,
        expected_state="created",
        new_state="running",
        session_status="active",
    )
    with pytest.raises(RuntimeStateError, match="already running"):
        asyncio.run(fx.runtime.run_task(task.task_id))
    assert fx.provider.calls == 0
    outcome = asyncio.run(fx.runtime.resume_task(task.task_id))
    assert outcome.task.state == "failed"
    assert outcome.task.stop_reason == "interrupted"
    assert outcome.skill_invocation is not None
    assert outcome.skill_invocation.status == "interrupted"
    assert outcome.skill_invocation.reason_code == "interrupted"
    assert fx.provider.calls == 0
    assert len(_rows(fx.database, "skill_invocations")) == 2
    repeated = asyncio.run(fx.runtime.resume_task(task.task_id))
    assert repeated.skill_invocation == outcome.skill_invocation
    assert fx.provider.calls == 0
    assert len(_rows(fx.database, "skill_invocations")) == 2


def test_restart_append_only_migration_and_registry_semantics_preserved(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "eis.sqlite3"
    database = SqliteDatabase(database_path)
    package_store = SkillPackageStore(database)
    declarative, _ = quarantine_and_validate(
        _package(tmp_path, "demo-skill"), tmp_path / "quarantine", package_store, actor="test"
    )
    activate_skill(package_store, declarative.package_id, actor="test")
    executable, _ = quarantine_and_validate(
        _package(tmp_path, "exec-skill", entrypoint="scripts/run.sh"),
        tmp_path / "quarantine",
        package_store,
        actor="test",
    )
    assert executable.trust_class == "quarantined-executable"

    fx = _setup(tmp_path / "run")
    session = fx.runtime.create_session(title="Restart", project_id=None)
    outcome = asyncio.run(
        fx.runtime.submit_task(session.session_id, GOAL, skill="root-cause-analysis")
    )
    invocation = outcome.skill_invocation
    assert invocation is not None

    restarted_database = SqliteDatabase(fx.database.path)
    restarted = SessionTaskStore(restarted_database)
    assert restarted.get_invocation(invocation.invocation_id) == invocation
    assert restarted.get_invocation_for_task(outcome.task.task_id) == invocation
    assert restarted.list_invocations(task_id=outcome.task.task_id) == (invocation,)
    assert AuditChainStore(restarted_database).status().ok

    with fx.database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE skill_invocations SET status = 'failed' WHERE id = ?",
                (invocation.invocation_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM skill_invocations WHERE id = ?", (invocation.invocation_id,)
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO skill_invocations
                    (id, invocation_id, phase, task_id, session_id, skill_id, skill_name,
                     version, package_hash, effective_capability_hash, status, reason_code,
                     started_at, ended_at, input_sha256, input_bytes, output_sha256,
                     output_bytes)
                VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, 'failed', 'provider_error',
                        1, 2, ?, 1, NULL, 0)
                """,
                (
                    "siv_" + "0" * 32,
                    "siv_" + "1" * 32,
                    "tsk_" + "0" * 32,
                    "ses_" + "0" * 32,
                    "builtin:root-cause-analysis",
                    "root-cause-analysis",
                    "1.0.0",
                    "a" * 64,
                    "b" * 64,
                    "c" * 64,
                ),
            )
        connection.rollback()

    # Registry package, activation pointer, grants and executable rules are untouched.
    assert package_store.get_package(declarative.package_id).status == "quarantined"
    assert package_store.get_active_pointer("demo-skill") is not None
    assert package_store.get_active_pointer("exec-skill") is None
    assert package_store.list_evaluations() == ()
    with package_store._database.connect() as connection:
        grants_before = [
            dict(row) for row in connection.execute("SELECT * FROM skill_grants ORDER BY rowid")
        ]
    tx_dir = tmp_path / "tx"
    tx_dir.mkdir()
    fx2 = _setup(tx_dir)
    session2 = fx2.runtime.create_session(title="Unknown registry skill", project_id=None)
    with pytest.raises(BuiltinSkillError) as excinfo:
        fx2.runtime.create_task(session2.session_id, GOAL, skill="demo-skill")
    assert excinfo.value.code == "unknown_builtin_skill"
    assert fx2.store.list_tasks(session2.session_id) == ()
    with package_store._database.connect() as connection:
        grants_after = [
            dict(row) for row in connection.execute("SELECT * FROM skill_grants ORDER BY rowid")
        ]
    assert grants_before == grants_after

    migrated = SqliteDatabase(tmp_path / "migrated.sqlite3")
    config = Config()
    config.set_main_option(
        "script_location",
        str(ROOT / "src" / "eis" / "storage" / "migrations"),
    )
    engine = create_engine(f"sqlite+pysqlite:///{migrated.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0022_skill_evaluations")
        with migrated.connect() as connection:
            assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
                "0022_skill_evaluations"
            )
            tables_before = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        engine.dispose()
        engine = create_engine(f"sqlite+pysqlite:///{migrated.path.as_posix()}")
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        with migrated.connect() as connection:
            assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
                "0029_specialist_review_records"
            )
            tables_after = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            assert tables_before <= tables_after
            assert "skill_invocations" in tables_after
            assert connection.execute("SELECT COUNT(*) FROM skill_invocations").fetchone()[0] == 0
    finally:
        engine.dispose()

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    verify_wheel = (ROOT / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert '"skills/builtins" = "eis/_resources/builtins"' in pyproject
    assert "0024_skill_approval_gate.py" in verify_wheel
    for spec in BUILTIN_SKILL_SPECS:
        assert f"eis/_resources/builtins/{spec.name}/SKILL.md" in verify_wheel
        assert f"eis/_resources/builtins/{spec.name}/eis-manifest.json" in verify_wheel
