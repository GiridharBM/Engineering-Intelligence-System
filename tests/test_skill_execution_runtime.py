# SPDX-License-Identifier: Apache-2.0

"""M4 explicit bounded executable-trust skill execution runtime (ADR-074)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import sys
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.core.approvals import ApprovalRecord
from eis.core.audit_chain import AuditIntegrityError
from eis.core.policy_service import PolicyService
from eis.core.sandbox import SandboxCapabilities, SandboxRequest, SandboxResult
from eis.core.skill_activation import (
    activate_executable_skill_approval,
    approve_skill_activation_approval,
    request_executable_activation_approval,
)
from eis.core.skill_evaluation import (
    EVALUATION_HARNESS_VERSION,
    FIXED_HARNESS_ARGV,
    HARNESS_DIR_NAME,
    SANDBOX_PROFILE_VERSION,
    EvaluationDraft,
    EvaluationProfile,
    SkillEvaluationError,
    T2EvaluationConfig,
    build_t2_evaluation_backend,
    evaluate_skill,
    evaluation_profile_from_config,
    load_t2_evaluation_config,
)
from eis.core.skill_grants import (
    effective_capabilities,
    grant_skill_capabilities,
    revoke_skill_grant,
)
from eis.core.skill_packages import (
    VALIDATOR_VERSION,
    SkillPackageRecord,
    deactivate_skill,
    quarantine_and_validate,
)
from eis.core.skill_runtime import (
    SKILL_EXECUTION_CPU_LIMIT,
    SKILL_EXECUTION_MEMORY_LIMIT,
    SKILL_EXECUTION_OUTPUT_CAP_BYTES,
    SKILL_EXECUTION_PIDS_LIMIT,
    SKILL_EXECUTION_TIMEOUT_SECONDS,
    SkillRuntimeError,
    invoke_executable_skill,
    reconcile_unverified_executions,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.skills import SkillPackageStore

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()
IMAGE = "docker.io/library/alpine@sha256:" + "a" * 64
NAME = "demo-skill"
VERSION = "1.0.0"
PACKAGE_TEXT_SENTINEL = "PACKAGE-TEXT-SENTINEL-DO-NOT-PERSIST"
SCRIPT_SENTINEL = "SCRIPT-OUTPUT-SENTINEL-DO-NOT-PERSIST"
CLI_SENTINEL = "RUNTIME-CLI-SENTINEL-DO-NOT-PERSIST"
PROJECT_SENTINEL = "PROJECT-FILE-SENTINEL-DO-NOT-PERSIST"
SECRET_SENTINEL = "SECRET-ENV-SENTINEL-DO-NOT-PERSIST"
DAY_MS = 86_400_000
HOSTED_T2 = (
    sys.platform.startswith("linux")
    and bool(os.environ.get("EIS_T2_IMAGE"))
    and bool(os.environ.get("EIS_T2_SECCOMP"))
)

GOOD_CAPS = SandboxCapabilities(
    platform="linux",
    engine="docker",
    immutable_image=True,
    non_root=True,
    no_network=True,
    read_only_rootfs=True,
    read_only_project_mount=True,
    capabilities_dropped=True,
    no_new_privileges=True,
    seccomp=True,
    pids_limit=True,
    resource_limits=True,
    disposable_copy=True,
)


@dataclass
class FakeBackend:
    capabilities_value: SandboxCapabilities = GOOD_CAPS
    result: SandboxResult | None = None
    error: Exception | None = None
    requests: list[SandboxRequest] = field(default_factory=list)
    on_run: object = None

    @property
    def capabilities(self) -> SandboxCapabilities:
        return self.capabilities_value

    def run(self, request: SandboxRequest) -> SandboxResult:
        self.requests.append(request)
        if callable(self.on_run):
            self.on_run(request)  # type: ignore[no-untyped-call]
        if self.error is not None:
            raise self.error
        if self.result is not None:
            return self.result
        return SandboxResult("success", 0, b"runtime-out\n", b"", False, False, None)


@dataclass
class Fixture:
    database: SqliteDatabase
    store: SkillPackageStore
    approvals: ApprovalStore
    policy: PolicyService
    engine: PolicyEngine
    package: SkillPackageRecord
    profile: EvaluationProfile
    seccomp: Path
    evaluation: object
    approval: ApprovalRecord
    roots: ProjectRootStore
    quarantine: Path
    project_root: Path | None = None
    grant_id: str | None = None


def _policy_document(
    *,
    version: str = "runtime-test-v1",
    allow_install: bool = True,
    allow_invoke: bool = True,
    allow_grant: bool = True,
    allow_skill_ceiling: bool = True,
    allow_project_read: bool = True,
) -> dict[str, object]:
    rules: list[dict[str, str]] = []
    if allow_install:
        rules.append(
            {
                "id": "user-install",
                "principal": "user",
                "action": "skill.install",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    if allow_invoke:
        rules.append(
            {
                "id": "user-invoke",
                "principal": "user",
                "action": "skill.invoke",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    if allow_grant:
        rules.append(
            {
                "id": "grant-allow",
                "principal": "agent:operator",
                "action": "skill.grant_capability",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    if allow_skill_ceiling:
        rules.append(
            {
                "id": "skill-read-ceiling",
                "principal": f"skill:{NAME}@{VERSION}",
                "action": "project.read",
                "resource": f"skill:{NAME}@{VERSION}",
                "effect": "allow",
            }
        )
    if allow_project_read:
        rules.append(
            {
                "id": "operator-project-read",
                "principal": "agent:operator",
                "action": "project.read",
                "resource": "project:demo",
                "effect": "allow",
            }
        )
    return {"version": version, "default": "deny", "rules": rules}


def _write_package(
    tmp_path: Path,
    label: str,
    *,
    entrypoint: str | None = "scripts/run.sh",
    capabilities: list[str] | None = None,
    script: bytes | None = None,
) -> Path:
    skill_md = (
        f"---\nname: {NAME}\ndescription: Demo skill\n---\n# Demo\n{PACKAGE_TEXT_SENTINEL}\n"
    ).encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": NAME,
            "version": VERSION,
            "capabilities": capabilities if capabilities is not None else ["project.read"],
            "entrypoint": entrypoint,
        }
    ).encode()
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
        if entrypoint is not None:
            archive.writestr(
                entrypoint,
                script
                if script is not None
                else (f"#!/bin/sh\necho runtime-out\necho {SCRIPT_SENTINEL} >&2\n").encode(),
            )
    return path


def _evaluation_draft(
    package: SkillPackageRecord,
    profile: EvaluationProfile,
    *,
    result: str = "passed",
    reason: str | None = None,
    entrypoint: str = "scripts/run.sh",
) -> EvaluationDraft:
    return EvaluationDraft(
        package_id=package.package_id,
        package_hash=package.package_hash,
        skill_name=NAME,
        version=VERSION,
        entrypoint_sha256=hashlib.sha256(entrypoint.encode()).hexdigest(),
        harness_version=EVALUATION_HARNESS_VERSION,
        validator_version=VALIDATOR_VERSION,
        image_digest=profile.image_digest,
        seccomp_profile_hash=profile.seccomp_profile_hash,
        sandbox_profile_version=profile.sandbox_profile_version,
        result="passed" if result == "passed" else "failed",  # type: ignore[arg-type]
        reason_code=None if result == "passed" else reason,  # type: ignore[arg-type]
        exit_code=0 if result == "passed" else 1,
        timed_out=False,
        truncated=False,
        duration_ms=1,
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        stdout_bytes=0,
        stderr_bytes=0,
    )


def _quarantine(
    store: SkillPackageStore,
    quarantine: Path,
    package_path: Path,
) -> SkillPackageRecord:
    package, _report = quarantine_and_validate(package_path, quarantine, store, actor="test")
    return package


def _setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    policy_document: dict[str, object] | None = None,
    package_script: bytes | None = None,
    capabilities: list[str] | None = None,
    entrypoint: str | None = "scripts/run.sh",
    project: bool = False,
    grant: bool = True,
    grant_ttl_ms: int = 30 * DAY_MS,
) -> Fixture:
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)
    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EIS_T2_SECCOMP", str(seccomp))
    database = SqliteDatabase(tmp_path / "db" / "eis.sqlite3")
    store = SkillPackageStore(database)
    approvals = ApprovalStore(database)
    profile = evaluation_profile_from_config(IMAGE, seccomp)
    quarantine = tmp_path / "skill-quarantine"
    package = _quarantine(
        store,
        quarantine,
        _write_package(
            tmp_path,
            "package",
            entrypoint=entrypoint,
            capabilities=capabilities,
            script=package_script,
        ),
    )
    engine = PolicyEngine(Policy.from_dict(policy_document or _policy_document()))
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    evaluation = store.record_evaluation(_evaluation_draft(package, profile), actor="test")
    request = request_executable_activation_approval(
        store,
        approvals,
        service,
        engine,
        package.package_id,
        approved_capabilities=tuple(capabilities or ("project.read",)),
        requester="agent:operator",
    )
    approve_skill_activation_approval(
        store, approvals, service, engine, request.approval_id, request.request_digest
    )
    activate_executable_skill_approval(
        store,
        approvals,
        service,
        engine,
        request.approval_id,
        request.request_digest,
        requester="agent:operator",
    )
    approval = approvals.get(request.approval_id)
    assert approval is not None and approval.status == "consumed"
    grant_id: str | None = None
    if grant:
        grant_record = grant_skill_capabilities(
            store,
            service,
            engine,
            package.package_id,
            principal="agent:operator",
            approved=tuple(capabilities or ("project.read",)),
            ttl_ms=grant_ttl_ms,
            actor="test",
        )
        grant_id = grant_record.grant_id
    roots = ProjectRootStore(database)
    project_root: Path | None = None
    if project:
        project_root = tmp_path / "project"
        project_root.mkdir()
        (project_root / "project.txt").write_text(f"{PROJECT_SENTINEL}\n", encoding="utf-8")
        (project_root / ".env").write_text(f"SECRET={SECRET_SENTINEL}\n", encoding="utf-8")
        (project_root / ".git").mkdir()
        (project_root / ".git" / "config").write_text("secret-config\n", encoding="utf-8")
        (project_root / "keys").mkdir()
        (project_root / "keys" / "private.pem").write_text("key\n", encoding="utf-8")
        (project_root / "runtime.sqlite3").write_bytes(b"database-bytes")
        roots.register("demo", project_root, actor="test")
    return Fixture(
        database,
        store,
        approvals,
        service,
        engine,
        package,
        profile,
        seccomp,
        evaluation,
        approval,
        roots,
        quarantine,
        project_root,
        grant_id,
    )


def _invoke(fx: Fixture, backend: FakeBackend, **kwargs: object):
    options: dict[str, object] = {
        "principal": "agent:operator",
        "backend": backend,
        "actor": "test",
    }
    options.update(kwargs)
    return invoke_executable_skill(
        fx.store,
        fx.policy,
        fx.engine,
        fx.roots,
        fx.quarantine,
        fx.package.package_id,
        **options,  # type: ignore[arg-type]
    )


def _rows(database: SqliteDatabase, table: str) -> list[dict[str, object]]:
    with database.connect() as connection:
        return [dict(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")]


def _database_text(database: SqliteDatabase, *, exclude: tuple[str, ...] = ()) -> str:
    parts: list[str] = []
    with database.connect() as connection:
        tables = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
            if str(row[0]) not in exclude
        ]
        for table in tables:
            try:
                rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
            except sqlite3.DatabaseError:
                continue
            parts.append(f"{table}:{repr([tuple(row) for row in rows])}")
    return "\n".join(parts)


def _audit_events(database: SqliteDatabase) -> list[tuple[str, dict[str, object]]]:
    return [
        (str(row["event_type"]), json.loads(str(row["payload_json"])))
        for row in _rows(database, "audit_events")
    ]


def _assert_safe(text: str, tmp_path: Path) -> None:
    for marker in (
        PACKAGE_TEXT_SENTINEL,
        SCRIPT_SENTINEL,
        CLI_SENTINEL,
        PROJECT_SENTINEL,
        SECRET_SENTINEL,
        "scripts/run.sh",
        str(tmp_path),
    ):
        assert marker not in text


def test_invocation_success_records_content_free_start_and_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path, monkeypatch)
    raw_stdout = b"untrusted-" + SCRIPT_SENTINEL.encode()
    raw_stderr = b"error-" + SCRIPT_SENTINEL.encode()
    seen: dict[str, object] = {}

    def inspect(request: SandboxRequest) -> None:
        root = request.project_root
        seen["argv"] = request.argv
        seen["profile_id"] = request.profile_id
        seen["env"] = dict(request.env)
        seen["writable"] = request.writable_copy
        seen["timeout"] = request.timeout_seconds
        seen["output_cap"] = request.output_cap_bytes
        seen["cpu"] = request.cpu_limit
        seen["memory"] = request.memory_limit
        seen["pids"] = request.pids_limit
        seen["harness"] = (root / HARNESS_DIR_NAME / "run.sh").is_file()
        seen["entry"] = (root / HARNESS_DIR_NAME / "entrypoint").read_text(encoding="utf-8")
        seen["package"] = (root / "scripts" / "run.sh").is_file()

    backend = FakeBackend(
        result=SandboxResult("success", 0, raw_stdout, raw_stderr, False, False, None),
        on_run=inspect,
    )
    record = _invoke(fx, backend)

    assert record.status == "completed"
    assert record.reason_code == "completed"
    assert record.exit_code == 0
    assert record.package_id == fx.package.package_id
    assert record.package_hash == fx.package.package_hash
    assert record.evaluation_id == fx.evaluation.evaluation_id  # type: ignore[attr-defined]
    assert record.approval_id == fx.approval.approval_id
    assert record.principal == "agent:operator"
    assert record.project_id is None
    assert record.policy_decision_id
    assert (
        record.effective_capability_hash
        == hashlib.sha256(
            json.dumps(
                {"capabilities": ["project.read"]},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
    )
    assert record.stdout_sha256 == hashlib.sha256(raw_stdout).hexdigest()
    assert record.stderr_sha256 == hashlib.sha256(raw_stderr).hexdigest()
    assert record.stdout_bytes == len(raw_stdout)
    assert record.stderr_bytes == len(raw_stderr)
    assert record.ended_at_ms is not None and record.ended_at_ms >= record.started_at_ms
    assert record.duration_ms is not None and 0 <= record.duration_ms <= 3_600_000
    assert len(backend.requests) == 1
    assert seen["argv"] == FIXED_HARNESS_ARGV
    assert seen["profile_id"] == SANDBOX_PROFILE_VERSION
    assert seen["env"] == {"PYTHONDONTWRITEBYTECODE": "1"}
    assert seen["writable"] is False
    assert seen["timeout"] == SKILL_EXECUTION_TIMEOUT_SECONDS
    assert seen["output_cap"] == SKILL_EXECUTION_OUTPUT_CAP_BYTES
    assert seen["cpu"] == SKILL_EXECUTION_CPU_LIMIT
    assert seen["memory"] == SKILL_EXECUTION_MEMORY_LIMIT
    assert seen["pids"] == SKILL_EXECUTION_PIDS_LIMIT
    assert seen["harness"] is True and seen["entry"] == "scripts/run.sh"
    assert seen["package"] is True

    rows = _rows(fx.database, "skill_execution_events")
    assert sorted(row["phase"] for row in rows) == ["started", "terminated"]
    assert rows[0]["status"] == "running" and rows[1]["status"] == "completed"
    events = _audit_events(fx.database)
    names = [name for name, _payload in events]
    assert names.index("skill_execution_started") < names.index("skill_execution_terminated")
    assert any(
        item["effect"] == "allow"
        and item["principal"] == "user"
        and item["action"] == "skill.invoke"
        and item["resource"] == f"skill:{NAME}@{VERSION}"
        for item in _rows(fx.database, "policy_decisions")
    )
    assert fx.store.get_active_pointer(NAME) is not None
    assert fx.store.get_package(fx.package.package_id).status == "quarantined"
    text = _database_text(fx.database)
    _assert_safe(text, tmp_path)
    assert "untrusted-" not in text
    assert "error-" not in text
    for side_effect_table in (
        "tasks",
        "task_plans",
        "task_plan_steps",
        "execution_runs",
        "skill_invocations",
    ):
        assert _rows(fx.database, side_effect_table) == []
    assert AuditChainStore(fx.database).status().ok


def test_project_context_uses_registered_filtered_copy_without_host_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path, monkeypatch, project=True)
    assert fx.project_root is not None
    host_before = {
        path.relative_to(fx.project_root).as_posix(): path.read_bytes()
        for path in sorted(fx.project_root.rglob("*"))
        if path.is_file()
    }
    seen: dict[str, object] = {}

    def inspect(request: SandboxRequest) -> None:
        root = request.project_root
        seen["files"] = sorted(
            path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
        )
        seen["project"] = (root / "project.txt").read_text(encoding="utf-8")
        seen["root"] = root
        (root / "generated-in-disposable-copy.txt").write_text("untrusted", encoding="utf-8")

    backend = FakeBackend(on_run=inspect)
    record = _invoke(fx, backend, project_id="demo")
    assert record.status == "completed"
    assert record.project_id == "demo"
    files = seen["files"]
    assert isinstance(files, list)
    assert "project.txt" in files
    assert "scripts/run.sh" in files and f"{HARNESS_DIR_NAME}/run.sh" in files
    for excluded in (".env", ".git/config", "keys/private.pem", "runtime.sqlite3"):
        assert excluded not in files
    assert seen["project"] == f"{PROJECT_SENTINEL}\n"
    host_after = {
        path.relative_to(fx.project_root).as_posix(): path.read_bytes()
        for path in sorted(fx.project_root.rglob("*"))
        if path.is_file()
    }
    assert host_after == host_before
    assert not (fx.project_root / "generated-in-disposable-copy.txt").exists()
    db_text = _database_text(fx.database, exclude=("project_roots",))
    assert str(fx.project_root) not in db_text
    _assert_safe(db_text, tmp_path)
    assert [row for row in _rows(fx.database, "skill_execution_events")]
    assert all(
        str(fx.project_root) not in json.dumps(payload)
        for _name, payload in _audit_events(fx.database)
    )


def test_project_scope_policy_and_registry_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    denied = _setup(
        tmp_path / "denied",
        monkeypatch,
        project=True,
        policy_document=_policy_document(allow_project_read=False),
    )
    wrong_root = _setup(tmp_path / "registry", monkeypatch, project=True)
    backend = FakeBackend()
    for fx, project_id, expected in (
        (denied, "demo", "invocation_denied_policy"),
        (wrong_root, "missing", "project_not_registered"),
        (wrong_root, "../escape", "invalid_project_id"),
    ):
        with pytest.raises(SkillRuntimeError) as excinfo:
            _invoke(fx, backend, project_id=project_id)
        assert excinfo.value.code == expected
        assert backend.requests == []
        assert _rows(fx.database, "skill_execution_events") == []


def test_default_deny_missing_bindings_and_inadequate_backend_never_invoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    denied = _setup(
        tmp_path / "invoke-denied",
        monkeypatch,
        policy_document=_policy_document(allow_invoke=False),
    )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(denied, backend)
    assert excinfo.value.code == "invocation_denied_policy"

    ungranted = _setup(tmp_path / "ungranted", monkeypatch, grant=False)
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(ungranted, backend)
    assert excinfo.value.code == "grant_required"
    declarative_path = _write_package(tmp_path, "declarative", entrypoint=None, capabilities=[])
    declarative = _quarantine(ungranted.store, tmp_path / "declarative-q", declarative_path)
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(
            replace(ungranted, package=declarative, quarantine=tmp_path / "declarative-q"),
            backend,
        )
    assert excinfo.value.code == "invocation_denied_not_executable"

    for field_name in (
        "immutable_image",
        "non_root",
        "no_network",
        "read_only_rootfs",
        "read_only_project_mount",
        "capabilities_dropped",
        "no_new_privileges",
        "seccomp",
        "pids_limit",
        "resource_limits",
        "disposable_copy",
    ):
        caps = replace(GOOD_CAPS, **{field_name: False})
        inadequate = FakeBackend(capabilities_value=caps)
        with pytest.raises(SkillRuntimeError) as excinfo:
            _invoke(ungranted, inadequate)
        assert excinfo.value.code == "t2_unavailable", field_name
        assert inadequate.requests == []
    for caps in (
        replace(GOOD_CAPS, platform="windows"),
        replace(GOOD_CAPS, engine=""),
    ):
        inadequate = FakeBackend(capabilities_value=caps)
        with pytest.raises(SkillRuntimeError) as excinfo:
            _invoke(ungranted, inadequate)
        assert excinfo.value.code == "t2_unavailable"
        assert inadequate.requests == []

    missing_t2 = _setup(tmp_path / "no-t2", monkeypatch)
    monkeypatch.delenv("EIS_T2_IMAGE")
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(missing_t2, backend)
    assert excinfo.value.code == "t2_unavailable"
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)

    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(ungranted, backend, principal="skill:demo-skill@1.0.0")
    assert excinfo.value.code == "invalid_principal"
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(ungranted, backend, principal="agent:other")
    assert excinfo.value.code == "grant_required"
    assert backend.requests == []
    assert all(
        _rows(fx.database, "skill_execution_events") == [] for fx in (denied, ungranted, missing_t2)
    )


def test_stale_evaluation_profile_pointer_grant_policy_and_approval_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()

    stale_eval = _setup(tmp_path / "stale-eval", monkeypatch)
    with stale_eval.database.connect() as connection:
        connection.execute("DROP TRIGGER skill_evaluations_no_delete")
        connection.execute(
            "DELETE FROM skill_evaluations WHERE id = ?",
            (stale_eval.evaluation.evaluation_id,),  # type: ignore[attr-defined]
        )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(stale_eval, backend)
    assert excinfo.value.code == "evaluation_required"

    failed_eval = _setup(tmp_path / "failed-eval", monkeypatch)
    with failed_eval.database.connect() as connection:
        connection.execute("DROP TRIGGER skill_evaluations_no_update")
        connection.execute(
            "UPDATE skill_evaluations SET result = 'failed', reason_code = 'nonzero_exit' "
            "WHERE id = ?",
            (failed_eval.evaluation.evaluation_id,),  # type: ignore[attr-defined]
        )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(failed_eval, backend)
    assert excinfo.value.code == "evaluation_not_passed"

    profile_changed = _setup(tmp_path / "profile-changed", monkeypatch)
    profile_changed.seccomp.write_text('{"changed":true}', encoding="utf-8")
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(profile_changed, backend)
    assert excinfo.value.code == "evaluation_required"

    image_changed = _setup(tmp_path / "image-changed", monkeypatch)
    monkeypatch.setenv("EIS_T2_IMAGE", "docker.io/library/alpine@sha256:" + "b" * 64)
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(image_changed, backend)
    assert excinfo.value.code == "evaluation_required"
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)

    deactivated = _setup(tmp_path / "deactivated", monkeypatch)
    deactivate_skill(deactivated.store, NAME, actor="test")
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(deactivated, backend)
    assert excinfo.value.code == "skill_not_active"

    expired_grant = _setup(tmp_path / "expired-grant", monkeypatch, grant_ttl_ms=1000)
    with expired_grant.database.connect() as connection:
        expires = connection.execute(
            "SELECT expires_at FROM skill_grants WHERE id = ?",
            (expired_grant.grant_id,),
        ).fetchone()[0]
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(expired_grant, backend, now_ms=int(expires) + 1)
    assert excinfo.value.code == "grant_expired"

    revoked_grant = _setup(tmp_path / "revoked-grant", monkeypatch)
    assert revoked_grant.grant_id is not None
    revoke_skill_grant(
        revoked_grant.store, revoked_grant.policy, revoked_grant.grant_id, actor="test"
    )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(revoked_grant, backend)
    assert excinfo.value.code == "grant_required"
    assert (
        effective_capabilities(revoked_grant.store, revoked_grant.engine, NAME, "agent:operator")
        == frozenset()
    )

    policy_changed = _setup(tmp_path / "policy-changed", monkeypatch)
    new_engine = PolicyEngine(Policy.from_dict(_policy_document(version="runtime-test-v2")))
    new_policy = PolicyService(new_engine, SqlitePolicyDecisionSink(policy_changed.database))
    with pytest.raises(SkillRuntimeError) as excinfo:
        invoke_executable_skill(
            policy_changed.store,
            new_policy,
            new_engine,
            policy_changed.roots,
            policy_changed.quarantine,
            policy_changed.package.package_id,
            principal="agent:operator",
            backend=backend,
            actor="test",
        )
    assert excinfo.value.code == "approval_policy_changed"

    expired_approval = _setup(tmp_path / "expired-approval", monkeypatch)
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(expired_approval, backend, now_ms=expired_approval.approval.expires_at_ms + 1)
    assert excinfo.value.code == "approval_expired"

    missing_approval = _setup(tmp_path / "missing-approval", monkeypatch)
    with missing_approval.database.connect() as connection:
        connection.execute("DROP TRIGGER approvals_no_delete")
        connection.execute(
            "DELETE FROM approvals WHERE id = ?", (missing_approval.approval.approval_id,)
        )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(missing_approval, backend)
    assert excinfo.value.code == "activation_approval_required"

    tampered_approval = _setup(tmp_path / "tampered-approval", monkeypatch)
    with tampered_approval.database.connect() as connection:
        connection.execute("DROP TRIGGER approvals_binding_immutable")
        connection.execute(
            "UPDATE approvals SET request_digest = ? WHERE id = ?",
            ("0" * 64, tampered_approval.approval.approval_id),
        )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(tampered_approval, backend)
    assert excinfo.value.code == "stored_approval_binding_invalid"

    replay = _setup(tmp_path / "replay", monkeypatch)
    second = _quarantine(
        replay.store,
        tmp_path / "second-quarantine",
        _write_package(tmp_path, "second", script=b"#!/bin/sh\necho second\n"),
    )
    replay.store.record_evaluation(_evaluation_draft(second, replay.profile), actor="test")
    replay_request = request_executable_activation_approval(
        replay.store,
        replay.approvals,
        replay.policy,
        replay.engine,
        second.package_id,
        approved_capabilities=("project.read",),
        requester="agent:operator",
    )
    approve_skill_activation_approval(
        replay.store,
        replay.approvals,
        replay.policy,
        replay.engine,
        replay_request.approval_id,
        replay_request.request_digest,
    )
    activate_executable_skill_approval(
        replay.store,
        replay.approvals,
        replay.policy,
        replay.engine,
        replay_request.approval_id,
        replay_request.request_digest,
        requester="agent:operator",
    )
    with pytest.raises(SkillRuntimeError) as excinfo:
        _invoke(replay, backend)
    assert excinfo.value.code == "skill_not_active"

    assert backend.requests == []
    for fx in (
        stale_eval,
        failed_eval,
        profile_changed,
        image_changed,
        deactivated,
        expired_grant,
        revoked_grant,
        policy_changed,
        expired_approval,
        missing_approval,
        tampered_approval,
        replay,
    ):
        assert _rows(fx.database, "skill_execution_events") == []


def test_audit_failure_broken_chain_and_crash_recovery_never_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "start-fail", monkeypatch)
    backend = FakeBackend()
    original_append = fx.store._chain.append_in  # type: ignore[attr-defined]

    def fail_start(connection: object, **kwargs: object) -> object:
        if kwargs.get("event_type") == "skill_execution_started":
            raise AuditIntegrityError("audit unavailable")
        return original_append(connection, **kwargs)

    monkeypatch.setattr(fx.store._chain, "append_in", fail_start)
    with pytest.raises(AuditIntegrityError):
        _invoke(fx, backend)
    assert backend.requests == []
    assert _rows(fx.database, "skill_execution_events") == []
    monkeypatch.setattr(fx.store._chain, "append_in", original_append)

    broken = _setup(tmp_path / "broken", monkeypatch)
    with broken.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    broken_backend = FakeBackend()
    with pytest.raises(AuditIntegrityError):
        _invoke(broken, broken_backend)
    assert broken_backend.requests == []
    assert _rows(broken.database, "skill_execution_events") == []

    terminal_fail = _setup(tmp_path / "terminal-fail", monkeypatch)
    terminal_backend = FakeBackend(
        result=SandboxResult("success", 0, b"done", b"", False, False, None)
    )
    original_terminal_append = terminal_fail.store._chain.append_in  # type: ignore[attr-defined]

    def fail_terminal(connection: object, **kwargs: object) -> object:
        if kwargs.get("event_type") == "skill_execution_terminated":
            raise AuditIntegrityError("audit unavailable")
        return original_terminal_append(connection, **kwargs)

    monkeypatch.setattr(terminal_fail.store._chain, "append_in", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        _invoke(terminal_fail, terminal_backend)
    assert len(terminal_backend.requests) == 1
    rows = _rows(terminal_fail.database, "skill_execution_events")
    assert len(rows) == 1 and rows[0]["phase"] == "started" and rows[0]["status"] == "running"
    start_record = terminal_fail.store.get_skill_execution(str(rows[0]["invocation_id"]))
    assert start_record is not None and start_record.status == "running"
    monkeypatch.setattr(terminal_fail.store._chain, "append_in", original_terminal_append)
    reconciled = reconcile_unverified_executions(terminal_fail.store, actor="test")
    assert len(reconciled) == 1
    assert reconciled[0].status == "execution_unverified"
    assert reconciled[0].reason_code == "execution_unverified"
    assert reconciled[0].exit_code is None
    assert reconciled[0].stdout_sha256 is None and reconciled[0].stderr_sha256 is None
    assert len(terminal_backend.requests) == 1
    assert len(_rows(terminal_fail.database, "skill_execution_events")) == 2
    assert reconcile_unverified_executions(terminal_fail.store, actor="test") == ()
    assert len(terminal_backend.requests) == 1
    assert len(_rows(terminal_fail.database, "skill_execution_events")) == 2

    exception_fx = _setup(tmp_path / "backend-error", monkeypatch)
    exception_backend = FakeBackend(error=RuntimeError(f"boom {SCRIPT_SENTINEL} {CLI_SENTINEL}"))
    uncertain = _invoke(exception_fx, exception_backend)
    assert uncertain.status == "execution_unverified"
    assert uncertain.reason_code == "execution_unverified"
    assert uncertain.exit_code is None
    assert len(exception_backend.requests) == 1
    assert _assert_safe(_database_text(exception_fx.database), tmp_path) is None
    assert reconcile_unverified_executions(exception_fx.store, actor="test") == ()
    assert len(exception_backend.requests) == 1
    assert AuditChainStore(exception_fx.database).status().ok


def test_failed_and_truncated_output_is_bounded_and_content_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "nonzero", monkeypatch)
    nonzero = _invoke(
        fx,
        FakeBackend(
            result=SandboxResult("failed", 137, b"raw", b"err", False, False, "nonzero_exit")
        ),
    )
    assert nonzero.status == "failed"
    assert nonzero.reason_code == "nonzero_exit"
    assert nonzero.exit_code == 137
    assert nonzero.stdout_bytes == 3

    overflow_fx = _setup(tmp_path / "overflow", monkeypatch)
    overflow_prefix = b"RAW_TRUNCATED_SENTINEL_"
    raw_overflow = overflow_prefix + b"x" * (
        SKILL_EXECUTION_OUTPUT_CAP_BYTES - len(overflow_prefix)
    )
    overflow = _invoke(
        overflow_fx,
        FakeBackend(
            result=SandboxResult(
                "failed",
                0,
                raw_overflow + b"TAIL_MARKER_SENTINEL" * 2,
                b"ERR_TRUNCATED_SENTINEL" + b"y" * 78,
                True,
                False,
                "output_truncated",
            )
        ),
    )
    assert overflow.status == "failed"
    assert overflow.reason_code == "output_truncated"
    assert overflow.stdout_bytes == SKILL_EXECUTION_OUTPUT_CAP_BYTES
    assert overflow.stderr_bytes == 100
    assert overflow.stdout_sha256 == hashlib.sha256(raw_overflow).hexdigest()
    db_text = _database_text(overflow_fx.database)
    assert "RAW_TRUNCATED_SENTINEL" not in db_text
    assert "TAIL_MARKER_SENTINEL" not in db_text
    assert "ERR_TRUNCATED_SENTINEL" not in db_text
    assert AuditChainStore(overflow_fx.database).status().ok


def test_restart_append_only_migration_and_wheel_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _setup(tmp_path / "restart", monkeypatch)
    backend = FakeBackend()
    record = _invoke(fx, backend)
    reopened = SkillPackageStore(SqliteDatabase(fx.database.path))
    assert reopened.get_skill_execution(record.invocation_id) == record
    assert reopened.list_skill_executions() == (record,)
    assert AuditChainStore(reopened._database).status().ok

    with fx.database.connect() as connection:
        first = connection.execute(
            "SELECT id FROM skill_execution_events ORDER BY rowid LIMIT 1"
        ).fetchone()
        assert first is not None
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute(
                "UPDATE skill_execution_events SET status = 'failed' WHERE id = ?",
                (first["id"],),
            )
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute("DELETE FROM skill_execution_events WHERE id = ?", (first["id"],))
        connection.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="terminal requires matching start"):
            connection.execute(
                """
                INSERT INTO skill_execution_events
                    (id, invocation_id, phase, skill_name, version, package_id,
                     package_hash, evaluation_id, approval_id, principal, project_id,
                     effective_capability_hash, policy_decision_id, policy_version,
                     policy_hash, harness_version, validator_version, image_digest,
                     seccomp_profile_hash, sandbox_profile_version, entrypoint_sha256,
                     status, reason_code, started_at, ended_at, duration_ms, exit_code,
                     stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes)
                VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, 'failed', 'nonzero_exit', 1, 2, 1, 1, ?, ?, 0, 0)
                """,
                (
                    "sxe_" + "0" * 32,
                    "run_" + "1" * 32,
                    NAME,
                    VERSION,
                    fx.package.package_id,
                    fx.package.package_hash,
                    fx.evaluation.evaluation_id,  # type: ignore[attr-defined]
                    fx.approval.approval_id,
                    "agent:operator",
                    record.effective_capability_hash,
                    record.policy_decision_id,
                    record.policy_version,
                    record.policy_hash,
                    record.harness_version,
                    record.validator_version,
                    record.image_digest,
                    record.seccomp_profile_hash,
                    record.sandbox_profile_version,
                    record.entrypoint_sha256,
                    hashlib.sha256(b"").hexdigest(),
                    hashlib.sha256(b"").hexdigest(),
                ),
            )
        connection.rollback()

    legacy = SqliteDatabase(tmp_path / "legacy.sqlite3")
    config = Config()
    config.set_main_option("script_location", str(ROOT / "src" / "eis" / "storage" / "migrations"))
    engine = create_engine(f"sqlite+pysqlite:///{legacy.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0024_skill_approval_gate")
        with legacy.connect() as connection:
            assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
                "0024_skill_approval_gate"
            )
        engine.dispose()
        engine = create_engine(f"sqlite+pysqlite:///{legacy.path.as_posix()}")
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        with legacy.connect() as connection:
            assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
                "0029_specialist_review_records"
            )
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            assert "skill_execution_events" in tables
            triggers = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
            }
            assert {
                "skill_execution_events_no_update",
                "skill_execution_events_no_delete",
                "skill_execution_events_terminal_requires_start",
            } <= triggers
    finally:
        engine.dispose()

    verify_wheel = (ROOT / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "0025_skill_execution_runtime.py" in verify_wheel
    assert "eis/core/skill_runtime.py" in verify_wheel


def test_cli_invoke_and_list_are_safe_and_orphans_become_unverified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    data_root = tmp_path / "data"
    monkeypatch.setenv("EIS_DATA_DIR", str(data_root))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    fx = _setup(
        data_root,
        monkeypatch,
        package_script=b"#!/bin/sh\necho " + CLI_SENTINEL.encode() + b"\n",
    )
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy_document()), encoding="utf-8")
    raw = b"cli-output-" + CLI_SENTINEL.encode()
    fake = FakeBackend(result=SandboxResult("success", 0, raw, b"", False, False, None))
    monkeypatch.setattr("eis.cli.build_t2_evaluation_backend", lambda config: (fake, fx.profile))
    invoked = runner.invoke(
        app,
        [
            "skill",
            "invoke",
            fx.package.package_id,
            "--principal",
            "agent:operator",
            "--policy-file",
            str(policy_file),
        ],
    )
    assert invoked.exit_code == 0, invoked.output
    assert "status=completed" in invoked.output
    assert "reason=completed" in invoked.output
    assert f"stdout_sha256={hashlib.sha256(raw).hexdigest()}" in invoked.output
    _assert_safe(invoked.output, tmp_path)
    assert "cli-output" not in invoked.output
    assert CLI_SENTINEL not in caplog.text
    _assert_safe(_database_text(fx.database), tmp_path)
    assert "cli-output" not in _database_text(fx.database)

    listed = runner.invoke(app, ["skill", "executions"])
    assert listed.exit_code == 0, listed.output
    assert "status=completed" in listed.output
    _assert_safe(listed.output, tmp_path)

    denied = runner.invoke(
        app,
        [
            "skill",
            "invoke",
            "../outside",
            "--principal",
            "agent:operator",
            "--policy-file",
            str(policy_file),
        ],
    )
    assert denied.exit_code == 1
    assert "invalid_identifier" in denied.output
    _assert_safe(denied.output, tmp_path)
    assert "invoke" not in caplog.text.lower() or CLI_SENTINEL not in caplog.text

    crashed = _setup(tmp_path / "crashed", monkeypatch)
    crash_backend = FakeBackend()
    original_append = crashed.store._chain.append_in  # type: ignore[attr-defined]

    def fail_terminal(connection: object, **kwargs: object) -> object:
        if kwargs.get("event_type") == "skill_execution_terminated":
            raise AuditIntegrityError("audit unavailable")
        return original_append(connection, **kwargs)

    monkeypatch.setattr(crashed.store._chain, "append_in", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        _invoke(crashed, crash_backend)
    with crashed.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM skill_execution_events").fetchone()[0] == 1
    # Run the listing CLI against the crashed database; the orphan start must
    # become execution_unverified without invoking the backend again.
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "crashed"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "crashed-config"))
    crashed_reconciled = runner.invoke(app, ["skill", "executions"])
    assert crashed_reconciled.exit_code == 0, crashed_reconciled.output
    assert "status=execution_unverified" in crashed_reconciled.output
    assert "reason=execution_unverified" in crashed_reconciled.output
    assert len(crash_backend.requests) == 1
    with crashed.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM skill_execution_events").fetchone()[0] == 2


@pytest.mark.skipif(
    not HOSTED_T2,
    reason="real T2 executable skill invocation runs in the hosted Linux t2-linux job",
)
def test_hosted_linux_real_t2_skill_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_t2_evaluation_config()
    assert config is not None
    backend, profile = build_t2_evaluation_backend(config)
    assert backend.capabilities.sufficient
    assert backend.capabilities.read_only_project_mount
    assert backend.capabilities.no_network and backend.capabilities.non_root
    assert backend.capabilities.read_only_rootfs and backend.capabilities.seccomp
    mutable = T2EvaluationConfig(
        engine="docker",
        image="docker.io/library/alpine:latest",
        seccomp_profile=config.seccomp_profile,
    )
    with pytest.raises(SkillEvaluationError):
        build_t2_evaluation_backend(mutable)
    monkeypatch.setenv("OPENAI_API_KEY", SECRET_SENTINEL)
    script = (
        "#!/bin/sh\n"
        "if touch /workspace/should-not-write 2>/dev/null; then "
        'echo "write=unexpected"; else echo "write=blocked"; fi\n'
        "if cat /workspace/.env 2>/dev/null | grep -q SECRET; then "
        'echo "dotenv=leaked"; else echo "dotenv=filtered"; fi\n'
        "if grep -q PROJECT_ONLY /workspace/project.txt 2>/dev/null; then "
        'echo "project=read"; else echo "project=missing"; fi\n'
        'echo "env=${OPENAI_API_KEY:-unset}:${EIS_T2_IMAGE:+leaked}"\n'
        "echo \"nets=$(ls /sys/class/net | tr '\\n' ',')\"\n"
        "echo t2-skill-runtime-ok\n"
        f'echo "{SCRIPT_SENTINEL}" >&2\n'
    ).encode()
    database = SqliteDatabase(tmp_path / "hosted.sqlite3")
    store = SkillPackageStore(database)
    approvals = ApprovalStore(database)
    quarantine = tmp_path / "quarantine"
    package = _quarantine(
        store,
        quarantine,
        _write_package(tmp_path, "hosted-runtime", script=script),
    )
    evaluation = evaluate_skill(
        store, quarantine, package.package_id, backend=backend, profile=profile, actor="test"
    )
    assert evaluation.result == "passed"
    engine = PolicyEngine(Policy.from_dict(_policy_document()))
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    request = request_executable_activation_approval(
        store,
        approvals,
        service,
        engine,
        package.package_id,
        approved_capabilities=("project.read",),
        requester="agent:operator",
    )
    approve_skill_activation_approval(
        store, approvals, service, engine, request.approval_id, request.request_digest
    )
    activate_executable_skill_approval(
        store,
        approvals,
        service,
        engine,
        request.approval_id,
        request.request_digest,
        requester="agent:operator",
    )
    grant_skill_capabilities(
        store,
        service,
        engine,
        package.package_id,
        principal="agent:operator",
        approved=("project.read",),
        ttl_ms=DAY_MS,
        actor="test",
    )
    project = tmp_path / "hosted-project"
    project.mkdir()
    (project / "project.txt").write_text("PROJECT_ONLY\n", encoding="utf-8")
    (project / ".env").write_text("SECRET=do-not-copy\n", encoding="utf-8")
    (project / "host-only.txt").write_text("unchanged\n", encoding="utf-8")
    host_before = {
        path.relative_to(project).as_posix(): path.read_bytes()
        for path in sorted(project.rglob("*"))
        if path.is_file()
    }
    roots = ProjectRootStore(database)
    roots.register("demo", project, actor="test")
    record = invoke_executable_skill(
        store,
        service,
        engine,
        roots,
        quarantine,
        package.package_id,
        principal="agent:operator",
        backend=backend,
        project_id="demo",
        actor="test",
    )
    expected_stdout = (
        b"write=blocked\ndotenv=filtered\nproject=read\nenv=unset:\nnets=lo,\nt2-skill-runtime-ok\n"
    )
    assert record.status == "completed"
    assert record.exit_code == 0
    assert record.stdout_bytes == len(expected_stdout)
    assert record.stdout_sha256 == hashlib.sha256(expected_stdout).hexdigest()
    assert record.stderr_sha256 == hashlib.sha256((SCRIPT_SENTINEL + "\n").encode()).hexdigest()
    assert record.image_digest == profile.image_digest
    assert record.seccomp_profile_hash == profile.seccomp_profile_hash
    assert not (project / "should-not-write").exists()
    assert {
        path.relative_to(project).as_posix(): path.read_bytes()
        for path in sorted(project.rglob("*"))
        if path.is_file()
    } == host_before
    text = _database_text(database, exclude=("project_roots",))
    for marker in (
        SCRIPT_SENTINEL,
        SECRET_SENTINEL,
        "t2-skill-runtime-ok",
        "PROJECT_ONLY",
        "project.txt",
        "scripts/run.sh",
        str(tmp_path),
    ):
        assert marker not in text
    assert all(
        "project.txt" not in json.dumps(payload) and str(tmp_path) not in json.dumps(payload)
        for _name, payload in _audit_events(database)
    )
    assert AuditChainStore(database).status().ok
