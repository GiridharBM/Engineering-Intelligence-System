# SPDX-License-Identifier: Apache-2.0

"""Bounded offline container-build verification with safe evidence (ADR-097).

No Docker/Podman daemon or approved container engine is available in this
environment; evidence below comes from fake-runner runs only.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from unittest import mock

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.execution import ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification import VerificationError, normalize_container_build
from eis.core.verification_runtime import (
    ContainerBuildConfig,
    PytestConfig,
    PytestVerifier,
    container_build_profile,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.verification import SqliteVerificationStore

runner = CliRunner()
PRIVATE = "CONTAINER-PRIVATE-SENTINEL"
IMAGE_ID = b"sha256:" + b"a" * 64 + b"\n"


class _BuildRunner:
    def __init__(
        self,
        iidfile: Path,
        *,
        payload: bytes = IMAGE_ID,
        write: bool = True,
        exit_code: int = 0,
        timed_out: bool = False,
        truncated: bool = False,
        error_code: str | None = None,
        on_run=None,
    ) -> None:
        self.iidfile = iidfile
        self.payload = payload
        self.write = write
        self.exit_code = exit_code
        self.timed_out = timed_out
        self.truncated = truncated
        self.error_code = error_code
        self.on_run = on_run
        self.calls: list[tuple[str, str, str]] = []

    def run_profile(self, project_id: str, profile_id: str, *, principal: str):
        self.calls.append((project_id, profile_id, principal))
        if self.on_run is not None:
            self.on_run()
        if self.write:
            self.iidfile.parent.mkdir(parents=True, exist_ok=True)
            self.iidfile.write_bytes(self.payload)
        return ExecutionResult(
            "run_" + "b" * 32,
            "failed" if self.exit_code else "success",
            self.exit_code,
            f"STEP 1/1 : {PRIVATE}\n".encode(),
            b"",
            self.truncated,
            self.timed_out,
            self.error_code,
        )


class _Fixture:
    def __init__(self, tmp_path: Path, *, allow: bool = True) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.engine = tmp_path / "docker.exe"
        self.engine.write_bytes(b"approved-container-engine")
        self.digest = hashlib.sha256(b"approved-container-engine").hexdigest()
        self.dockerfile = tmp_path / "Dockerfile"
        self.dockerfile.write_text(f"FROM alpine@sha256:{'b' * 64}\nRUN echo {PRIVATE}\n")
        self.database = SqliteDatabase(tmp_path / "eis.sqlite3")
        policy = Policy.from_dict(
            {
                "version": "m7-container-v1",
                "default": "deny",
                "rules": [
                    {
                        "id": "verify",
                        "principal": "agent:eis.primary",
                        "action": "project.verify",
                        "resource": "project:demo",
                        "effect": "allow" if allow else "deny",
                    }
                ],
            }
        )
        self.policy = PolicyService(PolicyEngine(policy), SqlitePolicyDecisionSink(self.database))
        self.store = SqliteVerificationStore(self.database)
        self.now = int(time.time() * 1000)
        self.config = ContainerBuildConfig(
            executable=self.engine,
            approved_sha256=self.digest,
            dockerfile=self.dockerfile,
            dockerfile_sha256=hashlib.sha256(self.dockerfile.read_bytes()).hexdigest(),
            base_image=f"docker.io/library/alpine@sha256:{'b' * 64}",
        )

    def verifier(self, machine: _BuildRunner, *, digest: str | None = None) -> PytestVerifier:
        def factory(_exe: Path, iid: Path) -> _BuildRunner:
            machine.iidfile = iid
            return machine

        return PytestVerifier(
            runner_factory=factory,
            policy=self.policy,
            store=self.store,
            config=PytestConfig(executable=self.engine, approved_sha256=digest or self.digest),
            runner_kind="container-build",
        )

    def run(self, machine: _BuildRunner, *, digest: str | None = None):
        return self.verifier(machine, digest=digest).run("demo", now_ms=self.now)


def test_container_build_normalizer_rejects_untrusted_evidence() -> None:
    assert normalize_container_build(IMAGE_ID).status == "passed"
    assert normalize_container_build(IMAGE_ID.decode()).total == 1
    bad = [
        b"",
        b"not-a-digest",
        b"sha256:" + b"c" * 63,
        b"sha256:" + b"G" * 64,
        IMAGE_ID + b"extra\n",
        b"x" * 513,
    ]
    for payload in bad:
        with pytest.raises(VerificationError):
            normalize_container_build(payload)


def test_container_build_profile_is_fixed_and_offline(tmp_path: Path) -> None:
    config = ContainerBuildConfig(
        executable=tmp_path / "docker",
        approved_sha256="a" * 64,
        dockerfile=tmp_path / "Dockerfile",
        dockerfile_sha256="b" * 64,
        base_image=f"alpine@sha256:{'c' * 64}",
    )
    profile = container_build_profile(config, tmp_path / "image-id.txt")
    assert profile.profile_id == "container-build"
    assert profile.argv == (
        str(tmp_path / "docker"),
        "build",
        "--pull=false",
        "--network=none",
        "--no-cache",
        "--progress=plain",
        "--file",
        str(tmp_path / "Dockerfile"),
        "--iidfile",
        str(tmp_path / "image-id.txt"),
        str(tmp_path),
    )
    assert "PUB_CACHE" not in profile.env_allowlist
    with pytest.raises(VerificationError):
        container_build_profile(
            ContainerBuildConfig(
                executable=Path("docker"),
                approved_sha256="a" * 64,
                dockerfile=tmp_path / "Dockerfile",
                dockerfile_sha256="b" * 64,
                base_image=f"alpine@sha256:{'c' * 64}",
            ),
            tmp_path / "image-id.txt",
        )
    with pytest.raises(VerificationError):
        container_build_profile(
            ContainerBuildConfig(
                executable=tmp_path / "docker",
                approved_sha256="a" * 64,
                dockerfile=tmp_path / "Dockerfile",
                dockerfile_sha256="b" * 64,
                base_image="alpine:latest",
            ),
            tmp_path / "image-id.txt",
        )


def test_container_build_verifier_evidence_mapping_and_privacy(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    machine = _BuildRunner(tmp_path / "unused.txt")
    record = fixture.run(machine)
    assert record.status == "completed" and record.reason_code == "tests_passed"
    assert record.scanner_id == "container-build" and record.profile_id == "container-build"
    assert "container_no_coverage_data" in (record.coverage.limitations if record.coverage else ())
    assert record.output_sha256 == hashlib.sha256(IMAGE_ID).hexdigest()
    tests = fixture.store.get_test_results(record.run_id)
    assert tests is not None and (tests.total, tests.passed) == (1, 1)
    assert machine.calls == [("demo", "container-build", "agent:eis.primary")]

    assert fixture.run(_BuildRunner(tmp_path / "x", write=False)).reason_code == "report_missing"
    assert fixture.run(_BuildRunner(tmp_path / "x", payload=b"bad")).reason_code == (
        "invalid_output"
    )
    assert fixture.run(_BuildRunner(tmp_path / "x", payload=b"x" * 600)).reason_code == (
        "output_too_large"
    )
    assert fixture.run(_BuildRunner(tmp_path / "x", exit_code=1)).reason_code == "runner_failed"
    assert fixture.run(_BuildRunner(tmp_path / "x", timed_out=True)).reason_code == "timeout"
    assert fixture.run(_BuildRunner(tmp_path / "x", truncated=True)).reason_code == (
        "output_truncated"
    )
    unavailable = fixture.run(_BuildRunner(tmp_path / "x", error_code="isolation_unavailable"))
    assert unavailable.status == "unavailable" and unavailable.reason_code == (
        "isolation_unavailable"
    )

    with sqlite3.connect(fixture.database.path) as connection:
        dumped = repr(connection.execute("SELECT * FROM verification_run_outcomes").fetchall())
        dumped += repr(connection.execute("SELECT * FROM verification_test_results").fetchall())
        dumped += repr(connection.execute("SELECT * FROM audit_events").fetchall())
    assert PRIVATE not in dumped


def test_container_build_identity_policy_cleanup_and_recovery(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    assert fixture.run(_BuildRunner(tmp_path / "x"), digest="c" * 64).reason_code == (
        "scanner_unapproved"
    )

    def replace_engine() -> None:
        fixture.engine.write_bytes(b"tampered-engine")

    assert fixture.run(_BuildRunner(tmp_path / "x", on_run=replace_engine)).reason_code == (
        "interpreter_changed"
    )
    fixture.engine.write_bytes(b"approved-container-engine")

    with mock.patch("eis.core.verification_runtime.shutil.rmtree"):
        assert fixture.run(_BuildRunner(tmp_path / "x")).reason_code == "cleanup_failed"

    denied = _Fixture(tmp_path / "denied", allow=False)
    machine = _BuildRunner(tmp_path / "x")
    assert denied.run(machine).reason_code == "policy_denied"
    assert machine.calls == []

    rollback = _Fixture(tmp_path / "rollback")
    AuditChainStore(rollback.database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": "x"},
    )
    with rollback.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        rollback.run(_BuildRunner(tmp_path / "x"))

    recovery = _Fixture(tmp_path / "recovery")
    original = SqliteVerificationStore.record_terminal

    def fail_terminal(self: SqliteVerificationStore, *args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    with mock.patch.object(SqliteVerificationStore, "record_terminal", fail_terminal):
        recovery_machine = _BuildRunner(tmp_path / "x")
        with pytest.raises(AuditIntegrityError):
            recovery.run(recovery_machine)
        assert len(recovery_machine.calls) == 1
    restarted = SqliteVerificationStore(recovery.database)
    running = restarted.list_runs()[0]
    assert running.status == "running"
    assert restarted.recover_unverified(running.run_id).status == "verification_unverified"
    assert len(recovery_machine.calls) == 1
    assert original is SqliteVerificationStore.record_terminal


def test_container_cli_requires_explicit_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    for name in (
        "EIS_CONTAINER_PATH",
        "EIS_CONTAINER_SHA256",
        "EIS_CONTAINER_DOCKERFILE",
        "EIS_CONTAINER_DOCKERFILE_SHA256",
        "EIS_CONTAINER_BASE_IMAGE",
    ):
        monkeypatch.delenv(name, raising=False)
    missing = runner.invoke(app, ["verify", "demo", "--scanner", "container"])
    assert missing.exit_code == 1
    assert "verification_error: scanner_unavailable" in missing.output

    settings = load_settings(require_provider=False)
    root = tmp_path / "project"
    root.mkdir()
    ProjectRootStore(
        default_database(settings),
        reserved_paths=(settings.data_dir, settings.config_dir),
    ).register("demo", root)
    dockerfile = root / "Dockerfile"
    dockerfile.write_text(f"FROM alpine@sha256:{'b' * 64}\n")
    engine = tmp_path / "docker"
    engine.write_bytes(b"approved-container-engine")
    monkeypatch.setenv("EIS_CONTAINER_PATH", str(engine))
    monkeypatch.setenv(
        "EIS_CONTAINER_SHA256", hashlib.sha256(b"approved-container-engine").hexdigest()
    )
    monkeypatch.setenv("EIS_CONTAINER_DOCKERFILE", str(dockerfile))
    monkeypatch.setenv(
        "EIS_CONTAINER_DOCKERFILE_SHA256", hashlib.sha256(dockerfile.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("EIS_CONTAINER_BASE_IMAGE", f"alpine@sha256:{'b' * 64}")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "version": "m7-container-cli-v1",
                "default": "deny",
                "rules": [
                    {
                        "id": "verify",
                        "principal": "agent:eis.primary",
                        "action": "project.verify",
                        "resource": "project:demo",
                        "effect": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["verify", "demo", "--scanner", "container", "--policy-file", str(policy_path)]
    )
    assert result.exit_code == 1
    assert "scanner=container-build" in result.output
    assert PRIVATE not in result.output


def test_container_migration_0038_to_0039_preserves_records(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    database = tmp_path / "upgrade.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0038_flutter_test_runner")
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO verification_runs "
                "(id, project_id, scanner_id, scanner_sha256, profile_id, principal, "
                "policy_decision_id, policy_version, policy_hash, max_output_bytes, "
                "timeout_seconds, started_at) VALUES "
                "('vrun_' || ? || ?, 'demo', 'flutter-test', ?, 'flutter-test', "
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
            "0039_container_build_runner"
        )
        assert (
            connection.execute(
                "SELECT scanner_id FROM verification_runs WHERE id = 'vrun_' || ? || ?",
                ("a" * 16, "a" * 16),
            ).fetchone()[0]
            == "flutter-test"
        )
        sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'verification_runs'"
        ).fetchone()[0]
        assert "'container-build'" in sql
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "eis/storage/migrations/versions/0039_container_build_runner.py" in verify_wheel
