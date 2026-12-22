# SPDX-License-Identifier: Apache-2.0

"""M4 T2 skill evaluation: evidence-only, bounded, consent-free, fail-closed."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import sys
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.sandbox import SandboxCapabilities, SandboxRequest, SandboxResult
from eis.core.skill_evaluation import (
    EVALUATION_CPU_LIMIT,
    EVALUATION_HARNESS_VERSION,
    EVALUATION_MEMORY_LIMIT,
    EVALUATION_OUTPUT_CAP_BYTES,
    EVALUATION_PIDS_LIMIT,
    EVALUATION_TIMEOUT_SECONDS,
    FIXED_HARNESS_ARGV,
    FIXED_HARNESS_SCRIPT,
    HARNESS_DIR_NAME,
    SANDBOX_PROFILE_VERSION,
    EvaluationProfile,
    SkillEvaluationError,
    T2EvaluationConfig,
    build_t2_evaluation_backend,
    evaluate_skill,
    evaluation_profile_from_config,
    load_t2_evaluation_config,
)
from eis.core.skill_grants import grant_skill_capabilities
from eis.core.skill_packages import (
    SkillPackageError,
    activate_skill,
    quarantine_and_validate,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.skills import SkillPackageStore

SENTINEL = "sentinel-secret-value"
IMAGE = "docker.io/library/alpine@sha256:" + "a" * 64
PROFILE = EvaluationProfile(
    image_digest="sha256:" + "a" * 64,
    seccomp_profile_hash="sha256:" + "b" * 64,
)
DAY_MS = 86_400_000
runner = CliRunner()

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

HOSTED_T2 = (
    sys.platform.startswith("linux")
    and bool(os.environ.get("EIS_T2_IMAGE"))
    and bool(os.environ.get("EIS_T2_SECCOMP"))
)


@dataclass
class FakeBackend:
    capabilities_value: SandboxCapabilities = GOOD_CAPS
    result: SandboxResult | None = None
    error: Exception | None = None
    requests: list[SandboxRequest] = field(default_factory=list)
    on_run: Callable[[SandboxRequest], None] | None = None

    @property
    def capabilities(self) -> SandboxCapabilities:
        return self.capabilities_value

    def run(self, request: SandboxRequest) -> SandboxResult:
        self.requests.append(request)
        if self.on_run is not None:
            self.on_run(request)
        if self.error is not None:
            raise self.error
        if self.result is not None:
            return self.result
        return SandboxResult("success", 0, b"t2-skill-eval-ok\n", b"", False, False, None)


def _skill_md() -> bytes:
    return f"---\nname: demo-skill\ndescription: Demo skill\n---\n# Demo\n{SENTINEL}\n".encode()


def _manifest(*, version: str, entrypoint: str | None, capabilities: list[str] | None) -> bytes:
    return json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": "demo-skill",
            "version": version,
            "capabilities": capabilities or ["project.read"],
            "entrypoint": entrypoint,
        }
    ).encode()


def _write_package(
    tmp_path: Path,
    label: str,
    *,
    entrypoint: str | None = "scripts/run.sh",
    script: bytes | None = None,
    version: str = "1.0.0",
    capabilities: list[str] | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", _skill_md())
        archive.writestr(
            "eis-manifest.json",
            _manifest(version=version, entrypoint=entrypoint, capabilities=capabilities),
        )
        if entrypoint is not None:
            archive.writestr(
                entrypoint,
                script
                if script is not None
                else f"#!/bin/sh\necho t2-skill-eval-ok\necho {SENTINEL} >&2\n".encode(),
            )
        for name, content in (extra_entries or {}).items():
            archive.writestr(name, content)
    return path


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, SkillPackageStore, Path]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SkillPackageStore(database)
    return database, store, tmp_path / "quarantine"


def _quarantine(store: SkillPackageStore, quarantine: Path, package: Path, *, actor: str = "test"):
    record, _report = quarantine_and_validate(package, quarantine, store, actor=actor)
    return record


def _file_map(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _database_text(database: SqliteDatabase) -> str:
    parts: list[str] = []
    with database.connect() as connection:
        tables = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        for table in tables:
            try:
                rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
            except sqlite3.DatabaseError:
                continue
            parts.append(f"{table}:{repr([tuple(row) for row in rows])}")
    return "\n".join(parts)


def test_evaluation_records_safe_evidence_and_fixed_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    package = _quarantine(store, quarantine, _write_package(tmp_path, "exec"))
    assert package.trust_class == "quarantined-executable"
    quarantine_before = _file_map(quarantine)
    monkeypatch.setenv("OPENAI_API_KEY", SENTINEL)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SENTINEL)

    seen: dict[str, object] = {}

    def inspect(request: SandboxRequest) -> None:
        root = request.project_root
        seen["root"] = root
        seen["harness"] = (root / HARNESS_DIR_NAME / "run.sh").read_text(encoding="utf-8")
        seen["entry"] = (root / HARNESS_DIR_NAME / "entrypoint").read_text(encoding="utf-8")
        seen["entry_present"] = (root / "scripts" / "run.sh").is_file()
        seen["package_files"] = sorted(
            path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
        )

    backend = FakeBackend(on_run=inspect)
    record = evaluate_skill(
        store, quarantine, package.package_id, backend=backend, profile=PROFILE, actor="test"
    )

    expected_stdout = b"t2-skill-eval-ok\n"
    assert record.result == "passed"
    assert record.reason_code is None
    assert record.exit_code == 0
    assert record.timed_out is False
    assert record.truncated is False
    assert 0 <= record.duration_ms <= 3_600_000
    assert record.package_id == package.package_id
    assert record.package_hash == package.package_hash
    assert record.skill_name == "demo-skill"
    assert record.version == "1.0.0"
    assert record.harness_version == EVALUATION_HARNESS_VERSION
    assert record.validator_version == package.validator_version
    assert record.image_digest == PROFILE.image_digest
    assert record.seccomp_profile_hash == PROFILE.seccomp_profile_hash
    assert record.sandbox_profile_version == SANDBOX_PROFILE_VERSION
    assert record.entrypoint_sha256 == hashlib.sha256(b"scripts/run.sh").hexdigest()
    assert record.stdout_sha256 == hashlib.sha256(expected_stdout).hexdigest()
    assert record.stderr_sha256 == hashlib.sha256(b"").hexdigest()
    assert record.stdout_bytes == len(expected_stdout)
    assert record.stderr_bytes == 0

    assert len(backend.requests) == 1
    request = backend.requests[0]
    assert request.profile_id == SANDBOX_PROFILE_VERSION
    assert request.argv == FIXED_HARNESS_ARGV
    assert request.writable_copy is False
    assert request.timeout_seconds == EVALUATION_TIMEOUT_SECONDS
    assert request.output_cap_bytes == EVALUATION_OUTPUT_CAP_BYTES
    assert request.cpu_limit == EVALUATION_CPU_LIMIT
    assert request.memory_limit == EVALUATION_MEMORY_LIMIT
    assert request.pids_limit == EVALUATION_PIDS_LIMIT
    assert request.env == {"PYTHONDONTWRITEBYTECODE": "1"}
    assert SENTINEL not in repr(request.env)
    assert seen["harness"] == FIXED_HARNESS_SCRIPT
    assert seen["entry"] == "scripts/run.sh"
    assert seen["entry_present"] is True
    assert not Path(str(seen["root"])).exists()  # temporary workspace discarded
    assert _file_map(quarantine) == quarantine_before

    text = _database_text(_database)
    assert SENTINEL not in text
    assert "t2-skill-eval-ok" not in text
    assert "scripts/run.sh" not in text
    assert str(tmp_path) not in text
    assert "skill_t2_evaluation_recorded" in text


def test_denies_declarative_invalid_unknown_and_path_identifiers(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    declarative = _quarantine(store, quarantine, _write_package(tmp_path, "decl", entrypoint=None))
    invalid_zip = tmp_path / "invalid.zip"
    with zipfile.ZipFile(invalid_zip, "w") as archive:
        archive.writestr("README.md", b"not a skill")
    invalid = _quarantine(store, quarantine, invalid_zip)
    assert invalid.trust_class == "quarantined-invalid"
    backend = FakeBackend()

    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, declarative.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "evaluation_denied_not_executable"

    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, invalid.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "evaluation_denied_invalid"

    with pytest.raises(IncidentError):
        evaluate_skill(store, quarantine, f"pkg_{'0' * 32}", backend=backend, profile=PROFILE)
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, "../plans", backend=backend, profile=PROFILE)
    assert excinfo.value.code == "invalid_identifier"
    assert backend.requests == []
    assert store.list_evaluations() == ()


def test_t2_unavailable_and_mutable_image_fail_closed(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    package = _quarantine(store, quarantine, _write_package(tmp_path, "exec"))

    inadequate = FakeBackend(
        capabilities_value=SandboxCapabilities(platform="windows", engine="docker")
    )
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, package.package_id, backend=inadequate, profile=PROFILE)
    assert excinfo.value.code == "t2_unavailable"
    assert inadequate.requests == []

    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(
            store,
            quarantine,
            package.package_hash,
            backend=inadequate,
            profile=EvaluationProfile(image_digest="bad", seccomp_profile_hash="bad"),
        )
    assert excinfo.value.code == "t2_unavailable"
    assert store.list_evaluations() == ()

    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluation_profile_from_config("docker.io/library/alpine:latest", seccomp)
    assert excinfo.value.code == "t2_unavailable"
    with pytest.raises(SkillEvaluationError):
        evaluation_profile_from_config(IMAGE, tmp_path / "missing-seccomp.json")
    profile = evaluation_profile_from_config(IMAGE, seccomp)
    assert profile.image_digest == "sha256:" + "a" * 64
    assert profile.seccomp_profile_hash == "sha256:" + hashlib.sha256(b"{}").hexdigest()

    assert load_t2_evaluation_config({}) is None
    assert load_t2_evaluation_config({"EIS_T2_IMAGE": IMAGE}) is None
    config = load_t2_evaluation_config({"EIS_T2_IMAGE": IMAGE, "EIS_T2_SECCOMP": str(seccomp)})
    assert config is not None and config.engine == "docker"
    with pytest.raises(SkillEvaluationError):
        build_t2_evaluation_backend(
            T2EvaluationConfig(
                engine="docker",
                image="docker.io/library/alpine:latest",
                seccomp_profile=seccomp,
            )
        )


def test_tampered_quarantine_and_invalid_entrypoints_fail_closed(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    backend = FakeBackend()

    package = _quarantine(store, quarantine, _write_package(tmp_path, "exec1"))
    entry = quarantine / package.quarantine_relpath / "files" / "scripts" / "run.sh"
    entry.unlink()
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, package.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "entrypoint_unavailable"
    entry.mkdir()
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, package.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "entrypoint_unavailable"

    package2 = _quarantine(store, quarantine, _write_package(tmp_path, "exec2", version="1.0.1"))
    zip_path = quarantine / package2.quarantine_relpath / "package.zip"
    zip_path.write_bytes(zip_path.read_bytes() + b"tamper")
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, package2.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "package_tampered"

    package3 = _quarantine(
        store,
        quarantine,
        _write_package(
            tmp_path,
            "exec3",
            version="1.0.2",
            extra_entries={f"{HARNESS_DIR_NAME}/run.sh": b"echo hijack\n"},
        ),
    )
    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(store, quarantine, package3.package_id, backend=backend, profile=PROFILE)
    assert excinfo.value.code == "evaluation_denied_invalid"

    with pytest.raises(SkillEvaluationError) as excinfo:
        evaluate_skill(
            store,
            tmp_path / "missing-quarantine",
            package.package_id,
            backend=backend,
            profile=PROFILE,
        )
    assert excinfo.value.code == "quarantine_unavailable"
    assert backend.requests == []
    assert store.list_evaluations() == ()


def test_failure_modes_recorded_once_without_retry(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)

    timeout_package = _quarantine(store, quarantine, _write_package(tmp_path, "timeout"))
    timeout_backend = FakeBackend(
        result=SandboxResult(
            "failed", None, b"x" + SENTINEL.encode(), b"err", True, True, "timeout"
        )
    )
    timeout = evaluate_skill(
        store, quarantine, timeout_package.package_id, backend=timeout_backend, profile=PROFILE
    )
    assert timeout.result == "failed"
    assert timeout.reason_code == "timeout"
    assert timeout.timed_out is True
    assert timeout.truncated is True
    assert timeout.exit_code is None
    assert timeout.stdout_bytes == 1 + len(SENTINEL.encode())
    assert timeout.stdout_sha256 == hashlib.sha256(b"x" + SENTINEL.encode()).hexdigest()
    assert timeout.stderr_sha256 == hashlib.sha256(b"err").hexdigest()
    assert len(timeout_backend.requests) == 1
    assert SENTINEL not in repr(timeout)
    repeat = evaluate_skill(
        store, quarantine, timeout_package.package_id, backend=timeout_backend, profile=PROFILE
    )
    assert repeat.evaluation_id == timeout.evaluation_id
    assert len(timeout_backend.requests) == 1  # uncertain outcome never re-executed

    overflow_package = _quarantine(
        store, quarantine, _write_package(tmp_path, "overflow", version="1.0.1")
    )
    overflow = evaluate_skill(
        store,
        quarantine,
        overflow_package.package_id,
        backend=FakeBackend(
            result=SandboxResult(
                "failed", 0, b"a" * 5000, b"b" * 5000, True, False, "output_truncated"
            )
        ),
        profile=PROFILE,
    )
    assert overflow.result == "failed"
    assert overflow.reason_code == "output_truncated"
    assert overflow.truncated is True
    assert overflow.stdout_bytes == EVALUATION_OUTPUT_CAP_BYTES
    assert overflow.stderr_bytes == EVALUATION_OUTPUT_CAP_BYTES
    assert overflow.stdout_sha256 == hashlib.sha256(b"a" * EVALUATION_OUTPUT_CAP_BYTES).hexdigest()

    nonzero_package = _quarantine(
        store, quarantine, _write_package(tmp_path, "nonzero", version="1.0.2")
    )
    nonzero = evaluate_skill(
        store,
        quarantine,
        nonzero_package.package_id,
        backend=FakeBackend(
            result=SandboxResult("failed", 137, b"", b"", False, False, "nonzero_exit")
        ),
        profile=PROFILE,
    )
    assert nonzero.result == "failed" and nonzero.reason_code == "nonzero_exit"
    assert nonzero.exit_code == 137

    harness_rejected = evaluate_skill(
        store,
        quarantine,
        _quarantine(
            store, quarantine, _write_package(tmp_path, "harness97", version="1.0.3")
        ).package_id,
        backend=FakeBackend(
            result=SandboxResult("failed", 97, b"", b"", False, False, "nonzero_exit")
        ),
        profile=PROFILE,
    )
    assert harness_rejected.reason_code == "harness_rejected"

    missing_entry = evaluate_skill(
        store,
        quarantine,
        _quarantine(
            store, quarantine, _write_package(tmp_path, "entry98", version="1.0.4")
        ).package_id,
        backend=FakeBackend(
            result=SandboxResult("failed", 98, b"", b"", False, False, "nonzero_exit")
        ),
        profile=PROFILE,
    )
    assert missing_entry.reason_code == "entrypoint_unavailable"

    unavailable_package = _quarantine(
        store, quarantine, _write_package(tmp_path, "unavailable", version="1.0.5")
    )
    unavailable_backend = FakeBackend(
        result=SandboxResult("unavailable", None, b"", b"", False, False, "backend_unavailable")
    )
    unavailable = evaluate_skill(
        store,
        quarantine,
        unavailable_package.package_id,
        backend=unavailable_backend,
        profile=PROFILE,
    )
    assert unavailable.result == "failed"
    assert unavailable.reason_code == "backend_unavailable"
    evaluate_skill(
        store,
        quarantine,
        unavailable_package.package_id,
        backend=unavailable_backend,
        profile=PROFILE,
    )
    assert len(unavailable_backend.requests) == 1

    error_package = _quarantine(
        store, quarantine, _write_package(tmp_path, "error", version="1.0.6")
    )
    error_backend = FakeBackend(error=OSError(f"engine gone {SENTINEL}"))
    errored = evaluate_skill(
        store, quarantine, error_package.package_id, backend=error_backend, profile=PROFILE
    )
    assert errored.result == "failed"
    assert errored.reason_code == "container_error"
    assert errored.exit_code is None
    assert len(error_backend.requests) == 1
    assert SENTINEL not in _database_text(_database)


def test_evaluation_is_evidence_only_and_changes_no_state(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    declarative = _quarantine(store, quarantine, _write_package(tmp_path, "decl", entrypoint=None))
    activate_skill(store, declarative.package_id, actor="test")
    rules = [
        {
            "id": "grant-allow",
            "principal": "agent:operator",
            "action": "skill.grant_capability",
            "resource": "skill:demo-skill@1.0.0",
            "effect": "allow",
        },
        {
            "id": "ceiling-read",
            "principal": "skill:demo-skill@1.0.0",
            "action": "project.read",
            "resource": "skill:demo-skill@1.0.0",
            "effect": "allow",
        },
    ]
    engine = PolicyEngine(
        Policy.from_dict({"version": "eval-test-v1", "default": "deny", "rules": rules})
    )
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    grant = grant_skill_capabilities(
        store,
        service,
        engine,
        declarative.package_id,
        principal="agent:reviewer",
        approved=["project.read"],
        ttl_ms=DAY_MS,
        actor="test",
    )
    executable = _quarantine(store, quarantine, _write_package(tmp_path, "exec"))
    quarantine_before = _file_map(quarantine)

    def rows(table: str) -> list[tuple[object, ...]]:
        with database.connect() as connection:
            return [
                tuple(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")
            ]

    packages_before = rows("skill_packages")
    pointers_before = rows("skill_active_versions")
    grants_before = rows("skill_grants")
    event_count_before = len([row for row in rows("audit_events")])

    record = evaluate_skill(
        store,
        quarantine,
        executable.package_id,
        backend=FakeBackend(),
        profile=PROFILE,
        actor="test",
    )
    assert record.result == "passed"

    assert rows("skill_packages") == packages_before
    assert rows("skill_active_versions") == pointers_before
    assert rows("skill_grants") == grants_before
    assert _file_map(quarantine) == quarantine_before
    assert len(rows("audit_events")) == event_count_before + 1
    with database.connect() as connection:
        latest_event_type = connection.execute(
            "SELECT event_type FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()[0]
    assert latest_event_type == "skill_t2_evaluation_recorded"
    assert grant.grant_id
    # Passing evaluation never unlocks activation/granting executable trust.
    with pytest.raises(SkillPackageError) as excinfo:
        activate_skill(store, executable.package_id, actor="test")
    assert excinfo.value.code == "activation_denied_executable"
    with pytest.raises(IncidentError) as excinfo:
        grant_skill_capabilities(
            store,
            service,
            engine,
            executable.package_id,
            principal="agent:reviewer",
            approved=["project.read"],
            ttl_ms=DAY_MS,
            actor="test",
        )
    assert excinfo.value.code == "activation_denied_executable"
    stored = store.get_package(executable.package_id)
    assert stored.status == "quarantined"
    assert stored.trust_class == "quarantined-executable"


def test_audit_failure_rolls_back_and_broken_chain_blocks_before_run(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package1 = _quarantine(store, quarantine, _write_package(tmp_path, "exec1"))
    package2 = _quarantine(store, quarantine, _write_package(tmp_path, "exec2", version="1.0.1"))
    fake = FakeBackend()
    original = store._chain.append_in  # type: ignore[attr-defined]

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            evaluate_skill(
                store, quarantine, package1.package_id, backend=fake, profile=PROFILE, actor="test"
            )
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert len(fake.requests) == 1
    assert store.list_evaluations() == ()

    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    fresh = FakeBackend()
    with pytest.raises(AuditIntegrityError):
        evaluate_skill(
            store, quarantine, package2.package_id, backend=fresh, profile=PROFILE, actor="test"
        )
    assert fresh.requests == []
    assert store.list_evaluations() == ()


def test_restart_append_only_and_migration_upgrade(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package = _quarantine(store, quarantine, _write_package(tmp_path, "exec"))
    record = evaluate_skill(
        store, quarantine, package.package_id, backend=FakeBackend(), profile=PROFILE, actor="test"
    )
    reopened = SkillPackageStore(database)
    assert reopened.get_evaluation(record.evaluation_id) == record
    assert reopened.list_evaluations(package_id=package.package_id) == (record,)
    assert (
        reopened.get_evaluation_for_binding(
            package_id=package.package_id,
            package_hash=package.package_hash,
            harness_version=EVALUATION_HARNESS_VERSION,
            validator_version=package.validator_version,
            image_digest=PROFILE.image_digest,
            seccomp_profile_hash=PROFILE.seccomp_profile_hash,
            sandbox_profile_version=SANDBOX_PROFILE_VERSION,
        )
        == record
    )
    with database.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE skill_evaluations SET result = 'failed'")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM skill_evaluations")
        connection.rollback()
    with pytest.raises(IncidentError):
        reopened.get_evaluation("evl_bad")

    migrated = SqliteDatabase(tmp_path / "migrated.sqlite3")
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
    )
    engine = create_engine(f"sqlite+pysqlite:///{migrated.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0021_skill_grants")
    finally:
        engine.dispose()
    engine = create_engine(f"sqlite+pysqlite:///{migrated.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with migrated.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT COUNT(*) FROM skill_evaluations").fetchone()[0] == 0
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "skill_packages",
            "skill_active_versions",
            "skill_grants",
            "skill_evaluations",
        } <= tables


def test_cli_evaluate_and_evaluation_status_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv("EIS_T2_IMAGE", raising=False)
    monkeypatch.delenv("EIS_T2_SECCOMP", raising=False)
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    store = SkillPackageStore(database)
    quarantine = settings.data_dir / "skill-quarantine"
    executable = _quarantine(store, quarantine, _write_package(tmp_path, "exec"), actor="user")
    declarative = _quarantine(
        store, quarantine, _write_package(tmp_path, "decl", entrypoint=None), actor="user"
    )

    unavailable = runner.invoke(app, ["skill", "evaluate", executable.package_id])
    assert unavailable.exit_code == 1
    assert "t2_unavailable" in unavailable.output
    assert store.list_evaluations() == ()

    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EIS_T2_IMAGE", IMAGE)
    monkeypatch.setenv("EIS_T2_SECCOMP", str(seccomp))
    raw_stdout = b"raw-output-" + SENTINEL.encode()
    raw_stderr = b"raw-error-" + SENTINEL.encode()
    fake = FakeBackend(
        result=SandboxResult("success", 0, raw_stdout, raw_stderr, False, False, None)
    )
    monkeypatch.setattr("eis.cli.build_t2_evaluation_backend", lambda config: (fake, PROFILE))

    with caplog.at_level(logging.DEBUG):
        evaluated = runner.invoke(app, ["skill", "evaluate", executable.package_id])
        assert evaluated.exit_code == 0, evaluated.output
        assert "result=passed" in evaluated.output
        assert "evaluation_id=evl_" in evaluated.output
        assert "exit_code=0" in evaluated.output
        assert f"image_digest={PROFILE.image_digest}" in evaluated.output
        assert SENTINEL not in evaluated.output
        assert "raw-output" not in evaluated.output
        assert "scripts/run.sh" not in evaluated.output
        assert str(tmp_path) not in evaluated.output

        status = runner.invoke(app, ["skill", "evaluation-status", executable.package_id])
        assert status.exit_code == 0, status.output
        assert "evaluation_id=evl_" in status.output
        assert SENTINEL not in status.output
        assert "raw-output" not in status.output
        assert str(tmp_path) not in status.output

    empty_status = runner.invoke(app, ["skill", "evaluation-status", declarative.package_id])
    assert empty_status.exit_code == 0
    assert "results=0" in empty_status.output

    invalid = runner.invoke(app, ["skill", "evaluate", "../outside"])
    assert invalid.exit_code == 1
    assert "invalid_identifier" in invalid.output
    assert SENTINEL not in invalid.output

    record = store.list_evaluations(package_id=executable.package_id)[0]
    assert record.stdout_sha256 == hashlib.sha256(raw_stdout).hexdigest()
    assert record.stderr_sha256 == hashlib.sha256(raw_stderr).hexdigest()
    text = _database_text(database)
    assert SENTINEL not in text
    assert "raw-output" not in text
    assert "raw-error" not in text
    assert "scripts/run.sh" not in text
    assert str(tmp_path) not in text
    assert SENTINEL not in caplog.text


@pytest.mark.skipif(
    not HOSTED_T2,
    reason="real T2 skill evaluation runs in the hosted Linux t2-linux job",
)
def test_hosted_linux_real_t2_skill_evaluation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_t2_evaluation_config()
    assert config is not None
    backend, profile = build_t2_evaluation_backend(config)
    capabilities = backend.capabilities
    assert capabilities.sufficient
    assert capabilities.no_network and capabilities.non_root and capabilities.read_only_rootfs
    image = os.environ["EIS_T2_IMAGE"]
    assert profile.image_digest == "sha256:" + image.rsplit("@sha256:", 1)[1]
    monkeypatch.setenv("OPENAI_API_KEY", SENTINEL)

    script = (
        "#!/bin/sh\n"
        "if touch /workspace/should-not-write 2>/dev/null; then "
        'echo "write=unexpected"; else echo "write=blocked"; fi\n'
        'echo "env=${OPENAI_API_KEY:-unset}:${EIS_T2_IMAGE:+leaked}"\n'
        f'echo "{SENTINEL}" >&2\n'
        "echo t2-skill-eval-ok\n"
    ).encode()
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    store = SkillPackageStore(database)
    quarantine = tmp_path / "quarantine"
    package = _quarantine(
        store,
        quarantine,
        _write_package(tmp_path, "hosted-exec", script=script),
        actor="test",
    )
    assert package.trust_class == "quarantined-executable"
    quarantine_before = _file_map(quarantine)

    record = evaluate_skill(
        store, quarantine, package.package_id, backend=backend, profile=profile, actor="test"
    )

    expected_stdout = b"write=blocked\nenv=unset:\nt2-skill-eval-ok\n"
    assert record.result == "passed"
    assert record.exit_code == 0
    assert record.timed_out is False and record.truncated is False
    assert record.stdout_bytes == len(expected_stdout)
    assert record.stdout_sha256 == hashlib.sha256(expected_stdout).hexdigest()
    assert record.stderr_sha256 == hashlib.sha256((SENTINEL + "\n").encode()).hexdigest()
    assert record.harness_version == EVALUATION_HARNESS_VERSION
    assert record.sandbox_profile_version == SANDBOX_PROFILE_VERSION
    assert record.image_digest == profile.image_digest
    assert _file_map(quarantine) == quarantine_before
    assert not (tmp_path / "workspace" / "should-not-write").exists()

    text = _database_text(database)
    assert SENTINEL not in text
    assert "t2-skill-eval-ok" not in text
    assert "write=blocked" not in text
    assert "scripts/run.sh" not in text
    again = evaluate_skill(
        store, quarantine, package.package_id, backend=backend, profile=profile, actor="test"
    )
    assert again == record
    assert len(store.list_evaluations(package_id=package.package_id)) == 1
