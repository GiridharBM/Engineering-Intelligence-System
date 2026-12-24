# SPDX-License-Identifier: Apache-2.0

"""Bounded Flutter machine-JSON verification with structured evidence (ADR-096).

Automated evidence below comes from fake-runner protocol streams; real Flutter
3.47.7 offline fixtures confirmed the fixed argv and normalization separately.
"""

from __future__ import annotations

import hashlib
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
from eis.core.audit_chain import AuditIntegrityError
from eis.core.execution import ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification import (
    MAX_SCANNER_OUTPUT_BYTES,
    VerificationError,
    normalize_flutter_machine,
)
from eis.core.verification_runtime import (
    GitleaksConfig,
    PytestConfig,
    PytestVerifier,
    flutter_test_profile,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

runner = CliRunner()
SECRET = "FLUTTER-PRIVATE-SENTINEL"


def _line(event: dict[str, object]) -> bytes:
    return json.dumps(event).encode("utf-8")


def _stream(*events: dict[str, object]) -> bytes:
    return b"\n".join(_line(event) for event in events) + b"\n"


def _start(version: str = "0.1.1") -> dict[str, object]:
    return {"type": "start", "protocolVersion": version, "pid": 17, "time": 0}


def _test_start(test_id: int, name: str = SECRET) -> dict[str, object]:
    return {"type": "testStart", "test": {"id": test_id, "name": name}, "time": 1}


def _test_done(
    test_id: int,
    *,
    result: str = "success",
    hidden: bool = False,
    skipped: bool = False,
    time_ms: int = 5,
) -> dict[str, object]:
    return {
        "type": "testDone",
        "testID": test_id,
        "result": result,
        "hidden": hidden,
        "skipped": skipped,
        "time": time_ms,
    }


def _done(success: bool = True) -> dict[str, object]:
    return {"type": "done", "success": success, "time": 100}


def _passing() -> bytes:
    return _stream(
        _start(),
        _test_start(1, f"loading {SECRET}"),
        _test_done(1, hidden=True, time_ms=10),
        _test_start(3),
        _test_done(3, time_ms=11),
        _done(True),
    )


class _MachineRunner:
    def __init__(
        self,
        stdout: bytes,
        *,
        exit_code: int = 0,
        timed_out: bool = False,
        truncated: bool = False,
        error_code: str | None = None,
        on_run=None,
    ) -> None:
        self.stdout = stdout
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
        return ExecutionResult(
            "run_" + "a" * 32,
            "failed" if self.exit_code else "success",
            self.exit_code,
            self.stdout,
            b"",
            self.truncated,
            self.timed_out,
            self.error_code,
        )


class _Fixture:
    def __init__(self, tmp_path: Path, *, allow: bool = True) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.flutter = tmp_path / "flutter.bat"
        self.flutter.write_bytes(b"approved-flutter-sdk")
        self.digest = hashlib.sha256(b"approved-flutter-sdk").hexdigest()
        self.database = SqliteDatabase(tmp_path / "eis.sqlite3")
        policy = Policy.from_dict(
            {
                "version": "m7-flutter-v1",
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

    def verifier(self, machine: _MachineRunner, *, digest: str | None = None) -> PytestVerifier:
        return PytestVerifier(
            runner_factory=lambda _exe, _report: machine,
            policy=self.policy,
            store=self.store,
            config=PytestConfig(executable=self.flutter, approved_sha256=digest or self.digest),
            runner_kind="flutter-test",
        )

    def run(self, machine: _MachineRunner, *, digest: str | None = None):
        return self.verifier(machine, digest=digest).run("demo", now_ms=self.now)


def test_flutter_normalizer_protocol_semantics() -> None:
    result = normalize_flutter_machine(_passing())
    assert (result.tests.total, result.tests.passed, result.tests.skipped) == (1, 1, 0)
    assert result.tests.duration_ms == 11
    assert result.done_success is True
    assert SECRET not in repr(result)

    observatory = (
        b'[{"event":"test.startedProcess","params":{"vmServiceUri":"http://127.0.0.1:1/"}}]'
    )
    with_obs = _passing().replace(b'{"type": "done"', observatory + b'\n{"type": "done"')
    assert normalize_flutter_machine(with_obs).tests.passed == 1
    assert normalize_flutter_machine(_passing().replace(b'"0.1.1"', b'"0.1.2"')).tests.passed == 1

    mixed = _stream(
        _start(),
        _test_start(2),
        {"type": "error", "testID": 2, "error": SECRET, "stackTrace": SECRET},
        _test_done(2, result="success"),
        _test_start(4),
        _test_done(4, result="failure", time_ms=7),
        _test_start(5),
        _test_done(5, skipped=True, time_ms=2),
        _done(True),
    )
    with pytest.raises(VerificationError) as exc:
        normalize_flutter_machine(mixed)
    assert exc.value.code == "invalid_output"

    mixed_done_false = _stream(
        _start(),
        _test_start(4),
        _test_done(4, result="failure", time_ms=7),
        _test_start(5),
        _test_done(5, skipped=True, time_ms=2),
        _done(False),
    )
    parsed = normalize_flutter_machine(mixed_done_false)
    assert (parsed.tests.failed, parsed.tests.skipped, parsed.runner_failed) == (1, 1, False)

    hidden_error = _stream(
        _start(),
        _test_start(1),
        {"type": "error", "testID": 1, "error": SECRET},
        _test_done(1, hidden=True),
        _done(True),
    )
    with pytest.raises(VerificationError):
        normalize_flutter_machine(hidden_error)

    late_error = _stream(
        _start(),
        _test_start(1),
        _test_done(1, result="success", time_ms=4),
        {"type": "error", "testID": 1, "error": SECRET},
        _done(False),
    )
    late = normalize_flutter_machine(late_error)
    assert (late.tests.total, late.tests.errors, late.tests.duration_ms) == (1, 1, 4)
    assert SECRET not in repr(late)

    bad_streams = [
        b"not-json",
        _stream(_test_start(1), _test_done(1), _done(True)),  # missing start
        _stream(_start(), _test_done(99), _done(True)),  # unknown testID
        _stream(
            _start(),
            _test_start(1),
            _test_done(1),
            _test_done(1),
            _done(True),
        ),  # duplicate completion
        _stream(_start(), _test_start(1), _test_start(1), _test_done(1), _done(True)),
        _stream(_start(), _test_start(1), _done(True)),  # unfinished test
        _stream(_start(), _done(True), _test_start(1), _test_done(1)),  # events after done
        _stream(_start(), _test_done(1, result="success"), _done(None)),  # null done.success
        _stream(_start(), _test_start(1), _test_done(1, result="failure"), _done(True)),
        _stream(
            _start(), _test_start(1), _test_done(1, hidden=True, result="failure"), _done(False)
        ),
        _stream(_start(), {"type": "unknownEvent"}, _done(True)),
        _start(),  # truncated / missing done
        b"{" * 3,
        b"x" * (MAX_SCANNER_OUTPUT_BYTES + 1),
        _stream(_start(), *[_test_start(i) for i in range(1, 200_002)], _done(True)),
    ]
    for payload in bad_streams:
        with pytest.raises(VerificationError):
            normalize_flutter_machine(payload)


def test_flutter_verifier_evidence_mapping_and_privacy(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    passing = fixture.run(_MachineRunner(_passing()))
    assert passing.status == "completed" and passing.reason_code == "tests_passed"
    assert passing.scanner_id == "flutter-test" and passing.profile_id == "flutter-test"
    tests = fixture.store.get_test_results(passing.run_id)
    assert tests is not None and (
        tests.total,
        tests.passed,
        tests.failed,
        tests.errors,
        tests.skipped,
    ) == (
        1,
        1,
        0,
        0,
        0,
    )
    assert "flutter_no_coverage_data" in (passing.coverage.limitations if passing.coverage else ())
    assert passing.output_sha256 == hashlib.sha256(_passing()).hexdigest()

    failure_stream = _stream(
        _start(),
        _test_start(1),
        {"type": "print", "testID": 1, "message": SECRET},
        _test_done(1, result="failure", time_ms=9),
        _done(False),
    )
    failed = fixture.run(_MachineRunner(failure_stream, exit_code=1))
    assert failed.status == "failed" and failed.reason_code == "tests_failed"

    skipped_only = _stream(
        _start(),
        _test_start(1),
        _test_done(1, skipped=True),
        _done(True),
    )
    skipped = fixture.run(_MachineRunner(skipped_only))
    assert skipped.status == "failed" and skipped.reason_code == "all_tests_skipped"

    empty = _stream(_start(), _done(True))
    assert fixture.run(_MachineRunner(empty)).reason_code == "no_tests"
    assert fixture.run(_MachineRunner(b"not-json")).reason_code == "invalid_output"
    assert fixture.run(_MachineRunner(b"x" * (MAX_SCANNER_OUTPUT_BYTES + 1))).reason_code == (
        "output_too_large"
    )

    runner_failure = fixture.run(_MachineRunner(_stream(_start(), _done(False)), exit_code=1))
    assert runner_failure.status == "failed" and runner_failure.reason_code == "no_tests"
    inconsistent_exit = fixture.run(_MachineRunner(_passing(), exit_code=1))
    assert inconsistent_exit.status == "failed" and inconsistent_exit.reason_code == (
        "inconsistent_exit"
    )
    inconsistent_success = fixture.run(_MachineRunner(_stream(_start(), _done(False))))
    assert inconsistent_success.status == "failed" and inconsistent_success.reason_code == (
        "inconsistent_exit"
    )

    machine = _MachineRunner(_passing())
    fixture.run(machine)
    assert machine.calls == [("demo", "flutter-test", "agent:eis.primary")]
    with sqlite3.connect(fixture.database.path) as connection:
        dumped = repr(connection.execute("SELECT * FROM verification_run_outcomes").fetchall())
        dumped += repr(connection.execute("SELECT * FROM verification_test_results").fetchall())
        dumped += repr(connection.execute("SELECT * FROM audit_events").fetchall())
    assert SECRET not in dumped


def test_flutter_profile_fixed_offline_and_t2_only(tmp_path: Path) -> None:
    profile = flutter_test_profile(
        GitleaksConfig(executable=tmp_path / "flutter", approved_sha256="a" * 64)
    )
    assert profile.profile_id == "flutter-test"
    assert profile.argv == (
        str(tmp_path / "flutter"),
        "--suppress-analytics",
        "test",
        "--machine",
        "--no-pub",
        ".",
    )
    assert profile.minimum_tier == "T2" and profile.needs_writable_workspace is True
    assert "PUB_CACHE" not in profile.env_allowlist and "FLUTTER_ROOT" not in profile.env_allowlist
    with pytest.raises(VerificationError):
        flutter_test_profile(GitleaksConfig(executable=Path("flutter"), approved_sha256="a" * 64))


def test_flutter_identity_timeout_overflow_cleanup_policy_and_t2(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    assert fixture.run(_MachineRunner(_passing()), digest="b" * 64).reason_code == (
        "scanner_unapproved"
    )
    missing = _Fixture(tmp_path / "missing")
    missing.flutter.unlink()
    assert missing.run(_MachineRunner(_passing())).reason_code == "scanner_unavailable"

    def replace_binary() -> None:
        fixture.flutter.write_bytes(b"tampered-flutter-sdk")

    assert fixture.run(_MachineRunner(_passing(), on_run=replace_binary)).reason_code == (
        "interpreter_changed"
    )
    fixture.flutter.write_bytes(b"approved-flutter-sdk")
    assert fixture.run(_MachineRunner(_passing(), timed_out=True)).reason_code == "timeout"
    assert fixture.run(_MachineRunner(_passing(), truncated=True)).reason_code == "output_truncated"
    assert (
        fixture.run(_MachineRunner(_passing(), error_code="isolation_unavailable")).status
        == "unavailable"
    )
    assert fixture.run(
        _MachineRunner(_passing(), error_code="isolation_unavailable")
    ).reason_code == ("isolation_unavailable")

    denied = _Fixture(tmp_path / "denied", allow=False)
    denied_machine = _MachineRunner(_passing())
    assert denied.run(denied_machine).reason_code == "policy_denied"
    assert denied_machine.calls == []

    cleanup_fixture = _Fixture(tmp_path / "cleanup")
    from unittest import mock

    with mock.patch("eis.core.verification_runtime.shutil.rmtree"):
        cleaned = cleanup_fixture.run(_MachineRunner(_passing()))
    assert cleaned.status == "failed" and cleaned.reason_code == "cleanup_failed"


def test_flutter_audit_rollback_and_restart_recovery(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    AuditChainStore(fixture.database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": "x"},
    )
    with fixture.database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    machine = _MachineRunner(_passing())
    with pytest.raises(AuditIntegrityError):
        fixture.run(machine)
    assert machine.calls == []

    fixture2 = _Fixture(tmp_path / "rollback")
    original = SqliteVerificationStore.record_terminal

    def fail_terminal(self: SqliteVerificationStore, *args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    from unittest import mock

    with mock.patch.object(SqliteVerificationStore, "record_terminal", fail_terminal):
        machine2 = _MachineRunner(_passing())
        with pytest.raises(AuditIntegrityError):
            fixture2.run(machine2)
        assert len(machine2.calls) == 1
    restarted = SqliteVerificationStore(fixture2.database)
    running = restarted.list_runs()[0]
    assert running.status == "running"
    recovered = restarted.recover_unverified(running.run_id)
    assert recovered.status == "verification_unverified"
    assert len(machine2.calls) == 1
    assert original is SqliteVerificationStore.record_terminal


def test_flutter_cli_configuration_and_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    for name in ("EIS_FLUTTER_PATH", "EIS_FLUTTER_SHA256"):
        monkeypatch.delenv(name, raising=False)
    missing = runner.invoke(app, ["verify", "demo", "--scanner", "flutter"])
    assert missing.exit_code == 1
    assert "verification_error: scanner_unavailable" in missing.output

    from eis.config import load_settings
    from eis.storage.db import default_database
    from eis.storage.project_roots import ProjectRootStore

    settings = load_settings(require_provider=False)
    root = tmp_path / "project"
    root.mkdir()
    ProjectRootStore(
        default_database(settings),
        reserved_paths=(settings.data_dir, settings.config_dir),
    ).register("demo", root)
    approved = tmp_path / "flutter"
    approved.write_bytes(b"approved-flutter-sdk")
    monkeypatch.setenv("EIS_FLUTTER_PATH", str(approved))
    monkeypatch.setenv("EIS_FLUTTER_SHA256", hashlib.sha256(b"approved-flutter-sdk").hexdigest())
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "version": "m7-flutter-cli-v1",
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
    unavailable = runner.invoke(
        app, ["verify", "demo", "--scanner", "flutter", "--policy-file", str(policy_path)]
    )
    assert unavailable.exit_code == 1
    assert "status=unavailable reason=isolation_unavailable" in unavailable.output
    assert "pass=false" in unavailable.output
    assert SECRET not in unavailable.output


def test_flutter_migration_0037_to_0038_preserves_records(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    database = tmp_path / "upgrade.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0037_java_test_runner")
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO verification_runs "
                "(id, project_id, scanner_id, scanner_sha256, profile_id, principal, "
                "policy_decision_id, policy_version, policy_hash, max_output_bytes, "
                "timeout_seconds, started_at) VALUES "
                "('vrun_' || ? || ?, 'demo', 'java-test', ?, 'java-test', 'agent:eis.primary', "
                "'dec', 'v1', ?, 1024, 60, 1)",
                ("a" * 16, "a" * 16, "a" * 64, "b" * 64),
            )
            connection.execute(
                "INSERT INTO verification_run_outcomes "
                "(run_id, status, reason_code, coverage_json, output_sha256, output_bytes, "
                "finding_count, ended_at, duration_ms) VALUES "
                "('vrun_' || ? || ?, 'completed', 'tests_passed', '{}', ?, 12, 0, 2, 1)",
                ("a" * 16, "a" * 16, "c" * 64),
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
            == "java-test"
        )
        sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'verification_runs'"
        ).fetchone()[0]
        assert "'flutter-test'" in sql
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "eis/storage/migrations/versions/0038_flutter_test_runner.py" in verify_wheel
