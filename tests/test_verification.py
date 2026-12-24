# SPDX-License-Identifier: Apache-2.0

"""Gitleaks verification adapters, ledger and gateway integration (ADR-089)."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.core.audit_chain import AuditIntegrityError
from eis.core.execution import ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification import (
    VerificationError,
    normalize_gitleaks,
)
from eis.core.verification_runtime import (
    GitleaksConfig,
    GitleaksVerifier,
    ScannerVerifier,
)
from eis.policy import Policy, PolicyEngine
from eis.storage.db import SqliteDatabase
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.verification import SqliteVerificationStore

SECRET = "VERIFICATION-SECRET-SENTINEL"
ARBITRARY = "ARBITRARY-SCANNER-DESCRIPTION"
runner = CliRunner()


class FakeRunner:
    def __init__(self, result: ExecutionResult) -> None:
        self.result = result
        self.calls: list[tuple[str, str, str]] = []

    def run_profile(self, project_id: str, profile_id: str, *, principal: str):
        self.calls.append((project_id, profile_id, principal))
        return self.result


def _execution(
    output: bytes = b"[]",
    *,
    exit_code: int | None = 0,
    status: str = "success",
    truncated: bool = False,
    timed_out: bool = False,
    error: str | None = None,
) -> ExecutionResult:
    return ExecutionResult(
        "run_" + "a" * 32,
        status,  # type: ignore[arg-type]
        exit_code,
        output,
        b"",
        truncated,
        timed_out,
        error,
    )


class _Fixture:
    def __init__(self, tmp_path: Path, *, allow_policy: bool = True) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.root = tmp_path
        self.binary = tmp_path / "gitleaks"
        self.binary.write_bytes(b"approved-scanner-bytes")
        self.digest = hashlib.sha256(b"approved-scanner-bytes").hexdigest()
        self.database = SqliteDatabase(tmp_path / "eis.sqlite3")
        rules = (
            [
                {
                    "id": "scan",
                    "principal": "agent:eis.primary",
                    "action": "security.scan",
                    "resource": "project:demo",
                    "effect": "allow",
                }
            ]
            if allow_policy
            else []
        )
        self.policy = PolicyService(
            PolicyEngine(
                Policy.from_dict({"version": "m7-test-v1", "default": "deny", "rules": rules})
            ),
            SqlitePolicyDecisionSink(self.database),
        )
        self.store = SqliteVerificationStore(self.database)
        self.now = int(time.time() * 1000)

    def config(self, *, digest: str | None = None) -> GitleaksConfig:
        return GitleaksConfig(
            executable=self.binary,
            approved_sha256=self.digest if digest is None else digest,
            max_output_bytes=65_536,
            timeout_seconds=60,
        )

    def verifier(self, runner: FakeRunner, *, digest: str | None = None) -> GitleaksVerifier:
        return GitleaksVerifier(
            runner=runner, policy=self.policy, store=self.store, config=self.config(digest=digest)
        )


def _payload(records: list[dict[str, object]]) -> bytes:
    return json.dumps(records).encode()


def _record(rule: str, file: str, line: int) -> dict[str, object]:
    return {
        "RuleID": rule,
        "File": file,
        "StartLine": line,
        "Description": ARBITRARY,
        "Secret": SECRET,
        "Match": SECRET,
        "Severity": "high",
    }


def test_synthetic_corpus_precision_recall_and_dedup() -> None:
    expected = {
        ("generic-api-key", "src/a.py", 5),
        ("generic-api-key", "src/a.py", 9),
        ("private-key", "keys/id_rsa", 1),
        ("aws-access-token", "src/b.py", 22),
    }
    records = [_record(*item) for item in sorted(expected)]
    records += [_record("generic-api-key", "src/a.py", 5), _record("private-key", "keys/id_rsa", 1)]
    findings = normalize_gitleaks(_payload(records))
    actual = {(item.rule_id, item.file_path, item.line) for item in findings}
    true_positives = len(actual & expected)
    precision = true_positives / len(actual)
    recall = true_positives / len(expected)
    assert precision == 1.0
    assert recall == 1.0
    assert len(findings) == len(expected)
    assert len({item.fingerprint for item in findings}) == len(findings)
    assert all(SECRET not in repr(item) for item in findings)
    assert all(ARBITRARY not in item.title for item in findings)


def test_fingerprints_are_stable_across_runs() -> None:
    payload = _payload([_record("generic-api-key", "src/a.py", 5)])
    first = normalize_gitleaks(payload)
    second = normalize_gitleaks(payload)
    assert first[0].fingerprint == second[0].fingerprint
    changed_line = normalize_gitleaks(_payload([_record("generic-api-key", "src/a.py", 6)]))
    assert changed_line[0].fingerprint != first[0].fingerprint


@pytest.mark.parametrize(
    "path",
    ["../evil", "/abs/path", "C" + ":/drive", "//unc/share", "a\\b", "a/../b", "./x", "a//b", ""],
)
def test_malicious_paths_are_rejected(path: str) -> None:
    with pytest.raises(VerificationError) as exc:
        normalize_gitleaks(_payload([_record("generic-api-key", path, 1)]))
    assert exc.value.code == "invalid_output"


def test_malformed_and_oversized_output_is_rejected() -> None:
    for payload, code in (
        (b"not-json", "invalid_output"),
        (b"{}", "invalid_output"),
        (b'[{"RuleID": "../bad"}]', "invalid_output"),
        (b"x" * (8 * 1024 * 1024 + 1), "output_too_large"),
    ):
        with pytest.raises(VerificationError) as exc:
            normalize_gitleaks(payload)
        assert exc.value.code == code


def test_missing_and_unapproved_binaries_never_execute(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    fake = FakeRunner(_execution())
    missing = GitleaksVerifier(
        runner=fake,
        policy=fixture.policy,
        store=fixture.store,
        config=GitleaksConfig(executable=tmp_path / "absent", approved_sha256=fixture.digest),
    )
    record = missing.run("demo", now_ms=fixture.now)
    assert record.status == "unavailable" and record.reason_code == "scanner_unavailable"
    assert fake.calls == []
    unapproved = fixture.verifier(fake, digest="f" * 64).run("demo", now_ms=fixture.now)
    assert unapproved.status == "unavailable" and unapproved.reason_code == "scanner_unapproved"
    assert fake.calls == []


def test_staged_tampering_discards_the_result(tmp_path: Path) -> None:
    from eis.core.verification_runtime import staged_gitleaks_runner_factory

    fixture = _Fixture(tmp_path)

    class Gateway:
        def run_profile(self, project_id, profile_id, *, principal, profile_override=None):
            assert profile_override is not None
            staged = Path(profile_override.argv[0])
            staged.write_bytes(b"tampered")
            return _execution(_payload([_record("generic-api-key", "src/a.py", 1)]))

    verifier = GitleaksVerifier(
        runner_factory=staged_gitleaks_runner_factory(Gateway(), fixture.config()),  # type: ignore[arg-type]
        policy=fixture.policy,
        store=fixture.store,
        config=fixture.config(),
    )
    record = verifier.run("demo", now_ms=fixture.now)
    assert record.status == "failed"
    assert record.reason_code == "scanner_changed"
    assert record.finding_count == 0


def test_timeout_overflow_malformed_and_nonzero_exit(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    cases = (
        (_execution(timed_out=True, exit_code=None, status="failed", error="timeout"), "failed"),
        (
            _execution(truncated=True, status="failed", error="output_truncated"),
            "failed",
        ),
        (_execution(b"not-json"), "failed"),
        (_execution(exit_code=1, status="failed", error="nonzero_exit"), "failed"),
    )
    reasons = []
    for result, expected in cases:
        record = fixture.verifier(FakeRunner(result)).run("demo", now_ms=fixture.now)
        assert record.status == expected
        assert record.finding_count == 0
        reasons.append(record.reason_code)
    assert "timeout" in reasons
    assert "invalid_output" in reasons


def test_policy_denial_prevents_execution_and_records_unavailable(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path, allow_policy=False)
    fake = FakeRunner(_execution())
    record = fixture.verifier(fake).run("demo", now_ms=fixture.now)
    assert record.status == "unavailable"
    assert record.reason_code == "policy_denied"
    assert fake.calls == []


def test_audit_failure_before_execution(tmp_path: Path) -> None:
    fixture = _Fixture(tmp_path)
    from eis.storage.audit_chain import AuditChainStore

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
    fake = FakeRunner(_execution())
    with pytest.raises(AuditIntegrityError):
        fixture.verifier(fake).run("demo", now_ms=fixture.now)
    assert fake.calls == []


def test_terminal_audit_failure_restart_and_explicit_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _Fixture(tmp_path)
    fake = FakeRunner(_execution(_payload([_record("generic-api-key", "src/a.py", 1)])))
    original = SqliteVerificationStore.record_terminal

    def fail_terminal(self: SqliteVerificationStore, *args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    monkeypatch.setattr(SqliteVerificationStore, "record_terminal", fail_terminal)
    with pytest.raises(AuditIntegrityError):
        fixture.verifier(fake).run("demo", now_ms=fixture.now)
    monkeypatch.setattr(SqliteVerificationStore, "record_terminal", original)
    assert len(fake.calls) == 1
    restarted = SqliteVerificationStore(fixture.database)
    running = restarted.list_runs()[0]
    assert running.status == "running"
    recovered = restarted.recover_unverified(running.run_id)
    assert recovered.status == "verification_unverified"
    assert len(fake.calls) == 1


def test_cli_privacy_and_unavailable_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.delenv("EIS_GITLEAKS_PATH", raising=False)
    monkeypatch.delenv("EIS_GITLEAKS_SHA256", raising=False)
    result = runner.invoke(app, ["verify", "demo"])
    assert result.exit_code == 1
    assert "verification_error: scanner_unavailable" in result.output
    assert SECRET not in result.output
    unsupported = runner.invoke(app, ["verify", "demo", "--scanner", "bandit"])
    assert unsupported.exit_code == 1
    assert "scanner_unsupported" in unsupported.output
    semgrep = runner.invoke(app, ["verify", "demo", "--scanner", "semgrep"])
    assert semgrep.exit_code == 1
    assert "verification_error: scanner_unavailable" in semgrep.output
    unregistered = runner.invoke(app, ["findings", "--project-id", "../bad"])
    assert unregistered.exit_code == 1
    assert "verification_error: invalid_project" in unregistered.output


def test_migration_upgrade_and_wheel_packaging(tmp_path: Path) -> None:
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine

    root = Path(__file__).resolve().parents[1]
    config = Config()
    config.set_main_option("script_location", str(root / "src" / "eis" / "storage" / "migrations"))
    legacy = tmp_path / "legacy.sqlite3"
    engine = create_engine(f"sqlite+pysqlite:///{legacy.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0030_egress_ledger")
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    import sqlite3

    with sqlite3.connect(legacy) as connection:
        assert (
            connection.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            == "0039_container_build_runner"
        )
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        assert {"verification_runs", "verification_run_outcomes", "verification_findings"} <= tables
    verify_wheel = (root / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert "0031_verification_runs.py" in verify_wheel
    assert "eis/core/verification.py" in verify_wheel


def _semgrep_payload(
    *,
    results: list[dict[str, object]] | None = None,
    errors: list[object] | None = None,
    skipped: list[str] | None = None,
) -> bytes:
    return json.dumps(
        {
            "results": results
            if results is not None
            else [
                {
                    "check_id": "python.lang.security.eval",
                    "path": "src/a.py",
                    "start": {"line": 2},
                    "extra": {
                        "message": ARBITRARY,
                        "severity": "ERROR",
                        "lines": SECRET,
                    },
                }
            ],
            "errors": errors or [],
            "paths": {"scanned": ["src/a.py"], "skipped": skipped or []},
        }
    ).encode()


def test_semgrep_runtime_reuses_ledger_and_trusted_metadata(tmp_path: Path) -> None:
    from eis.core.verification_runtime import semgrep_normalizer

    fixture = _Fixture(tmp_path)
    fake = FakeRunner(_execution(_semgrep_payload()))
    verifier = GitleaksVerifier(
        runner=fake,
        policy=fixture.policy,
        store=fixture.store,
        config=fixture.config(),
        normalizer=semgrep_normalizer,
    )
    record = verifier.run("demo", now_ms=fixture.now)
    assert record.status == "completed" and record.finding_count == 1
    finding = fixture.store.list_findings(record.run_id)[0]
    assert finding.scanner == "semgrep"
    assert finding.title == "Python rule finding"
    assert ARBITRARY not in repr(finding) and SECRET not in repr(finding)


def test_semgrep_errors_and_coverage_gaps_cannot_pass(tmp_path: Path) -> None:
    from eis.core.verification_runtime import semgrep_normalizer

    fixture = _Fixture(tmp_path)
    fake = FakeRunner(_execution(_semgrep_payload(errors=[{"message": SECRET}])))
    record = GitleaksVerifier(
        runner=fake,
        policy=fixture.policy,
        store=fixture.store,
        config=fixture.config(),
        normalizer=semgrep_normalizer,
    ).run("demo", now_ms=fixture.now)
    assert record.status == "failed"
    assert record.reason_code == "scanner_errors"
    assert record.finding_count == 0

    fixture2 = _Fixture(tmp_path / "skipped")
    fixture2.root.mkdir(parents=True, exist_ok=True)
    fake2 = FakeRunner(_execution(_semgrep_payload(skipped=["vendor/x.py"])))
    record2 = GitleaksVerifier(
        runner=fake2,
        policy=fixture2.policy,
        store=fixture2.store,
        config=fixture2.config(),
        normalizer=semgrep_normalizer,
    ).run("demo", now_ms=fixture2.now)
    assert record2.status == "completed"
    assert record2.coverage is not None
    assert "semgrep_skipped_files" in record2.coverage.limitations


def test_semgrep_profile_is_fixed_offline_and_rules_are_approved(tmp_path: Path) -> None:
    from eis.core.verification import SemgrepAdapter, VerificationError
    from eis.core.verification_runtime import semgrep_profile

    fixture = _Fixture(tmp_path)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    profile = semgrep_profile(fixture.config(), rules)
    assert profile.profile_id == "semgrep"
    for required in ("--json", "--quiet", "--metrics=off", "--disable-version-check"):
        assert required in profile.argv
    assert profile.argv[-1] == "."
    assert str(rules) in profile.argv
    with pytest.raises(VerificationError) as exc:
        SemgrepAdapter(rules_path=tmp_path / "missing")
    assert exc.value.code == "rules_unapproved"


def _osv_payload(
    records: list[tuple[str, str, str, str]],
    *,
    manifest: str = "package-lock.json",
    errors: list[str] | None = None,
) -> bytes:
    packages: list[dict[str, object]] = []
    for package, ecosystem, version, advisory in records:
        packages.append(
            {
                "package": {"name": package, "ecosystem": ecosystem, "version": version},
                "vulnerabilities": [
                    {
                        "id": advisory,
                        "summary": ARBITRARY,
                        "details": SECRET,
                        "references": [{"url": f"https://example.invalid/{SECRET}"}],
                        "database_specific": {"severity": "HIGH"},
                    }
                ],
            }
        )
    return json.dumps(
        {"results": [{"source": {"path": manifest}, "packages": packages}], "errors": errors or []}
    ).encode()


def test_osv_corpus_precision_recall_and_duplicate_advisories() -> None:
    from eis.core.verification import normalize_osv

    records = [
        ("lodash", "npm", "4.17.20", "GHSA-aaaa-bbbb-cccc"),
        ("lodash", "npm", "4.17.20", "GHSA-aaaa-bbbb-cccc"),
        ("requests", "PyPI", "2.0.0", "GHSA-dddd-eeee-ffff"),
        ("left-pad", "npm", "1.0.0", "CVE-2024-0001"),
    ]
    expected = {
        ("GHSA-aaaa-bbbb-cccc", "lodash", "npm"),
        ("GHSA-dddd-eeee-ffff", "requests", "PyPI"),
        ("CVE-2024-0001", "left-pad", "npm"),
    }
    scan = normalize_osv(_osv_payload(records), database_modified_ms=1_000)
    actual = {(item.rule_id, item.package, item.ecosystem) for item in scan.findings}
    true_positives = len(actual & expected)
    assert true_positives / len(actual) == 1.0
    assert true_positives / len(expected) == 1.0
    assert len(scan.findings) == 3
    assert len({item.fingerprint for item in scan.findings}) == 3
    assert all(ARBITRARY not in repr(item) and SECRET not in repr(item) for item in scan.findings)
    unsupported = normalize_osv(
        _osv_payload([("x", "Unknown-Eco", "1", "GHSA-1111-2222-3333")]), database_modified_ms=1_000
    )
    assert unsupported.findings[0].ecosystem is None
    assert "osv_unsupported_ecosystem" in unsupported.coverage.limitations
    stale = normalize_osv(_osv_payload(records), database_modified_ms=1, now_ms=10**13)
    assert "osv_database_stale" in stale.coverage.limitations


def test_osv_runtime_launches_staged_binary_and_database(tmp_path: Path) -> None:
    from eis.core.verification import VerifiedDatabase, tree_sha256
    from eis.core.verification_runtime import osv_normalizer, staged_osv_runner_factory

    fixture = _Fixture(tmp_path)
    database = tmp_path / "osv-db"
    database.mkdir()
    (database / "index.json").write_text('{"version": 1}')
    digest = tree_sha256(database)
    output = _osv_payload([("lodash", "npm", "4.17.20", "GHSA-aaaa-bbbb-cccc")])

    class Gateway:
        def __init__(self) -> None:
            self.profile = None
            self.calls = 0

        def run_profile(self, project_id, profile_id, *, principal, profile_override=None):
            self.calls += 1
            self.profile = profile_override
            return _execution(output)

    gateway = Gateway()
    with VerifiedDatabase(database, digest) as staged_database:
        verifier = ScannerVerifier(
            runner_factory=staged_osv_runner_factory(gateway, fixture.config(), staged_database),
            policy=fixture.policy,
            store=fixture.store,
            config=fixture.config(),
            normalizer=osv_normalizer(database),
            scanner_id="osv-scanner",
            profile_id="osv-scanner",
        )
        record = verifier.run("demo", now_ms=fixture.now)
        assert gateway.profile is not None
        argv = gateway.profile.argv
        assert argv[0] != str(fixture.binary)
        assert Path(argv[0]).name == fixture.binary.name
        assert str(staged_database) in argv
        assert str(database) not in argv
        staged_binary = Path(argv[0])
    assert record.status == "completed"
    assert record.finding_count == 1
    finding = fixture.store.list_findings(record.run_id)[0]
    assert finding.package == "lodash" and finding.ecosystem == "npm"
    assert finding.advisory_id == "GHSA-aaaa-bbbb-cccc"
    assert not staged_binary.parent.exists()
    assert not staged_database.parent.exists()


def test_osv_database_replacement_and_approval(tmp_path: Path) -> None:
    from eis.core.verification import VerifiedDatabase, tree_sha256

    database = tmp_path / "osv-db"
    database.mkdir()
    (database / "index.json").write_text('{"version": 1}')
    digest = tree_sha256(database)
    with VerifiedDatabase(database, digest) as staged:
        (staged / "index.json").write_text("tampered")
        holder = VerifiedDatabase(database, digest)
        with pytest.raises(VerificationError) as exc:
            holder.verify_staged()
        assert exc.value.code == "database_unverified"
    with pytest.raises(VerificationError) as exc:
        VerifiedDatabase(database, "f" * 64).__enter__()
    assert exc.value.code == "database_unapproved"
    with pytest.raises(VerificationError) as exc:
        VerifiedDatabase(tmp_path / "missing", digest).__enter__()
    assert exc.value.code == "database_unavailable"


def test_staging_cleanup_failure_is_reported_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    from eis.core.verification import (
        VerifiedDatabase,
        VerifiedScanner,
        tree_sha256,
    )

    fixture = _Fixture(tmp_path)
    original_rmtree = shutil.rmtree
    leftovers: list[Path] = []
    monkeypatch.setattr(shutil, "rmtree", lambda *args, **kwargs: None)
    with (
        pytest.raises(VerificationError) as exc,
        VerifiedScanner(fixture.binary, fixture.digest) as scanner,
    ):
        leftovers.append(scanner.stage().parent)
    assert exc.value.code == "cleanup_failed"
    database = tmp_path / "db"
    database.mkdir()
    (database / "x.json").write_text("{}")
    digest = tree_sha256(database)
    with (
        pytest.raises(VerificationError) as exc,
        VerifiedDatabase(database, digest) as staged,
    ):
        leftovers.append(staged.parent)
    assert exc.value.code == "cleanup_failed"
    monkeypatch.undo()
    for leftover in leftovers:
        original_rmtree(leftover, ignore_errors=True)
        assert not leftover.exists()


def _trivy_database(tmp_path: Path) -> tuple[Path, str]:
    from eis.core.verification import tree_sha256

    database = tmp_path / "trivy-cache"
    (database / "db").mkdir(parents=True)
    (database / "db" / "trivy.db").write_bytes(b"pinned-vulnerability-db")
    (database / "db" / "metadata.json").write_text('{"Version": 2}')
    return database, tree_sha256(database)


def test_trivy_corpus_precision_recall_and_sentinels() -> None:
    from eis.core.verification import normalize_trivy

    def record(
        package: str, advisory: str, severity: str, target: str = "package-lock.json"
    ) -> dict:
        return {
            "Target": target,
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": advisory,
                    "PkgName": package,
                    "InstalledVersion": "1.0.0",
                    "Severity": severity,
                    "Title": ARBITRARY,
                    "Description": SECRET,
                    "PrimaryURL": f"https://example.invalid/{SECRET}",
                }
            ],
        }

    payload = json.dumps(
        {
            "Results": [
                record("lodash", "CVE-2021-23337", "HIGH"),
                record("lodash", "CVE-2021-23337", "HIGH"),
                record("minimist", "CVE-2021-44906", "CRITICAL"),
                record("mystery", "GHSA-1111-2222-3333", "MEDIUM", target="unknown-target"),
            ]
        }
    ).encode()
    expected = {
        ("CVE-2021-23337", "lodash"),
        ("CVE-2021-44906", "minimist"),
        ("GHSA-1111-2222-3333", "mystery"),
    }
    scan = normalize_trivy(payload, database_modified_ms=1_000)
    actual = {(item.rule_id, item.package) for item in scan.findings}
    assert len(actual & expected) / len(actual) == 1.0
    assert len(actual & expected) / len(expected) == 1.0
    assert len(scan.findings) == 3
    assert len({item.fingerprint for item in scan.findings}) == 3
    assert all(
        item.scanner == "trivy" and item.title == "Vulnerable dependency" for item in scan.findings
    )
    assert all(ARBITRARY not in repr(item) and SECRET not in repr(item) for item in scan.findings)
    stale = normalize_trivy(payload, database_modified_ms=1, now_ms=10**13)
    assert "trivy_database_stale" in stale.coverage.limitations


def test_trivy_runtime_launches_staged_binary_and_database(tmp_path: Path) -> None:
    from eis.core.verification import VerifiedDatabase
    from eis.core.verification_runtime import staged_trivy_runner_factory, trivy_normalizer

    fixture = _Fixture(tmp_path)
    database, digest = _trivy_database(tmp_path)
    output = json.dumps(
        {
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-23337",
                            "PkgName": "lodash",
                            "InstalledVersion": "4.17.20",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ]
        }
    ).encode()

    class Gateway:
        def __init__(self) -> None:
            self.profile = None

        def run_profile(self, project_id, profile_id, *, principal, profile_override=None):
            self.profile = profile_override
            return _execution(output)

    gateway = Gateway()
    with VerifiedDatabase(database, digest) as staged_database:
        verifier = ScannerVerifier(
            runner_factory=staged_trivy_runner_factory(gateway, fixture.config(), staged_database),
            policy=fixture.policy,
            store=fixture.store,
            config=fixture.config(),
            normalizer=trivy_normalizer(database),
            scanner_id="trivy",
            profile_id="trivy",
        )
        record = verifier.run("demo", now_ms=fixture.now)
        assert gateway.profile is not None
        argv = gateway.profile.argv
        assert argv[0] != str(fixture.binary)
        assert str(staged_database) in argv
        assert str(database) not in argv
        for flag in (
            "fs",
            "--offline-scan",
            "--skip-db-update",
            "--skip-check-update",
            "--no-progress",
        ):
            assert flag in argv
        staged_binary = Path(argv[0])
    assert record.status == "completed" and record.finding_count == 1
    finding = fixture.store.list_findings(record.run_id)[0]
    assert finding.package == "lodash" and finding.ecosystem == "npm"
    assert not staged_binary.parent.exists()
    assert not staged_database.parent.exists()


def test_trivy_database_layout_and_approval(tmp_path: Path) -> None:
    from eis.core.verification import TrivyAdapter, VerifiedDatabase

    empty = tmp_path / "empty-cache"
    empty.mkdir()
    with pytest.raises(VerificationError) as exc:
        TrivyAdapter(database_path=empty)
    assert exc.value.code == "database_layout_invalid"
    database, digest = _trivy_database(tmp_path)
    assert TrivyAdapter(database_path=database).scanner_id == "trivy"
    with pytest.raises(VerificationError) as exc:
        VerifiedDatabase(database, "f" * 64).__enter__()
    assert exc.value.code == "database_unapproved"
