# SPDX-License-Identifier: Apache-2.0

"""Gitleaks verification through the execution gateway and run ledger (ADR-089).

The scanner binary must match an operator-approved digest, the fixed Gitleaks
profile runs only for a registered project through the existing
`ExecutionGateway` (policy, integrity, T1/T2 routing), and the binary identity
is rechecked immediately before and after launch. Raw scanner output stays in
memory, is normalized once, and is then discarded; only safe metadata and
normalized findings reach the ledger.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from eis.core.audit_chain import AuditIntegrityError
from eis.core.execution import CommandProfile, ExecutionResult
from eis.core.policy_service import PolicyService
from eis.core.verification import (
    MAX_TEST_REPORT_BYTES,
    Coverage,
    GitleaksAdapter,
    NormalizedScan,
    NormalizedTestRun,
    VerificationError,
    VerificationOutcome,
    VerificationRunRecord,
    VerificationRunStart,
    VerificationStore,
    VerifiedScanner,
    aggregate_junit_reports,
    classify_scanner_exit,
    database_modified_ms,
    normalize_container_build,
    normalize_flutter_machine,
    normalize_junit_xml,
    normalize_osv,
    normalize_semgrep,
    normalize_trivy,
    verify_scanner_binary,
)
from eis.policy import (
    Action,
    PolicyContext,
    PolicyRequest,
    Principal,
    Resource,
)

GITLEAKS_PROFILE_ID = "gitleaks"
SEMGREP_PROFILE_ID = "semgrep"
OSV_PROFILE_ID = "osv-scanner"
TRIVY_PROFILE_ID = "trivy"
PYTEST_PROFILE_ID = "pytest"
NODE_TEST_PROFILE_ID = "node-test"
JAVA_TEST_PROFILE_ID = "java-test"
FLUTTER_TEST_PROFILE_ID = "flutter-test"
CONTAINER_BUILD_PROFILE_ID = "container-build"


def flutter_test_profile(config: GitleaksConfig) -> CommandProfile:
    """Fixed offline Flutter test argv: machine JSON, no pub, no analytics.

    Flutter writes `.dart_tool` and build caches, so T2 isolation with a
    disposable writable copy is mandatory; without a capable T2 backend the
    gateway refuses execution (`isolation_unavailable`).
    """
    if not isinstance(config, GitleaksConfig) or not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=FLUTTER_TEST_PROFILE_ID,
        argv=(
            str(config.executable),
            "--suppress-analytics",
            "test",
            "--machine",
            "--no-pub",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T2",
        needs_writable_workspace=True,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


@dataclass(frozen=True)
class ContainerBuildConfig:
    executable: Path
    approved_sha256: str
    dockerfile: Path
    dockerfile_sha256: str
    base_image: str
    max_output_bytes: int = 4 * 1024 * 1024
    timeout_seconds: int = 900


def container_build_profile(config: ContainerBuildConfig, iidfile: Path) -> CommandProfile:
    """Fixed offline build argv with a digest-pinned engine, Dockerfile and base image."""
    if not isinstance(config, ContainerBuildConfig):
        raise VerificationError("invalid_config")
    if not Path(config.executable).is_absolute() or not Path(config.dockerfile).is_absolute():
        raise VerificationError("invalid_config")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}", config.base_image):
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=CONTAINER_BUILD_PROFILE_ID,
        argv=(
            str(config.executable),
            "build",
            "--pull=false",
            "--network=none",
            "--no-cache",
            "--progress=plain",
            "--file",
            str(config.dockerfile),
            "--iidfile",
            str(iidfile),
            str(config.dockerfile.parent),
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


@dataclass(frozen=True)
class JavaTestConfig:
    executable: Path
    approved_sha256: str
    launcher_jar: Path
    launcher_jar_sha256: str
    max_output_bytes: int = 4 * 1024 * 1024
    timeout_seconds: int = 600


def java_test_profile(config: JavaTestConfig, reports_dir: Path) -> CommandProfile:
    """Fixed JUnit console launcher argv; no build tool or arbitrary goals.

    The approved `junit-platform-console-standalone` jar is the only Java
    artifact executed (digest verified by the verifier); no Maven/Gradle
    command, dependency resolution or network access is used.
    """
    if not isinstance(config, JavaTestConfig):
        raise VerificationError("invalid_config")
    if not Path(config.executable).is_absolute() or not Path(config.launcher_jar).is_absolute():
        raise VerificationError("invalid_config")
    reports = Path(reports_dir)
    if not reports.is_absolute() or reports.exists():
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=JAVA_TEST_PROFILE_ID,
        argv=(
            str(config.executable),
            "-jar",
            str(config.launcher_jar),
            "execute",
            "--class-path",
            ".",
            "--reports-dir",
            str(reports),
            "--disable-ansi-colors",
            "--details=none",
            "--fail-if-no-tests",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


@dataclass(frozen=True)
class NodeTestConfig:
    executable: Path
    approved_sha256: str
    max_output_bytes: int = 4 * 1024 * 1024
    timeout_seconds: int = 600


def node_test_profile(config: NodeTestConfig, report_path: Path) -> CommandProfile:
    """Fixed `node --test` argv using the built-in JUnit reporter.

    Supported contract: Node.js >= 20 with the built-in test runner. No
    package-manager command, script name or dependency installation is used;
    installed dependencies are trusted operator state (documented in ADR-094).
    """
    if not isinstance(config, NodeTestConfig):
        raise VerificationError("invalid_config")
    if not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    report = Path(report_path)
    if not report.is_absolute() or report.exists():
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=NODE_TEST_PROFILE_ID,
        argv=(
            str(config.executable),
            "--test",
            "--test-reporter=junit",
            "--test-reporter-destination",
            str(report),
            "--no-warnings",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


@dataclass(frozen=True)
class PytestConfig:
    executable: Path
    approved_sha256: str
    max_output_bytes: int = 4 * 1024 * 1024
    timeout_seconds: int = 600


def pytest_profile(config: PytestConfig, report_path: Path) -> CommandProfile:
    """Fixed pytest argv for an approved interpreter; no caller arguments.

    `-I` isolates the interpreter from user site-packages and PYTHON* env,
    `--override-ini=addopts=` ignores configured extra arguments, and the JUnit
    report path is EIS-generated (never supplied by a caller or model).
    """
    if not isinstance(config, PytestConfig):
        raise VerificationError("invalid_config")
    if not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    report = Path(report_path)
    if not report.is_absolute() or report.exists():
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=PYTEST_PROFILE_ID,
        argv=(
            str(config.executable),
            "-I",
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--override-ini=addopts=",
            "--junitxml",
            str(report),
            "-q",
            "--tb=no",
            "--no-header",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


GITLEAKS_ENV_ALLOWLIST = frozenset({"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"})


class ProfileRunner(Protocol):
    def run_profile(
        self, project_id: str, profile_id: str, *, principal: str
    ) -> ExecutionResult: ...


class ProfileOverrideRunner(Protocol):
    def run_profile(
        self,
        project_id: str,
        profile_id: str,
        *,
        principal: str,
        profile_override: CommandProfile | None = None,
    ) -> ExecutionResult: ...


class GatewayProfileRunner:
    """Run one run-scoped fixed profile through the existing gateway."""

    def __init__(self, gateway: ProfileOverrideRunner, profile: CommandProfile) -> None:
        self._gateway = gateway
        self._profile = profile

    def run_profile(self, project_id: str, profile_id: str, *, principal: str) -> ExecutionResult:
        return self._gateway.run_profile(
            project_id,
            profile_id,
            principal=principal,
            profile_override=self._profile,
        )


def staged_gitleaks_runner_factory(
    gateway: ProfileOverrideRunner, config: GitleaksConfig
) -> Callable[[Path], ProfileRunner]:
    """Build a runner bound to the staged verified bytes for each run."""

    def factory(staged: Path) -> ProfileRunner:
        staged_config = GitleaksConfig(
            executable=staged,
            approved_sha256=config.approved_sha256,
            max_output_bytes=config.max_output_bytes,
            timeout_seconds=config.timeout_seconds,
        )
        return GatewayProfileRunner(gateway, gitleaks_profile(staged_config))

    return factory


@dataclass(frozen=True)
class GitleaksConfig:
    executable: Path
    approved_sha256: str
    max_output_bytes: int = 8 * 1024 * 1024
    timeout_seconds: int = 300


def gitleaks_profile(config: GitleaksConfig) -> CommandProfile:
    """Fixed scanner argv: no caller- or model-supplied executable or arguments."""
    if not isinstance(config, GitleaksConfig):
        raise VerificationError("invalid_config")
    if not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    return CommandProfile(
        profile_id=GITLEAKS_PROFILE_ID,
        argv=(
            str(config.executable),
            "detect",
            "--no-banner",
            "--redact",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--source",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


def semgrep_profile(config: GitleaksConfig, rules_path: Path) -> CommandProfile:
    """Fixed offline Semgrep argv with explicitly approved local rules."""
    if not isinstance(config, GitleaksConfig) or not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    rules = Path(rules_path)
    if not rules.is_absolute() or not rules.exists() or rules.is_symlink():
        raise VerificationError("rules_unapproved")
    return CommandProfile(
        profile_id=SEMGREP_PROFILE_ID,
        argv=(
            str(config.executable),
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--config",
            str(rules),
            "--max-target-bytes",
            "1048576",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


def semgrep_normalizer(payload: bytes) -> NormalizedScan:
    return normalize_semgrep(payload)


def osv_profile(config: GitleaksConfig, database_path: Path) -> CommandProfile:
    """Fixed offline OSV-Scanner argv against an approved local database."""
    if not isinstance(config, GitleaksConfig) or not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    database = Path(database_path)
    if not database.is_absolute() or not database.exists() or database.is_symlink():
        raise VerificationError("database_unapproved")
    return CommandProfile(
        profile_id=OSV_PROFILE_ID,
        argv=(
            str(config.executable),
            "scan",
            "--format",
            "json",
            "--offline",
            "--local-db-path",
            str(database),
            "--recursive",
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


def osv_normalizer(database_path: Path) -> Callable[[bytes], NormalizedScan]:
    """Freshness comes from the approved database; integrity came from staging."""
    modified = database_modified_ms(Path(database_path))

    def normalize(payload: bytes) -> NormalizedScan:
        return normalize_osv(payload, database_modified_ms=modified)

    return normalize


def trivy_profile(config: GitleaksConfig, database_path: Path) -> CommandProfile:
    """Fixed offline Trivy filesystem vulnerability argv against a local DB."""
    if not isinstance(config, GitleaksConfig) or not Path(config.executable).is_absolute():
        raise VerificationError("invalid_config")
    database = Path(database_path)
    if not database.is_absolute() or not database.is_dir() or database.is_symlink():
        raise VerificationError("database_unapproved")
    if not (database / "db" / "trivy.db").is_file():
        raise VerificationError("database_layout_invalid")
    return CommandProfile(
        profile_id=TRIVY_PROFILE_ID,
        argv=(
            str(config.executable),
            "fs",
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--offline-scan",
            "--skip-db-update",
            "--skip-check-update",
            "--skip-java-db-update",
            "--no-progress",
            "--cache-dir",
            str(database),
            ".",
        ),
        timeout_seconds=config.timeout_seconds,
        output_cap_bytes=config.max_output_bytes,
        minimum_tier="T1",
        needs_writable_workspace=False,
        env_allowlist=GITLEAKS_ENV_ALLOWLIST,
    )


def trivy_normalizer(database_path: Path) -> Callable[[bytes], NormalizedScan]:
    modified = database_modified_ms(Path(database_path))

    def normalize(payload: bytes) -> NormalizedScan:
        return normalize_trivy(payload, database_modified_ms=modified)

    return normalize


def staged_trivy_runner_factory(
    gateway: ProfileOverrideRunner, config: GitleaksConfig, staged_database: Path
) -> Callable[[Path], ProfileRunner]:
    def factory(staged: Path) -> ProfileRunner:
        staged_config = GitleaksConfig(
            executable=staged,
            approved_sha256=config.approved_sha256,
            max_output_bytes=config.max_output_bytes,
            timeout_seconds=config.timeout_seconds,
        )
        return GatewayProfileRunner(gateway, trivy_profile(staged_config, staged_database))

    return factory


def staged_osv_runner_factory(
    gateway: ProfileOverrideRunner, config: GitleaksConfig, staged_database: Path
) -> Callable[[Path], ProfileRunner]:
    """Bind each run to the staged verified binary and staged database."""

    def factory(staged: Path) -> ProfileRunner:
        staged_config = GitleaksConfig(
            executable=staged,
            approved_sha256=config.approved_sha256,
            max_output_bytes=config.max_output_bytes,
            timeout_seconds=config.timeout_seconds,
        )
        return GatewayProfileRunner(gateway, osv_profile(staged_config, staged_database))

    return factory


def staged_semgrep_runner_factory(
    gateway: ProfileOverrideRunner, config: GitleaksConfig, staged_rules: Path
) -> Callable[[Path], ProfileRunner]:
    """Bind each run to the staged verified binary and staged approved rules."""

    def factory(staged: Path) -> ProfileRunner:
        staged_config = GitleaksConfig(
            executable=staged,
            approved_sha256=config.approved_sha256,
            max_output_bytes=config.max_output_bytes,
            timeout_seconds=config.timeout_seconds,
        )
        return GatewayProfileRunner(gateway, semgrep_profile(staged_config, staged_rules))

    return factory


class ScannerVerifier:
    """One bounded scanner run with an audited ledger lifecycle."""

    def __init__(
        self,
        *,
        runner: ProfileRunner | None = None,
        runner_factory: Callable[[Path], ProfileRunner] | None = None,
        policy: PolicyService,
        store: VerificationStore,
        config: GitleaksConfig,
        normalizer: Callable[[bytes], NormalizedScan] | None = None,
        scanner_id: str = "gitleaks",
        profile_id: str = GITLEAKS_PROFILE_ID,
    ) -> None:
        if (runner is None) == (runner_factory is None):
            raise VerificationError("invalid_config")
        if scanner_id not in {"gitleaks", "semgrep", "osv-scanner", "trivy"}:
            raise VerificationError("invalid_config")
        self._runner = runner
        self._runner_factory = runner_factory
        self._scanner_id = scanner_id
        self._profile_id = profile_id
        self._normalizer = normalizer or (lambda payload: GitleaksAdapter().normalize_scan(payload))
        self._policy = policy
        self._store = store
        self._config = config

    def run(
        self,
        project_id: str,
        *,
        principal: str = "agent:eis.primary",
        actor: str = "system",
        now_ms: int | None = None,
    ) -> VerificationRunRecord:
        if not isinstance(project_id, str):
            raise VerificationError("invalid_project")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        run_id = f"vrun_{uuid.uuid4().hex}"
        digest: str | None = None
        scanner_error: str | None = None
        try:
            digest = verify_scanner_binary(self._config.executable, self._config.approved_sha256)
        except VerificationError as exc:
            scanner_error = exc.code

        try:
            actor_principal = Principal.parse(principal)
        except Exception:  # noqa: BLE001 - fail closed with a safe code
            raise VerificationError("invalid_principal") from None
        try:
            decision = self._policy.evaluate(
                PolicyRequest(
                    principal=actor_principal,
                    action=Action("security.scan"),
                    resource=Resource("project", identifier=project_id),
                    context=PolicyContext(source="agent"),
                )
            )
        except AuditIntegrityError:
            raise
        except Exception:  # noqa: BLE001 - invalid project or policy input
            raise VerificationError("invalid_project") from None
        if scanner_error is None and decision.effect != "allow":
            scanner_error = "policy_denied"

        self._store.record_start(
            VerificationRunStart(
                run_id=run_id,
                project_id=project_id,
                scanner_id=self._scanner_id,
                scanner_sha256=digest or self._config.approved_sha256,
                profile_id=self._profile_id,
                principal=principal,
                policy_decision_id=decision.decision_id,
                policy_version=decision.policy_version,
                policy_hash=decision.policy_hash,
                max_output_bytes=self._config.max_output_bytes,
                timeout_seconds=self._config.timeout_seconds,
                started_at_ms=now,
            ),
            actor=actor,
        )

        if scanner_error is not None:
            return self._store.record_terminal(
                _outcome(
                    run_id,
                    status="unavailable",
                    reason=scanner_error,
                    coverage=Coverage(limitations=("scanner_not_executed",)),
                    output=None,
                    findings=(),
                    ended=now + 1,
                ),
                actor=actor,
            )

        changed = False
        result: ExecutionResult | None = None
        with VerifiedScanner(self._config.executable, self._config.approved_sha256) as scanner:
            # Launch the protected staged copy of the verified bytes, never the
            # replaceable original pathname.
            staged = scanner.stage()
            active = (
                self._runner_factory(staged) if self._runner_factory is not None else self._runner
            )
            assert active is not None
            result = active.run_profile(project_id, GITLEAKS_PROFILE_ID, principal=principal)
            try:
                scanner.verify_staged()
            except VerificationError:
                changed = True

        assert result is not None
        raw = result.stdout
        output_bytes = len(raw)
        output_sha256 = hashlib.sha256(raw).hexdigest()
        if changed:
            terminal = _outcome(
                run_id,
                status="failed",
                reason="scanner_changed",
                coverage=Coverage(truncated=result.truncated, limitations=("result_discarded",)),
                output=(output_sha256, output_bytes),
                findings=(),
                ended=now + 2,
            )
            del raw
            return self._store.record_terminal(terminal, actor=actor)

        execution = classify_scanner_exit(
            result.exit_code, timed_out=result.timed_out, truncated=result.truncated
        )
        limitations: list[str] = ["gitleaks_reports_no_file_coverage"]
        if result.truncated:
            limitations.append("scanner_output_truncated")
        if result.status != "success" or execution != "completed":
            if result.error_code == "isolation_unavailable":
                status, reason = "unavailable", "isolation_unavailable"
            elif result.error_code in {"executable_unavailable", "profile_unavailable"}:
                status, reason = "unavailable", result.error_code
            else:
                status, reason = "failed", result.error_code or execution
            terminal = _outcome(
                run_id,
                status=status,
                reason=reason,
                coverage=Coverage(truncated=result.truncated, limitations=tuple(limitations)),
                output=(output_sha256, output_bytes),
                findings=(),
                ended=now + 2,
            )
            del raw
            return self._store.record_terminal(terminal, actor=actor)

        try:
            scan = self._normalizer(raw)
            if scan.scanner_errors:
                raise VerificationError("scanner_errors")
            coverage = Coverage(
                scanned_files=scan.coverage.scanned_files,
                skipped_files=scan.coverage.skipped_files,
                truncated=scan.coverage.truncated or result.truncated,
                limitations=tuple(
                    dict.fromkeys(
                        scan.coverage.limitations
                        + (("scanner_output_truncated",) if result.truncated else ())
                    )
                ),
            )
            findings = scan.findings
        except VerificationError as exc:
            terminal = _outcome(
                run_id,
                status="failed",
                reason=exc.code,
                coverage=Coverage(truncated=False, limitations=tuple(limitations)),
                output=(output_sha256, output_bytes),
                findings=(),
                ended=now + 2,
            )
            del raw
            return self._store.record_terminal(terminal, actor=actor)
        del raw
        return self._store.record_terminal(
            _outcome(
                run_id,
                status="completed",
                reason="completed",
                coverage=coverage,
                output=(output_sha256, output_bytes),
                findings=findings,
                ended=now + 2,
            ),
            actor=actor,
        )


GitleaksVerifier = ScannerVerifier


class PytestVerifier:
    """Bounded pytest run with an approved interpreter and structured evidence."""

    def __init__(
        self,
        *,
        runner_factory: Callable[[Path, Path], ProfileRunner],
        policy: PolicyService,
        store: VerificationStore,
        config: PytestConfig,
        runner_kind: str = "pytest",
    ) -> None:
        if runner_kind not in {
            "pytest",
            "node-test",
            "java-test",
            "flutter-test",
            "container-build",
        }:
            raise VerificationError("invalid_config")
        self._runner_factory = runner_factory
        self._policy = policy
        self._store = store
        self._config = config
        self._runner_kind = runner_kind
        self._profile_id = {
            "pytest": PYTEST_PROFILE_ID,
            "node-test": NODE_TEST_PROFILE_ID,
            "java-test": JAVA_TEST_PROFILE_ID,
            "flutter-test": FLUTTER_TEST_PROFILE_ID,
            "container-build": CONTAINER_BUILD_PROFILE_ID,
        }[runner_kind]

    def run(
        self,
        project_id: str,
        *,
        principal: str = "agent:eis.primary",
        actor: str = "system",
        now_ms: int | None = None,
    ) -> VerificationRunRecord:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        run_id = f"vrun_{uuid.uuid4().hex}"
        digest: str | None = None
        preflight: str | None = None
        try:
            digest = verify_scanner_binary(self._config.executable, self._config.approved_sha256)
        except VerificationError as exc:
            preflight = exc.code
        try:
            principal_obj = Principal.parse(principal)
        except Exception:  # noqa: BLE001 - fail closed with a safe code
            raise VerificationError("invalid_principal") from None
        try:
            decision = self._policy.evaluate(
                PolicyRequest(
                    principal=principal_obj,
                    action=Action("project.verify"),
                    resource=Resource("project", identifier=project_id),
                    context=PolicyContext(source="agent"),
                )
            )
        except AuditIntegrityError:
            raise
        except Exception:  # noqa: BLE001 - invalid project or policy input
            raise VerificationError("invalid_project") from None
        if preflight is None and decision.effect != "allow":
            preflight = "policy_denied"
        self._store.record_start(
            VerificationRunStart(
                run_id=run_id,
                project_id=project_id,
                scanner_id=self._runner_kind,
                scanner_sha256=digest or self._config.approved_sha256,
                profile_id=self._profile_id,
                principal=principal,
                policy_decision_id=decision.decision_id,
                policy_version=decision.policy_version,
                policy_hash=decision.policy_hash,
                max_output_bytes=self._config.max_output_bytes,
                timeout_seconds=self._config.timeout_seconds,
                started_at_ms=now,
            ),
            actor=actor,
        )
        if preflight is not None:
            return self._store.record_terminal(
                VerificationOutcome(
                    run_id=run_id,
                    status="unavailable",
                    reason_code=preflight,
                    coverage=Coverage(limitations=("tests_not_executed",)),
                    output_sha256=None,
                    output_bytes=None,
                    finding_count=0,
                    findings=(),
                    ended_at_ms=now + 1,
                ),
                actor=actor,
            )

        report_dir = Path(tempfile.mkdtemp(prefix="eis-pytest-"))
        java_reports = self._runner_kind == "java-test"
        flutter_machine = self._runner_kind == "flutter-test"
        container_build = self._runner_kind == "container-build"
        report_path = (
            report_dir
            if (java_reports or flutter_machine)
            else report_dir / ("image-id.txt" if container_build else "report.xml")
        )
        aggregate_sha256: str | None = None
        aggregate_bytes: int | None = None
        flutter_runner_failed = False
        flutter_done_success: bool | None = None
        changed = False
        raw = b""
        report_error: str | None = None
        tests: NormalizedTestRun | None = None
        result: ExecutionResult | None = None
        cleanup_error: str | None = None
        try:
            with VerifiedScanner(self._config.executable, self._config.approved_sha256) as scanner:
                # The interpreter stays in place: a copied Python executable
                # cannot locate its stdlib/site-packages. Identity is checked
                # before and after; the remaining dependency trust boundary is
                # documented in ADR-093.
                scanner.assert_unchanged()
                active = self._runner_factory(self._config.executable, report_path)
                result = active.run_profile(project_id, self._profile_id, principal=principal)
                try:
                    scanner.assert_unchanged()
                except VerificationError:
                    changed = True
            if flutter_machine:
                raw = result.stdout
                try:
                    flutter_run = normalize_flutter_machine(raw)
                except VerificationError as exc:
                    report_error = exc.code
                else:
                    tests = flutter_run.tests
                    flutter_runner_failed = flutter_run.runner_failed
                    flutter_done_success = flutter_run.done_success
            elif container_build:
                iidfile = report_dir / "image-id.txt"
                try:
                    if not iidfile.is_file():
                        report_error = "report_missing"
                    else:
                        raw = iidfile.read_bytes()
                        tests = normalize_container_build(raw)
                except OSError:
                    report_error = "report_unreadable"
                except VerificationError as exc:
                    report_error = exc.code
            elif java_reports:
                try:
                    aggregated = aggregate_junit_reports(report_dir)
                except VerificationError as exc:
                    report_error = exc.code
                else:
                    tests = aggregated.tests
                    aggregate_sha256 = aggregated.report_sha256
                    aggregate_bytes = aggregated.total_bytes
            else:
                try:
                    if not report_path.is_file():
                        report_error = "report_missing"
                    elif report_path.stat().st_size > MAX_TEST_REPORT_BYTES:
                        report_error = "report_too_large"
                    else:
                        raw = report_path.read_bytes()
                except OSError:
                    report_error = "report_unreadable"
                if report_error is None:
                    try:
                        tests = normalize_junit_xml(raw)
                    except VerificationError as exc:
                        report_error = exc.code
        finally:
            shutil.rmtree(report_dir, ignore_errors=True)
            if report_dir.exists():
                cleanup_error = "cleanup_failed"

        assert result is not None
        if java_reports:
            report_sha256 = aggregate_sha256
            output_bytes = aggregate_bytes
        else:
            report_sha256 = hashlib.sha256(raw).hexdigest() if raw else None
            output_bytes = len(raw) if raw else None
        exit_code = result.exit_code
        if changed:
            status, reason = "failed", "interpreter_changed"
        elif result.timed_out:
            status, reason = "failed", "timeout"
        elif result.truncated:
            status, reason = "failed", "output_truncated"
        elif result.error_code == "isolation_unavailable":
            status, reason = "unavailable", "isolation_unavailable"
        elif report_error is not None:
            status, reason = "failed", report_error
        elif self._runner_kind == "flutter-test":
            if (flutter_done_success is True and exit_code != 0) or (
                flutter_done_success is False and exit_code == 0
            ):
                status, reason = "failed", "inconsistent_exit"
            elif tests is None or tests.total == 0:
                status, reason = "failed", "no_tests"
            elif tests.failed or tests.errors or flutter_runner_failed:
                status, reason = "failed", "tests_failed"
            elif tests.total == tests.skipped:
                status, reason = "failed", "all_tests_skipped"
            elif exit_code != 0:
                status, reason = "failed", "runner_failed"
            else:
                status, reason = "completed", "tests_passed"
        elif self._runner_kind in {"node-test", "java-test", "container-build"}:
            if tests is None or tests.total == 0:
                status, reason = "failed", "no_tests"
            elif tests.failed or tests.errors:
                status, reason = "failed", "tests_failed"
            elif tests.total == tests.skipped:
                status, reason = "failed", "all_tests_skipped"
            elif exit_code != 0:
                status, reason = "failed", "runner_failed"
            else:
                status, reason = "completed", "tests_passed"
        elif exit_code == 5:
            status, reason = "failed", "no_tests_collected"
        elif exit_code == 2:
            status, reason = "failed", "interrupted"
        elif exit_code == 3:
            status, reason = "failed", "internal_error"
        elif exit_code == 4:
            status, reason = "failed", "usage_error"
        elif tests is None or tests.total == 0:
            status, reason = "failed", "no_tests"
        elif tests.failed or tests.errors or exit_code == 1:
            status, reason = "failed", "tests_failed"
        elif tests.total == tests.skipped:
            status, reason = "failed", "all_tests_skipped"
        elif exit_code != 0:
            status, reason = "failed", "runner_failed"
        else:
            status, reason = "completed", "tests_passed"
        if cleanup_error is not None and status == "completed":
            status, reason = "failed", "cleanup_failed"
        prefix = {
            "flutter-test": "flutter",
            "container-build": "container",
        }.get(self._runner_kind, "pytest")
        limitations = [f"{prefix}_no_coverage_data"]
        if tests is not None and tests.skipped:
            limitations.append(f"{prefix}_skipped_tests")
        if result.truncated:
            limitations.append(f"{prefix}_output_truncated")
        return self._store.record_terminal(
            VerificationOutcome(
                run_id=run_id,
                status=status,  # type: ignore[arg-type]
                reason_code=reason,
                coverage=Coverage(limitations=tuple(limitations)),
                output_sha256=report_sha256,
                output_bytes=output_bytes,
                finding_count=0,
                findings=(),
                ended_at_ms=now + 2,
                test_results=tests,
                report_sha256=report_sha256 if tests is not None else None,
            ),
            actor=actor,
        )


def _outcome(
    run_id: str,
    *,
    status: str,
    reason: str,
    coverage: Coverage,
    output: tuple[str, int] | None,
    findings: tuple[object, ...],
    ended: int,
) -> VerificationOutcome:
    return VerificationOutcome(
        run_id=run_id,
        status=status,  # type: ignore[arg-type]
        reason_code=reason,
        coverage=coverage,
        output_sha256=None if output is None else output[0],
        output_bytes=None if output is None else output[1],
        finding_count=len(findings),
        findings=findings,  # type: ignore[arg-type]
        ended_at_ms=ended,
    )
