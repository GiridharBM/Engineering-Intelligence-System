# SPDX-License-Identifier: Apache-2.0

"""Typed verification adapter contracts and normalized findings (ADR-089).

Adapters detect an operator-approved scanner, describe a fixed command, and
normalize bounded scanner output into findings with stable fingerprints. Raw
scanner output and detected secret values are never returned or persisted:
only counts, hashes, rule IDs, severities and evidence references leave an
adapter. A missing tool is `unavailable`; invalid output is `error`; neither can
produce a pass. Binary identity is an operator-approved SHA-256 digest checked
before execution.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol
from xml.etree import ElementTree

from eis.core.project_roots import is_junction

CONTRACT_VERSION = "verification-adapter-v1"
NORMALIZER_VERSION = "findings-v1"
MAX_SCANNER_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 10_000

ScannerId = Literal["gitleaks", "semgrep", "osv-scanner", "trivy"]
Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
SCANNERS: frozenset[str] = frozenset({"gitleaks", "semgrep", "osv-scanner", "trivy"})

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RELATIVE_PATH_RE = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._/-]{0,511}$")


class VerificationError(RuntimeError):
    """A content-free adapter or normalization failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ScannerDetection:
    scanner_id: str
    available: bool
    executable_sha256: str | None
    version: str | None
    reason_code: str | None


@dataclass
class Coverage:
    scanned_files: int = 0
    skipped_files: int = 0
    truncated: bool = False
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class RawScannerResult:
    """Bounded, content-free view of one scanner run (never raw output)."""

    scanner_id: str
    exit_code: int | None
    stdout_sha256: str
    stdout_bytes: int
    stderr_sha256: str
    stderr_bytes: int
    timed_out: bool
    truncated: bool
    error_code: str | None = None


@dataclass(frozen=True)
class Finding:
    scanner: str
    rule_id: str
    severity: Severity
    category: str
    file_path: str
    line: int
    title: str
    fingerprint: str
    evidence_ref: str
    package: str | None = None
    ecosystem: str | None = None
    advisory_id: str | None = None


def scanner_binary_sha256(path: Path) -> str:
    """Stream one executable and return its SHA-256 (never the path)."""
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        raise VerificationError("scanner_unavailable") from None
    return digest.hexdigest()


def verify_scanner_binary(path: Path, approved_sha256: str) -> str:
    """Require an operator-approved digest before any scanner execution."""
    if not isinstance(approved_sha256, str) or not _HASH_RE.fullmatch(approved_sha256):
        raise VerificationError("scanner_digest_invalid")
    actual = scanner_binary_sha256(path)
    if actual != approved_sha256:
        raise VerificationError("scanner_unapproved")
    return actual


@dataclass
class VerifiedScanner:
    """Hold an opened scanner binary so replacement before launch is detected."""

    path: Path
    approved_sha256: str
    _handle: object | None = None
    _identity: tuple[int, int] | None = None
    _size: int = 0
    _mtime_ns: int = 0
    _staged: Path | None = None

    def __enter__(self) -> VerifiedScanner:
        try:
            handle = Path(self.path).open("rb")
        except OSError:
            raise VerificationError("scanner_unavailable") from None
        metadata = os.fstat(handle.fileno())
        digest = hashlib.sha256()
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
        if digest.hexdigest() != self.approved_sha256:
            handle.close()
            raise VerificationError("scanner_unapproved")
        self._handle = handle
        self._identity = (metadata.st_dev, metadata.st_ino)
        self._size = metadata.st_size
        self._mtime_ns = metadata.st_mtime_ns
        return self

    def stage(self) -> Path:
        """Copy the verified bytes into a private 0700 directory and re-hash.

        The staged copy, not the original pathname, is what must be launched:
        after this returns, replacing the original binary cannot change the
        bytes that will execute. Same-user attackers remain out of scope (they
        can already control the process); the private directory blocks other
        users on POSIX and the file is exclusively created.
        """
        if self._handle is None:
            raise VerificationError("scanner_unverified")
        directory = Path(tempfile.mkdtemp(prefix="eis-scanner-"))
        try:
            os.chmod(directory, 0o700)
            target = directory / (Path(self.path).name or "scanner")
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            with os.fdopen(descriptor, "wb") as out:
                self._handle.seek(0)  # type: ignore[attr-defined]
                while chunk := self._handle.read(1024 * 1024):  # type: ignore[attr-defined]
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.chmod(target, 0o700)
            if scanner_binary_sha256(target) != self.approved_sha256:
                raise VerificationError("scanner_changed")
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        self._staged = directory
        return target

    def verify_staged(self) -> None:
        """Re-hash the staged copy; any change discards its result."""
        if self._staged is None:
            raise VerificationError("scanner_unverified")
        files = [item for item in self._staged.iterdir() if item.is_file()]
        if len(files) != 1 or scanner_binary_sha256(files[0]) != self.approved_sha256:
            raise VerificationError("scanner_changed")

    def assert_unchanged(self) -> None:
        """Recheck identity immediately before launch (bounded TOCTOU window)."""
        if self._handle is None or self._identity is None:
            raise VerificationError("scanner_unverified")
        opened = os.fstat(self._handle.fileno())  # type: ignore[attr-defined]
        try:
            current = os.stat(self.path)
        except OSError:
            raise VerificationError("scanner_changed") from None
        if (
            (opened.st_dev, opened.st_ino) != self._identity
            or (current.st_dev, current.st_ino) != self._identity
            or current.st_size != self._size
            or current.st_mtime_ns != self._mtime_ns
        ):
            raise VerificationError("scanner_changed")

    def __exit__(self, exc_type: object, *_args: object) -> None:
        staged = self._staged
        self._staged = None
        if staged is not None:
            shutil.rmtree(staged, ignore_errors=True)
            if staged.exists() and exc_type is None:
                raise VerificationError("cleanup_failed")
        handle = self._handle
        self._handle = None
        if handle is not None:
            handle.close()  # type: ignore[attr-defined]


_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._-]{0,127}$")


def _safe_relative_path(value: object) -> str:
    """Validate before normalizing: no absolute, drive, UNC or traversal forms."""
    if not isinstance(value, str) or not value or len(value) > 512:
        raise VerificationError("invalid_output")
    if any(ord(char) < 0x20 for char in value):
        raise VerificationError("invalid_output")
    if "\\" in value:
        raise VerificationError("invalid_output")
    if value.startswith("/") or value.startswith("//"):
        raise VerificationError("invalid_output")
    if re.match(r"^[A-Za-z]:", value):
        raise VerificationError("invalid_output")
    segments = value.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise VerificationError("invalid_output")
    if len(segments) > 64 or not all(_SEGMENT_RE.fullmatch(part) for part in segments):
        raise VerificationError("invalid_output")
    if ".." in value:
        raise VerificationError("invalid_output")
    return value


_TRUSTED_TITLES: dict[str, str] = {
    "generic-api-key": "Generic API key",
    "private-key": "Private key",
    "aws-access-token": "AWS credential",
    "github-pat": "GitHub credential",
    "jwt": "JSON Web Token",
    "slack-access-token": "Slack credential",
    "stripe-access-token": "Stripe credential",
    "password": "Password assignment",
}
_TRUSTED_TITLE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("aws-", "AWS credential"),
    ("github-", "GitHub credential"),
    ("gitlab-", "GitLab credential"),
    ("private-key", "Private key"),
    ("slack-", "Slack credential"),
    ("stripe-", "Stripe credential"),
)


def _trusted_title(rule_id: str) -> str:
    """Titles come from EIS constants only, never from scanner text."""
    if rule_id in _TRUSTED_TITLES:
        return _TRUSTED_TITLES[rule_id]
    for prefix, title in _TRUSTED_TITLE_PREFIXES:
        if rule_id.startswith(prefix):
            return title
    return "Secret detected"


def _severity(value: object) -> Severity:
    if not isinstance(value, str):
        return "medium"
    lowered = value.strip().lower()
    mapping = {
        "critical": "critical",
        "high": "high",
        "error": "high",
        "medium": "medium",
        "warning": "medium",
        "low": "low",
        "info": "info",
    }
    return mapping.get(lowered, "medium")  # type: ignore[return-value]


def finding_fingerprint(
    *, scanner: str, rule_id: str, file_path: str, line: int, title: str, extra: str = ""
) -> str:
    """Stable across runs; deliberately contains no secret or match material."""
    payload = json.dumps(
        {
            "extra": extra,
            "file": file_path,
            "line": line,
            "rule": rule_id,
            "scanner": scanner,
            "title": title,
            "version": NORMALIZER_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def normalize_gitleaks(
    payload: bytes | str, *, evidence_prefix: str = "scan"
) -> tuple[Finding, ...]:
    """Strictly normalize bounded Gitleaks JSON; secrets are discarded immediately."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_SCANNER_OUTPUT_BYTES:
        raise VerificationError("output_too_large")
    try:
        data = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VerificationError("invalid_output") from None
    if not isinstance(data, list):
        raise VerificationError("invalid_output")
    if len(data) > MAX_FINDINGS:
        raise VerificationError("too_many_findings")
    findings: dict[str, Finding] = {}
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise VerificationError("invalid_output")
        rule_id = item.get("RuleID")
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", rule_id):
            raise VerificationError("invalid_output")
        file_path = _safe_relative_path(item.get("File"))
        line = item.get("StartLine", 0)
        if isinstance(line, bool) or not isinstance(line, int) or not 0 <= line <= 10_000_000:
            raise VerificationError("invalid_output")
        # Scanner descriptions, Secret and Match are never read or persisted.
        title = _trusted_title(rule_id)
        severity = _severity(item.get("Severity") or item.get("Level"))
        fingerprint = finding_fingerprint(
            scanner="gitleaks",
            rule_id=rule_id,
            file_path=file_path,
            line=line,
            title=title,
        )
        if fingerprint in findings:
            continue
        findings[fingerprint] = Finding(
            scanner="gitleaks",
            rule_id=rule_id,
            severity=severity,
            category="secret",
            file_path=file_path,
            line=line,
            title=title,
            fingerprint=fingerprint,
            evidence_ref=f"{evidence_prefix}_{index:06d}",
        )
    return tuple(findings[key] for key in sorted(findings))


RunStatus = Literal["running", "completed", "failed", "unavailable", "verification_unverified"]
TerminalRunStatus = Literal["completed", "failed", "unavailable", "verification_unverified"]


def classify_scanner_exit(exit_code: int | None, *, timed_out: bool, truncated: bool) -> str:
    """Scanner exit semantics: 0 is a clean run (findings are data), else failure.

    Gitleaks is invoked with `--exit-code 0`, so a nonzero code means the run
    itself failed, never that findings exist. Findings never make a run failed.
    """
    if timed_out:
        return "timeout"
    if truncated:
        return "output_truncated"
    if exit_code is None:
        return "execution_error"
    if exit_code != 0:
        return "scanner_failed"
    return "completed"


@dataclass(frozen=True)
class VerificationRunStart:
    run_id: str
    project_id: str
    scanner_id: str
    scanner_sha256: str
    profile_id: str
    principal: str
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    max_output_bytes: int
    timeout_seconds: int
    started_at_ms: int


@dataclass(frozen=True)
class VerificationOutcome:
    run_id: str
    status: TerminalRunStatus
    reason_code: str
    coverage: Coverage
    output_sha256: str | None
    output_bytes: int | None
    finding_count: int
    findings: tuple[Finding, ...]
    ended_at_ms: int
    test_results: NormalizedTestRun | None = None
    report_sha256: str | None = None


@dataclass(frozen=True)
class VerificationRunRecord:
    run_id: str
    project_id: str
    scanner_id: str
    scanner_sha256: str
    profile_id: str
    principal: str
    status: RunStatus
    reason_code: str | None
    coverage: Coverage | None
    output_sha256: str | None
    output_bytes: int | None
    finding_count: int
    started_at_ms: int
    ended_at_ms: int | None
    duration_ms: int | None


class VerificationStore(Protocol):
    def record_start(
        self, start: VerificationRunStart, *, actor: str = "system"
    ) -> VerificationRunRecord: ...

    def record_terminal(
        self, outcome: VerificationOutcome, *, actor: str = "system"
    ) -> VerificationRunRecord: ...

    def get_run(self, run_id: str) -> VerificationRunRecord: ...

    def list_runs(
        self, *, project_id: str | None = None, limit: int = 50
    ) -> tuple[VerificationRunRecord, ...]: ...

    def list_findings(self, run_id: str, *, limit: int = 100) -> tuple[Finding, ...]: ...

    def get_test_results(self, run_id: str) -> NormalizedTestRun | None: ...

    def recover_unverified(
        self, run_id: str, *, actor: str = "system", now_ms: int | None = None
    ) -> VerificationRunRecord: ...


@dataclass(frozen=True)
class NormalizedScan:
    findings: tuple[Finding, ...]
    coverage: Coverage
    scanner_errors: int


_SEMGREP_TITLES: dict[str, str] = {
    "python": "Python rule finding",
    "javascript": "JavaScript rule finding",
    "typescript": "TypeScript rule finding",
    "java": "Java rule finding",
    "go": "Go rule finding",
    "generic": "Generic rule finding",
    "secrets": "Potential secret exposure",
    "dockerfile": "Container configuration finding",
}


def _trusted_semgrep_title(rule_id: str) -> str:
    namespace = rule_id.split(".")[0].lower()
    return _SEMGREP_TITLES.get(namespace, "Static analysis finding")


def _bounded_count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000:
        raise VerificationError("invalid_output")
    return value


def normalize_semgrep(payload: bytes | str, *, evidence_prefix: str = "scan") -> NormalizedScan:
    """Strictly normalize bounded Semgrep JSON; messages and snippets discarded."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_SCANNER_OUTPUT_BYTES:
        raise VerificationError("output_too_large")
    try:
        data = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VerificationError("invalid_output") from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise VerificationError("invalid_output")
    results = data["results"]
    if len(results) > MAX_FINDINGS:
        raise VerificationError("too_many_findings")
    raw_errors = data.get("errors", [])
    if not isinstance(raw_errors, list) or len(raw_errors) > MAX_FINDINGS:
        raise VerificationError("invalid_output")
    scanner_errors = len(raw_errors)

    scanned = skipped = 0
    limitations: list[str] = []
    paths = data.get("paths")
    if isinstance(paths, dict):
        if isinstance(paths.get("scanned"), list):
            scanned = min(len(paths["scanned"]), 1_000_000)
        if isinstance(paths.get("skipped"), list):
            skipped = min(len(paths["skipped"]), 1_000_000)
            if skipped:
                limitations.append("semgrep_skipped_files")
    else:
        limitations.append("semgrep_paths_missing")
    if scanner_errors:
        limitations.append("semgrep_errors")
    truncated = len(results) >= MAX_FINDINGS
    if truncated:
        limitations.append("semgrep_results_truncated")

    findings: dict[str, Finding] = {}
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            raise VerificationError("invalid_output")
        rule_id = item.get("check_id")
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", rule_id):
            raise VerificationError("invalid_output")
        file_path = _safe_relative_path(item.get("path"))
        start = item.get("start")
        if not isinstance(start, dict):
            raise VerificationError("invalid_output")
        line = _bounded_count(start.get("line"))
        extra = item.get("extra")
        severity = _severity(extra.get("severity") if isinstance(extra, dict) else None)
        title = _trusted_semgrep_title(rule_id)
        fingerprint = finding_fingerprint(
            scanner="semgrep",
            rule_id=rule_id,
            file_path=file_path,
            line=line,
            title=title,
        )
        if fingerprint in findings:
            continue
        findings[fingerprint] = Finding(
            scanner="semgrep",
            rule_id=rule_id,
            severity=severity,
            category="static_analysis",
            file_path=file_path,
            line=line,
            title=title,
            fingerprint=fingerprint,
            evidence_ref=f"{evidence_prefix}_{index:06d}",
        )
    return NormalizedScan(
        findings=tuple(findings[key] for key in sorted(findings)),
        coverage=Coverage(
            scanned_files=scanned,
            skipped_files=skipped,
            truncated=truncated,
            limitations=tuple(limitations),
        ),
        scanner_errors=scanner_errors,
    )


OSV_SUPPORTED_ECOSYSTEMS = frozenset(
    {
        "npm",
        "PyPI",
        "cargo",
        "Go",
        "Maven",
        "NuGet",
        "RubyGems",
        "Packagist",
        "Pub",
        "Hex",
        "CRAN",
        "SwiftURL",
        "GitHub Actions",
    }
)
OSV_MAX_DATABASE_AGE_MS = 30 * 86_400_000
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9._@/+:-]{1,128}$")
_ADVISORY_RE = re.compile(r"^[A-Za-z0-9-]{3,64}$")


def _osv_severity(value: object) -> Severity:
    if isinstance(value, dict):
        label = value.get("severity")
        if isinstance(label, str):
            lowered = label.strip().lower()
            if lowered in {"critical", "high", "medium", "moderate", "low"}:
                return ({"moderate": "medium"}).get(lowered, lowered)  # type: ignore[return-value]
    return "medium"


def normalize_osv(
    payload: bytes | str,
    *,
    evidence_prefix: str = "scan",
    database_modified_ms: int | None = None,
    now_ms: int | None = None,
) -> NormalizedScan:
    """Strictly normalize bounded OSV-Scanner JSON; descriptions and URLs discarded."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_SCANNER_OUTPUT_BYTES:
        raise VerificationError("output_too_large")
    try:
        data = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VerificationError("invalid_output") from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise VerificationError("invalid_output")
    results = data["results"]
    if len(results) > MAX_FINDINGS:
        raise VerificationError("too_many_findings")

    findings: dict[str, Finding] = {}
    scanned = 0
    unsupported = 0
    total = 0
    for result in results:
        if not isinstance(result, dict):
            raise VerificationError("invalid_output")
        source = result.get("source")
        if isinstance(source, dict) and source.get("path") is not None:
            file_path = _safe_relative_path(source.get("path"))
        else:
            file_path = "dependency-manifest"
        packages = result.get("packages")
        if not isinstance(packages, list):
            raise VerificationError("invalid_output")
        scanned += 1
        for entry in packages:
            if not isinstance(entry, dict):
                raise VerificationError("invalid_output")
            package = entry.get("package")
            if not isinstance(package, dict):
                raise VerificationError("invalid_output")
            name = package.get("name")
            if not isinstance(name, str) or not _PACKAGE_RE.fullmatch(name):
                raise VerificationError("invalid_output")
            ecosystem_value = package.get("ecosystem")
            ecosystem = (
                ecosystem_value
                if isinstance(ecosystem_value, str) and ecosystem_value in OSV_SUPPORTED_ECOSYSTEMS
                else None
            )
            if ecosystem is None:
                unsupported += 1
            version = package.get("version")
            version_text = version if isinstance(version, str) else ""
            vulnerabilities = entry.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1_000:
                raise VerificationError("invalid_output")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    raise VerificationError("invalid_output")
                advisory = vulnerability.get("id")
                if not isinstance(advisory, str) or not _ADVISORY_RE.fullmatch(advisory):
                    raise VerificationError("invalid_output")
                total += 1
                if total > MAX_FINDINGS:
                    raise VerificationError("too_many_findings")
                fingerprint = finding_fingerprint(
                    scanner="osv-scanner",
                    rule_id=advisory,
                    file_path=file_path,
                    line=0,
                    title="Vulnerable dependency",
                    extra=f"{name}@{version_text}:{ecosystem or 'unknown'}",
                )
                if fingerprint in findings:
                    continue
                findings[fingerprint] = Finding(
                    scanner="osv-scanner",
                    rule_id=advisory,
                    severity=_osv_severity(vulnerability.get("database_specific")),
                    category="dependency",
                    file_path=file_path,
                    line=0,
                    title="Vulnerable dependency",
                    fingerprint=fingerprint,
                    evidence_ref=f"{evidence_prefix}_{len(findings):06d}",
                    package=name,
                    ecosystem=ecosystem,
                    advisory_id=advisory,
                )

    limitations: list[str] = []
    if unsupported:
        limitations.append("osv_unsupported_ecosystem")
    if not results:
        limitations.append("osv_no_manifests")
    if database_modified_ms is None:
        limitations.append("osv_database_freshness_unknown")
    else:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if (
            database_modified_ms > now + 86_400_000
            or now - database_modified_ms > OSV_MAX_DATABASE_AGE_MS
        ):
            limitations.append("osv_database_stale")
    return NormalizedScan(
        findings=tuple(findings[key] for key in sorted(findings)),
        coverage=Coverage(
            scanned_files=scanned,
            skipped_files=0,
            truncated=False,
            limitations=tuple(limitations),
        ),
        scanner_errors=0,
    )


@dataclass(frozen=True)
class OsvScannerAdapter:
    """Third scanner adapter: offline OSV-Scanner with a pinned local database."""

    database_path: Path
    scanner_id: str = "osv-scanner"

    def __post_init__(self) -> None:
        database = Path(self.database_path)
        if not database.is_absolute() or not database.exists() or database.is_symlink():
            raise VerificationError("database_unapproved")

    def detect(self, executable: Path | None, approved_sha256: str) -> ScannerDetection:
        if executable is None or not Path(executable).is_file():
            return ScannerDetection("osv-scanner", False, None, None, "scanner_unavailable")
        try:
            digest = verify_scanner_binary(Path(executable), approved_sha256)
        except VerificationError as exc:
            return ScannerDetection("osv-scanner", False, None, None, exc.code)
        return ScannerDetection("osv-scanner", True, digest, None, None)

    def database_modified_ms(self) -> int | None:
        database = Path(self.database_path)
        try:
            if database.is_dir():
                newest = 0
                for index, item in enumerate(database.rglob("*")):
                    if index >= 10_000:
                        break
                    if item.is_file() and not item.is_symlink():
                        newest = max(newest, item.stat().st_mtime_ns // 1_000_000)
                return newest or None
            return database.stat().st_mtime_ns // 1_000_000
        except OSError:
            return None

    def command(self, project_root: Path) -> tuple[str, ...]:
        # Fixed offline argv for the supported OSV-Scanner line: no remote
        # queries, downloads, telemetry or dependency installation. A binary
        # whose flags differ fails as invalid output, never as a pass.
        return (
            "osv-scanner",
            "scan",
            "--format",
            "json",
            "--offline",
            "--local-db-path",
            str(self.database_path),
            "--recursive",
            str(Path(project_root)),
        )

    def normalize_scan(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> NormalizedScan:
        return normalize_osv(
            payload,
            evidence_prefix=evidence_prefix,
            database_modified_ms=self.database_modified_ms(),
        )

    def normalize(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> tuple[Finding, ...]:
        return self.normalize_scan(payload, evidence_prefix=evidence_prefix).findings


def _tree_files(root: Path) -> list[Path]:
    target = Path(root)
    if target.is_symlink():
        raise VerificationError("database_unsafe")
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise VerificationError("database_unavailable")
    found: list[Path] = []
    stack: list[tuple[Path, int]] = [(target, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > 32:
            raise VerificationError("database_limit")
        try:
            with os.scandir(current) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
                for entry in entries:
                    path = Path(entry.path)
                    if entry.is_symlink() or is_junction(path):
                        raise VerificationError("database_unsafe")
                    metadata = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(metadata.st_mode):
                        stack.append((path, depth + 1))
                    elif stat.S_ISREG(metadata.st_mode):
                        found.append(path)
                    else:
                        raise VerificationError("database_unsafe")
        except OSError:
            raise VerificationError("database_unavailable") from None
    return sorted(found)


def tree_sha256(
    root: Path, *, max_files: int = 10_000, max_bytes: int = 2 * 1024 * 1024 * 1024
) -> str:
    """Deterministic digest over a file or directory tree (paths + file hashes)."""
    target = Path(root)
    files = _tree_files(target)
    if len(files) > max_files:
        raise VerificationError("database_limit")
    digest = hashlib.sha256()
    total = 0
    for file in files:
        relative = file.relative_to(target).as_posix() if target.is_dir() else file.name
        file_digest = hashlib.sha256()
        with file.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                file_digest.update(chunk)
                total += len(chunk)
                if total > max_bytes:
                    raise VerificationError("database_limit")
        digest.update(relative.encode("utf-8") + b"\x00")
        digest.update(file_digest.hexdigest().encode("ascii") + b"\n")
    return digest.hexdigest()


def database_modified_ms(path: Path) -> int | None:
    """Freshness metadata only; never used as an integrity signal."""
    try:
        target = Path(path)
        if target.is_dir():
            newest = 0
            for index, item in enumerate(target.rglob("*")):
                if index >= 10_000:
                    break
                if item.is_file() and not item.is_symlink():
                    newest = max(newest, item.stat().st_mtime_ns // 1_000_000)
            return newest or None
        return target.stat().st_mtime_ns // 1_000_000
    except OSError:
        return None


def _copy_private(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as out, source.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())


@dataclass
class VerifiedDatabase:
    """Copy a digest-pinned database tree into a private staging directory."""

    path: Path
    approved_sha256: str
    _staged: Path | None = None

    def __enter__(self) -> Path:
        if not _HASH_RE.fullmatch(self.approved_sha256 or ""):
            raise VerificationError("database_digest_invalid")
        if tree_sha256(self.path) != self.approved_sha256:
            raise VerificationError("database_unapproved")
        directory = Path(tempfile.mkdtemp(prefix="eis-osv-db-"))
        try:
            target = directory / "db"
            for file in _tree_files(self.path):
                relative = (
                    file.relative_to(self.path).as_posix()
                    if Path(self.path).is_dir()
                    else file.name
                )
                _copy_private(file, target / relative)
            if tree_sha256(target) != self.approved_sha256:
                raise VerificationError("database_changed")
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        self._staged = directory
        return target

    def verify_staged(self) -> None:
        if self._staged is None:
            raise VerificationError("database_unverified")
        if tree_sha256(self._staged / "db") != self.approved_sha256:
            raise VerificationError("database_changed")

    def __exit__(self, exc_type: object, *_args: object) -> None:
        staged = self._staged
        self._staged = None
        if staged is not None:
            shutil.rmtree(staged, ignore_errors=True)
            if staged.exists() and exc_type is None:
                raise VerificationError("cleanup_failed")


_TRIVY_ECOSYSTEMS: dict[str, str] = {
    "npm": "npm",
    "pip": "PyPI",
    "cargo": "cargo",
    "gomod": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
    "pub": "Pub",
    "hex": "Hex",
}


def _trivy_target(value: object) -> str:
    if value == ".":
        return "project"
    return _safe_relative_path(value)


def _trivy_severity(value: object) -> Severity:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"critical", "high", "medium", "low"}:
            return lowered  # type: ignore[return-value]
    return "medium"


def normalize_trivy(
    payload: bytes | str,
    *,
    evidence_prefix: str = "scan",
    database_modified_ms: int | None = None,
    now_ms: int | None = None,
) -> NormalizedScan:
    """Strictly normalize bounded Trivy filesystem JSON; free text is discarded."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_SCANNER_OUTPUT_BYTES:
        raise VerificationError("output_too_large")
    try:
        data = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VerificationError("invalid_output") from None
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise VerificationError("invalid_output")
    results = data["Results"]
    if len(results) > MAX_FINDINGS:
        raise VerificationError("too_many_findings")

    findings: dict[str, Finding] = {}
    scanned = 0
    unsupported = 0
    non_vulnerability = 0
    total = 0
    for result in results:
        if not isinstance(result, dict):
            raise VerificationError("invalid_output")
        target = _trivy_target(result.get("Target", "project"))
        scanned += 1
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1_000:
            raise VerificationError("invalid_output")
        if result.get("Secrets") or result.get("Misconfigurations"):
            non_vulnerability += 1
        ecosystem = _TRIVY_ECOSYSTEMS.get(str(result.get("Type", "")))
        if ecosystem is None and vulnerabilities:
            unsupported += 1
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise VerificationError("invalid_output")
            advisory = vulnerability.get("VulnerabilityID")
            if not isinstance(advisory, str) or not _ADVISORY_RE.fullmatch(advisory):
                raise VerificationError("invalid_output")
            package = vulnerability.get("PkgName")
            if not isinstance(package, str) or not _PACKAGE_RE.fullmatch(package):
                raise VerificationError("invalid_output")
            version = vulnerability.get("InstalledVersion")
            version_text = version if isinstance(version, str) else ""
            total += 1
            if total > MAX_FINDINGS:
                raise VerificationError("too_many_findings")
            fingerprint = finding_fingerprint(
                scanner="trivy",
                rule_id=advisory,
                file_path=target,
                line=0,
                title="Vulnerable dependency",
                extra=f"{package}@{version_text}:{ecosystem or 'unknown'}:{target}",
            )
            if fingerprint in findings:
                continue
            findings[fingerprint] = Finding(
                scanner="trivy",
                rule_id=advisory,
                severity=_trivy_severity(vulnerability.get("Severity")),
                category="dependency",
                file_path=target,
                line=0,
                title="Vulnerable dependency",
                fingerprint=fingerprint,
                evidence_ref=f"{evidence_prefix}_{len(findings):06d}",
                package=package,
                ecosystem=ecosystem,
                advisory_id=advisory,
            )

    limitations: list[str] = []
    if unsupported:
        limitations.append("trivy_unsupported_ecosystem")
    if non_vulnerability:
        limitations.append("trivy_non_vulnerability_results")
    if not results:
        limitations.append("trivy_no_targets")
    if database_modified_ms is None:
        limitations.append("trivy_database_freshness_unknown")
    else:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if (
            database_modified_ms > now + 86_400_000
            or now - database_modified_ms > OSV_MAX_DATABASE_AGE_MS
        ):
            limitations.append("trivy_database_stale")
    return NormalizedScan(
        findings=tuple(findings[key] for key in sorted(findings)),
        coverage=Coverage(
            scanned_files=scanned,
            skipped_files=0,
            truncated=False,
            limitations=tuple(limitations),
        ),
        scanner_errors=0,
    )


@dataclass(frozen=True)
class TrivyAdapter:
    """Fourth scanner adapter: offline filesystem vulnerability scan, local DB only."""

    database_path: Path
    scanner_id: str = "trivy"

    def __post_init__(self) -> None:
        database = Path(self.database_path)
        if not database.is_absolute() or not database.is_dir() or database.is_symlink():
            raise VerificationError("database_unapproved")
        # Documented Trivy cache layout for a pinned local vulnerability DB.
        if not (database / "db" / "trivy.db").is_file():
            raise VerificationError("database_layout_invalid")

    def detect(self, executable: Path | None, approved_sha256: str) -> ScannerDetection:
        if executable is None or not Path(executable).is_file():
            return ScannerDetection("trivy", False, None, None, "scanner_unavailable")
        try:
            digest = verify_scanner_binary(Path(executable), approved_sha256)
        except VerificationError as exc:
            return ScannerDetection("trivy", False, None, None, exc.code)
        return ScannerDetection("trivy", True, digest, None, None)

    def command(self, project_root: Path) -> tuple[str, ...]:
        # Fixed offline filesystem scan: no image/registry access, no DB or
        # check updates, no telemetry, no progress output. The project root is
        # the only variable and comes from the registered root.
        return (
            "trivy",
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
            str(self.database_path),
            str(Path(project_root)),
        )

    def normalize_scan(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> NormalizedScan:
        return normalize_trivy(
            payload,
            evidence_prefix=evidence_prefix,
            database_modified_ms=database_modified_ms(self.database_path),
        )

    def normalize(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> tuple[Finding, ...]:
        return self.normalize_scan(payload, evidence_prefix=evidence_prefix).findings


MAX_TEST_REPORT_BYTES = 4 * 1024 * 1024
MAX_TESTCASES = 10_000
_UNSAFE_XML = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


@dataclass(frozen=True)
class NormalizedTestRun:
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int
    duration_ms: int
    status: str


def _test_time(value: str | None) -> float:
    if value is None:
        return 0.0
    try:
        seconds = float(value)
    except ValueError:
        raise VerificationError("invalid_output") from None
    if seconds != seconds or not 0.0 <= seconds <= 86_400.0:
        raise VerificationError("invalid_output")
    return seconds


def normalize_junit_xml(payload: bytes | str) -> NormalizedTestRun:
    """Safely summarize bounded JUnit XML; names, tracebacks and output discarded."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_TEST_REPORT_BYTES:
        raise VerificationError("output_too_large")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise VerificationError("invalid_output") from None
    if _UNSAFE_XML.search(text):
        # No DTDs or entity declarations: prevents entity-expansion attacks.
        raise VerificationError("unsafe_xml")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        raise VerificationError("invalid_output") from None
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = root.findall("testsuite")
    else:
        raise VerificationError("invalid_output")
    total = failed = errors = skipped = 0
    duration = 0.0
    for suite in suites:
        duration += _test_time(suite.get("time"))
        for case in suite.findall("testcase"):
            total += 1
            if total > MAX_TESTCASES:
                raise VerificationError("too_many_tests")
            duration += _test_time(case.get("time"))
            if case.find("failure") is not None:
                failed += 1
            elif case.find("error") is not None:
                errors += 1
            elif case.find("skipped") is not None:
                skipped += 1
    passed = total - failed - errors - skipped
    status = "no_tests" if total == 0 else "failed" if (failed or errors) else "passed"
    return NormalizedTestRun(
        total=total,
        passed=passed,
        failed=failed,
        errors=errors,
        skipped=skipped,
        duration_ms=int(duration * 1000),
        status=status,
    )


MAX_TEST_REPORTS = 256
MAX_TEST_REPORT_AGGREGATE_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class AggregatedTestReports:
    tests: NormalizedTestRun
    report_sha256: str
    file_count: int
    total_bytes: int


def aggregate_junit_reports(directory: Path) -> AggregatedTestReports:
    """Deterministically aggregate a fresh, flat directory of JUnit XML files.

    The directory is created by EIS immediately before the run and is unique to
    the invocation, so pre-existing (stale) reports are impossible; timestamps
    are not used. Links, junctions, nested layouts, oversized files and
    aggregate limit violations are rejected.
    """
    root = Path(directory)
    if not root.exists() or not root.is_dir() or root.is_symlink() or is_junction(root):
        raise VerificationError("report_missing")
    try:
        entries = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError:
        raise VerificationError("report_unreadable") from None
    if not entries:
        raise VerificationError("report_missing")
    if len(entries) > MAX_TEST_REPORTS:
        raise VerificationError("too_many_reports")
    digest = hashlib.sha256()
    total_bytes = 0
    total = passed = failed = errors = skipped = duration_ms = 0
    for entry in entries:
        if entry.is_symlink() or is_junction(entry):
            raise VerificationError("unsafe_entry")
        if not entry.is_file():
            raise VerificationError("unsafe_entry")
        size = entry.stat().st_size
        if size > MAX_TEST_REPORT_BYTES:
            raise VerificationError("output_too_large")
        total_bytes += size
        if total_bytes > MAX_TEST_REPORT_AGGREGATE_BYTES:
            raise VerificationError("output_too_large")
        content = entry.read_bytes()
        run = normalize_junit_xml(content)
        digest.update(entry.name.encode("utf-8") + b"\x00")
        digest.update(hashlib.sha256(content).hexdigest().encode("ascii") + b"\n")
        total += run.total
        passed += run.passed
        failed += run.failed
        errors += run.errors
        skipped += run.skipped
        duration_ms += run.duration_ms
        if total > MAX_TESTCASES:
            raise VerificationError("too_many_tests")
    status = "failed" if (failed or errors) else "no_tests" if total == 0 else "passed"
    return AggregatedTestReports(
        tests=NormalizedTestRun(
            total=total,
            passed=passed,
            failed=failed,
            errors=errors,
            skipped=skipped,
            duration_ms=duration_ms,
            status=status,
        ),
        report_sha256=digest.hexdigest(),
        file_count=len(entries),
        total_bytes=total_bytes,
    )


MAX_MACHINE_EVENTS = 200_000
FLUTTER_PROTOCOL_VERSIONS = frozenset({"0.1.1", "0.1.2"})
_FLUTTER_EVENT_TYPES = frozenset(
    {"start", "suite", "group", "testStart", "print", "error", "testDone", "allSuites", "done"}
)


@dataclass(frozen=True)
class FlutterMachineResult:
    tests: NormalizedTestRun
    runner_failed: bool
    done_success: bool


def _event_time(value: object, *, required: bool = False) -> int:
    if value is None and not required:
        return 0
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 86_400_000:
        raise VerificationError("invalid_output")
    return value


def _event_id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**31 - 1:
        raise VerificationError("invalid_output")
    return value


def normalize_flutter_machine(payload: bytes | str) -> FlutterMachineResult:
    """Strictly parse bounded `flutter test --machine` protocol 0.1.1/0.1.2 events.

    Event ordering, unique test IDs, single completion per test, terminal `done`,
    error events and `done.success` consistency are enforced. Test names, printed
    output, error text and stack traces are discarded and never returned.
    """
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_SCANNER_OUTPUT_BYTES:
        raise VerificationError("output_too_large")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise VerificationError("invalid_output") from None
    events = 0
    started: set[int] = set()
    completed: set[int] = set()
    errored: set[int] = set()
    # testID -> (hidden, skipped, result, duration_ms)
    results: dict[int, tuple[bool, bool, str, int]] = {}
    start_seen = False
    done_seen = False
    done_success: bool | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        events += 1
        if events > MAX_MACHINE_EVENTS:
            raise VerificationError("too_many_events")
        if done_seen:
            raise VerificationError("invalid_output")
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            raise VerificationError("invalid_output") from None
        # Flutter/Dart tool interface emits bracketed observatory notifications
        # on stdout; they are non-evidence and never persisted.
        if (
            isinstance(event, list)
            and len(event) == 1
            and isinstance(event[0], dict)
            and isinstance(event[0].get("event"), str)
            and isinstance(event[0].get("params"), dict)
        ):
            continue
        if not isinstance(event, dict) or not isinstance(event.get("type"), str):
            raise VerificationError("invalid_output")
        kind = event["type"]
        if kind not in _FLUTTER_EVENT_TYPES:
            raise VerificationError("invalid_output")
        _event_time(event.get("time"))
        if kind == "start":
            if start_seen or event.get("protocolVersion") not in FLUTTER_PROTOCOL_VERSIONS:
                raise VerificationError("invalid_output")
            start_seen = True
            continue
        if not start_seen:
            raise VerificationError("invalid_output")
        if kind == "testStart":
            test = event.get("test")
            if not isinstance(test, dict):
                raise VerificationError("invalid_output")
            test_id = _event_id(test.get("id"))
            if test_id in started:
                raise VerificationError("invalid_output")
            started.add(test_id)
        elif kind == "error":
            test_id = _event_id(event.get("testID"))
            if test_id not in started:
                raise VerificationError("invalid_output")
            errored.add(test_id)
            if test_id in completed:
                # The Dart JSON reporter can emit an error after testDone;
                # such a test counts as a visible failure, never a hidden pass.
                _hidden, _skipped, _result, elapsed = results[test_id]
                results[test_id] = (False, False, "error", elapsed)
        elif kind == "testDone":
            test_id = _event_id(event.get("testID"))
            if test_id not in started or test_id in completed:
                raise VerificationError("invalid_output")
            completed.add(test_id)
            result = event.get("result")
            if result not in {"success", "failure", "error"}:
                raise VerificationError("invalid_output")
            hidden = event.get("hidden")
            skipped = event.get("skipped", False)
            if not isinstance(hidden, bool) or not isinstance(skipped, bool):
                raise VerificationError("invalid_output")
            if (hidden or skipped) and result != "success":
                raise VerificationError("invalid_output")
            if test_id in errored and (hidden or result == "success"):
                raise VerificationError("invalid_output")
            results[test_id] = (
                hidden,
                skipped,
                "error" if test_id in errored else result,
                _event_time(event.get("time"), required=True),
            )
        elif kind == "done":
            success = event.get("success")
            if not isinstance(success, bool) or started != completed:
                raise VerificationError("invalid_output")
            done_seen = True
            done_success = success
    if not done_seen:
        raise VerificationError("invalid_output")
    assert done_success is not None
    total = passed = failed = errors = skipped = duration = 0
    for hidden, was_skipped, result, elapsed in results.values():
        if hidden:
            continue
        total += 1
        duration += elapsed
        if was_skipped:
            skipped += 1
        elif result == "success":
            passed += 1
        elif result == "failure":
            failed += 1
        else:
            errors += 1
    if done_success is True and (failed or errors or errored):
        raise VerificationError("invalid_output")
    runner_failed = done_success is False and not (failed or errors)
    status = (
        "failed" if (failed or errors or runner_failed) else "no_tests" if total == 0 else "passed"
    )
    return FlutterMachineResult(
        tests=NormalizedTestRun(
            total=total,
            passed=passed,
            failed=failed,
            errors=errors,
            skipped=skipped,
            duration_ms=duration,
            status=status,
        ),
        runner_failed=runner_failed,
        done_success=done_success,
    )


MAX_CONTAINER_EVIDENCE_BYTES = 512
_IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def normalize_container_build(payload: bytes | str) -> NormalizedTestRun:
    """Validate bounded `--iidfile` evidence from an offline container build.

    Only the canonical 64-character image digest is accepted; build logs,
    Dockerfile text, paths and labels are discarded.
    """
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, (bytes, bytearray)):
        raise VerificationError("invalid_output")
    if len(raw) > MAX_CONTAINER_EVIDENCE_BYTES:
        raise VerificationError("output_too_large")
    try:
        content = bytes(raw).decode("utf-8").strip()
    except UnicodeDecodeError:
        raise VerificationError("invalid_output") from None
    if not _IMAGE_ID_RE.fullmatch(content):
        raise VerificationError("invalid_output")
    return NormalizedTestRun(
        total=1,
        passed=1,
        failed=0,
        errors=0,
        skipped=0,
        duration_ms=0,
        status="passed",
    )


class VerificationAdapter(Protocol):
    scanner_id: str

    def detect(self, executable: Path | None, approved_sha256: str) -> ScannerDetection: ...

    def command(self, project_root: Path) -> tuple[str, ...]: ...

    def normalize(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> tuple[Finding, ...]: ...


@dataclass(frozen=True)
class GitleaksAdapter:
    """First scanner adapter: fixed argv, operator-approved binary only."""

    scanner_id: str = "gitleaks"

    def detect(self, executable: Path | None, approved_sha256: str) -> ScannerDetection:
        if executable is None or not Path(executable).is_file():
            return ScannerDetection(
                scanner_id=self.scanner_id,
                available=False,
                executable_sha256=None,
                version=None,
                reason_code="scanner_unavailable",
            )
        try:
            digest = verify_scanner_binary(Path(executable), approved_sha256)
        except VerificationError as exc:
            return ScannerDetection(
                scanner_id=self.scanner_id,
                available=False,
                executable_sha256=None,
                version=None,
                reason_code=exc.code,
            )
        return ScannerDetection(
            scanner_id=self.scanner_id,
            available=True,
            executable_sha256=digest,
            version=None,
            reason_code=None,
        )

    def command(self, project_root: Path) -> tuple[str, ...]:
        root = str(Path(project_root))
        return (
            "gitleaks",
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
            root,
        )

    def normalize(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> tuple[Finding, ...]:
        return normalize_gitleaks(payload, evidence_prefix=evidence_prefix)

    def normalize_scan(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> NormalizedScan:
        return NormalizedScan(
            findings=normalize_gitleaks(payload, evidence_prefix=evidence_prefix),
            coverage=Coverage(limitations=("gitleaks_reports_no_file_coverage",)),
            scanner_errors=0,
        )


@dataclass(frozen=True)
class SemgrepAdapter:
    """Second scanner adapter: fixed offline argv and explicitly approved rules."""

    rules_path: Path
    scanner_id: str = "semgrep"

    def __post_init__(self) -> None:
        rules = Path(self.rules_path)
        if not rules.is_absolute() or not rules.exists():
            raise VerificationError("rules_unapproved")
        if rules.is_symlink():
            raise VerificationError("rules_unapproved")

    def detect(self, executable: Path | None, approved_sha256: str) -> ScannerDetection:
        if executable is None or not Path(executable).is_file():
            return ScannerDetection("semgrep", False, None, None, "scanner_unavailable")
        try:
            digest = verify_scanner_binary(Path(executable), approved_sha256)
        except VerificationError as exc:
            return ScannerDetection("semgrep", False, None, None, exc.code)
        return ScannerDetection("semgrep", True, digest, None, None)

    def command(self, project_root: Path) -> tuple[str, ...]:
        # Offline, fixed arguments: no telemetry, version check, autofix or
        # caller-supplied config. Rules are an operator-approved local path.
        return (
            "semgrep",
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--config",
            str(self.rules_path),
            str(Path(project_root)),
        )

    def normalize(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> tuple[Finding, ...]:
        return normalize_semgrep(payload, evidence_prefix=evidence_prefix).findings

    def normalize_scan(
        self, payload: bytes | str, *, evidence_prefix: str = "scan"
    ) -> NormalizedScan:
        return normalize_semgrep(payload, evidence_prefix=evidence_prefix)
