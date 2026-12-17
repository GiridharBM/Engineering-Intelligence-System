# SPDX-License-Identifier: Apache-2.0

"""M4 T2 evaluation of validated executable-trust skill packages (ADR-071).

Evaluation is separate from activation and invocation: passing T2 evaluation
is evidence only and never activates a package, grants capabilities or claims
A5 authorization. Packages resolve only by registry ID or hash. The fixed,
digest-pinned Linux-container backend runs a fixed trusted ``/bin/sh`` harness
in a disposable read-only workspace under the backend's full protection flag
set (no network, non-root, read-only root/workspace, dropped capabilities,
no-new-privileges, seccomp, cgroup limits, timeout/output caps, filtered
environment, forced cleanup). The package-selected entrypoint is validated as
contained package content and never selects image, executable, arguments or
isolation settings. Only safe metadata, exit/timeout flags, duration and
hashes of bounded output are persisted; raw output is never stored or printed.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import time
import uuid
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal, Protocol, cast

from eis.core.project_roots import is_junction
from eis.core.sandbox import (
    LinuxContainerBackend,
    SandboxBackend,
    SandboxError,
    SandboxRequest,
    SandboxResult,
)
from eis.core.skill_packages import VALIDATOR_VERSION, SkillPackageRecord

EVALUATION_HARNESS_VERSION = "skill-eval-harness-v1"
SANDBOX_PROFILE_VERSION = "t2-skill-eval-v1"
EVALUATION_TIMEOUT_SECONDS = 10
EVALUATION_OUTPUT_CAP_BYTES = 4096
EVALUATION_CPU_LIMIT = "1"
EVALUATION_MEMORY_LIMIT = "1g"
EVALUATION_PIDS_LIMIT = 64
MAX_EVALUATION_WORKSPACE_BYTES = 32 * 1024 * 1024
MAX_SECCOMP_PROFILE_BYTES = 1_048_576
MAX_MANIFEST_BYTES = 65_536
MAX_DURATION_MS = 3_600_000
HARNESS_DIR_NAME = "__eis_harness__"
FIXED_HARNESS_ARGV = ("/bin/sh", f"/workspace/{HARNESS_DIR_NAME}/run.sh")

FIXED_HARNESS_SCRIPT = (
    "#!/bin/sh\n"
    "set -u\n"
    'entry="$(cat /workspace/__eis_harness__/entrypoint 2>/dev/null)"\n'
    'if [ -z "$entry" ]; then echo harness_invalid >&2; exit 97; fi\n'
    'case "$entry" in\n'
    "  /*|*..*) echo harness_invalid >&2; exit 97 ;;\n"
    "esac\n"
    'if [ ! -f "/workspace/$entry" ]; then echo entrypoint_unavailable >&2; exit 98; fi\n'
    "cd /workspace || exit 97\n"
    'exec /bin/sh "/workspace/$entry"\n'
)

EvaluationResult = Literal["passed", "failed"]
ReasonCode = Literal[
    "timeout",
    "output_truncated",
    "nonzero_exit",
    "entrypoint_unavailable",
    "harness_rejected",
    "isolation_unavailable",
    "workspace_copy_failed",
    "backend_unavailable",
    "invalid_profile",
    "invalid_run_id",
    "container_error",
    "container_unavailable",
]
REASON_CODES: frozenset[str] = frozenset(
    {
        "timeout",
        "output_truncated",
        "nonzero_exit",
        "entrypoint_unavailable",
        "harness_rejected",
        "isolation_unavailable",
        "workspace_copy_failed",
        "backend_unavailable",
        "invalid_profile",
        "invalid_run_id",
        "container_error",
        "container_unavailable",
    }
)
_RUN_UNAVAILABLE_CODES = frozenset(
    {
        "isolation_unavailable",
        "workspace_copy_failed",
        "backend_unavailable",
        "invalid_profile",
        "invalid_run_id",
    }
)
_DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
_HASH_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_PACKAGE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_ENTRYPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,255}$")


class SkillEvaluationError(RuntimeError):
    """Content-free evaluation denial/failure; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class EvaluationProfile:
    """Trusted T2 binding fixed by application configuration, never caller input."""

    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str = SANDBOX_PROFILE_VERSION


@dataclass(frozen=True)
class T2EvaluationConfig:
    engine: str
    image: str
    seccomp_profile: Path


@dataclass(frozen=True)
class EvaluationDraft:
    package_id: str
    package_hash: str
    skill_name: str | None
    version: str | None
    entrypoint_sha256: str
    harness_version: str
    validator_version: str
    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str
    result: EvaluationResult
    reason_code: ReasonCode | None
    exit_code: int | None
    timed_out: bool
    truncated: bool
    duration_ms: int
    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int


@dataclass(frozen=True)
class EvaluationRecord:
    evaluation_id: str
    package_id: str
    package_hash: str
    skill_name: str | None
    version: str | None
    entrypoint_sha256: str
    harness_version: str
    validator_version: str
    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str
    result: EvaluationResult
    reason_code: ReasonCode | None
    exit_code: int | None
    timed_out: bool
    truncated: bool
    duration_ms: int
    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int
    created_at_ms: int


class EvaluationStore(Protocol):
    def get_package(self, package_id: str) -> SkillPackageRecord: ...

    def get_package_by_hash(self, package_hash: str) -> SkillPackageRecord: ...

    def require_audit_intact(self) -> None: ...

    def get_evaluation_for_binding(
        self,
        *,
        package_id: str,
        package_hash: str,
        harness_version: str,
        validator_version: str,
        image_digest: str,
        seccomp_profile_hash: str,
        sandbox_profile_version: str,
    ) -> EvaluationRecord | None: ...

    def record_evaluation(
        self, draft: EvaluationDraft, *, actor: str = "user"
    ) -> EvaluationRecord: ...


def load_t2_evaluation_config(
    environ: Mapping[str, str] | None = None,
) -> T2EvaluationConfig | None:
    """Read operator-configured T2 settings from env only (no CLI/caller args)."""
    env = os.environ if environ is None else environ
    image = env.get("EIS_T2_IMAGE", "").strip()
    seccomp_raw = env.get("EIS_T2_SECCOMP", "").strip()
    if not image or not seccomp_raw:
        return None
    return T2EvaluationConfig(engine="docker", image=image, seccomp_profile=Path(seccomp_raw))


def _is_link(path: Path) -> bool:
    return path.is_symlink() or is_junction(path)


def evaluation_profile_from_config(image: str, seccomp_profile: Path) -> EvaluationProfile:
    """Validate the pinned image digest and hash the seccomp profile content."""
    if not isinstance(image, str) or not _DIGEST_RE.fullmatch(image):
        raise SkillEvaluationError("t2_unavailable")
    try:
        path = Path(seccomp_profile)
        metadata = os.lstat(path)
        if _is_link(path) or not stat.S_ISREG(metadata.st_mode):
            raise SkillEvaluationError("t2_unavailable")
        if metadata.st_size > MAX_SECCOMP_PROFILE_BYTES:
            raise SkillEvaluationError("t2_unavailable")
        content = path.read_bytes()
    except OSError:
        raise SkillEvaluationError("t2_unavailable") from None
    digest = image.rsplit("@", 1)[1]
    return EvaluationProfile(
        image_digest=digest,
        seccomp_profile_hash="sha256:" + hashlib.sha256(content).hexdigest(),
    )


def build_t2_evaluation_backend(
    config: T2EvaluationConfig,
) -> tuple[SandboxBackend, EvaluationProfile]:
    """Construct the fixed digest-pinned T2 backend; fail closed if unavailable."""
    profile = evaluation_profile_from_config(config.image, config.seccomp_profile)
    try:
        backend = LinuxContainerBackend(
            engine=config.engine,
            image=config.image,
            seccomp_profile=config.seccomp_profile,
        )
    except (SandboxError, OSError, ValueError):
        raise SkillEvaluationError("t2_unavailable") from None
    if not backend.capabilities.sufficient:
        raise SkillEvaluationError("t2_unavailable")
    return backend, profile


def _validate_profile(profile: EvaluationProfile) -> None:
    if (
        not isinstance(profile, EvaluationProfile)
        or not _HASH_PREFIXED_RE.fullmatch(profile.image_digest)
        or not _HASH_PREFIXED_RE.fullmatch(profile.seccomp_profile_hash)
        or profile.sandbox_profile_version != SANDBOX_PROFILE_VERSION
    ):
        raise SkillEvaluationError("t2_unavailable")


def _resolve_package(store: EvaluationStore, identifier: str) -> SkillPackageRecord:
    if not isinstance(identifier, str):
        raise SkillEvaluationError("invalid_identifier")
    if _PACKAGE_ID_RE.fullmatch(identifier):
        return store.get_package(identifier)
    if _PACKAGE_HASH_RE.fullmatch(identifier):
        return store.get_package_by_hash(identifier)
    raise SkillEvaluationError("invalid_identifier")


def _require_evaluable(package: SkillPackageRecord) -> None:
    if package.trust_class == "quarantined-declarative":
        raise SkillEvaluationError("evaluation_denied_not_executable")
    if package.trust_class != "quarantined-executable" or package.status != "quarantined":
        raise SkillEvaluationError("evaluation_denied_invalid")
    if not package.name or not package.version:
        raise SkillEvaluationError("evaluation_denied_invalid")


def _resolve_quarantine_package(quarantine_base: Path, package: SkillPackageRecord) -> Path:
    try:
        base = Path(quarantine_base)
        metadata = os.lstat(base)
    except OSError:
        raise SkillEvaluationError("quarantine_unavailable") from None
    if _is_link(base) or not stat.S_ISDIR(metadata.st_mode):
        raise SkillEvaluationError("quarantine_unavailable")
    resolved_base = base.resolve()
    rel = package.quarantine_relpath
    if (
        not isinstance(rel, str)
        or not rel
        or rel in {".", ".."}
        or "/" in rel
        or "\\" in rel
        or "\x00" in rel
    ):
        raise SkillEvaluationError("quarantine_unavailable")
    package_dir = resolved_base / rel
    try:
        package_meta = os.lstat(package_dir)
    except OSError:
        raise SkillEvaluationError("quarantine_unavailable") from None
    if _is_link(package_dir) or not stat.S_ISDIR(package_meta.st_mode):
        raise SkillEvaluationError("quarantine_unavailable")
    if package_dir.resolve().parent != resolved_base:
        raise SkillEvaluationError("quarantine_unavailable")
    return package_dir


def _verify_package_archive(package_dir: Path, package: SkillPackageRecord) -> bytes:
    zip_path = package_dir / "package.zip"
    try:
        metadata = os.lstat(zip_path)
        if _is_link(zip_path) or not stat.S_ISREG(metadata.st_mode):
            raise SkillEvaluationError("quarantine_unavailable")
        data = zip_path.read_bytes()
    except OSError:
        raise SkillEvaluationError("quarantine_unavailable") from None
    if hashlib.sha256(data).hexdigest() != package.package_hash:
        raise SkillEvaluationError("package_tampered")
    return data


def _entrypoint_from_archive(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            raw = archive.read("eis-manifest.json")
    except (KeyError, OSError, zipfile.BadZipFile, RuntimeError):
        raise SkillEvaluationError("evaluation_denied_invalid") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise SkillEvaluationError("evaluation_denied_invalid")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SkillEvaluationError("evaluation_denied_invalid") from None
    if not isinstance(manifest, dict):
        raise SkillEvaluationError("evaluation_denied_invalid")
    entrypoint = manifest.get("entrypoint")
    if not isinstance(entrypoint, str) or not _ENTRYPOINT_RE.fullmatch(entrypoint):
        raise SkillEvaluationError("evaluation_denied_invalid")
    parts = PurePosixPath(entrypoint).parts
    if not parts or any(part in {"", ".", ".."} for part in parts) or entrypoint.startswith("/"):
        raise SkillEvaluationError("evaluation_denied_invalid")
    if parts[0] == HARNESS_DIR_NAME:
        raise SkillEvaluationError("evaluation_denied_invalid")
    return entrypoint


def _resolve_files_dir(package_dir: Path) -> Path:
    files_dir = package_dir / "files"
    try:
        metadata = os.lstat(files_dir)
    except OSError:
        raise SkillEvaluationError("quarantine_unavailable") from None
    if _is_link(files_dir) or not stat.S_ISDIR(metadata.st_mode):
        raise SkillEvaluationError("quarantine_unavailable")
    if files_dir.resolve().parent != package_dir.resolve():
        raise SkillEvaluationError("quarantine_unavailable")
    return files_dir


def _locate_entrypoint(files_dir: Path, entrypoint: str) -> Path:
    current = files_dir
    parts = PurePosixPath(entrypoint).parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            metadata = os.lstat(current)
        except OSError:
            raise SkillEvaluationError("entrypoint_unavailable") from None
        if _is_link(current):
            raise SkillEvaluationError("entrypoint_unavailable")
        last = index == len(parts) - 1
        if not last:
            if not stat.S_ISDIR(metadata.st_mode):
                raise SkillEvaluationError("entrypoint_unavailable")
        elif not stat.S_ISREG(metadata.st_mode):
            raise SkillEvaluationError("entrypoint_unavailable")
    resolved = current.resolve()
    if files_dir.resolve() not in resolved.parents:
        raise SkillEvaluationError("entrypoint_unavailable")
    return resolved


def verify_quarantined_package(
    quarantine_base: Path, package: SkillPackageRecord
) -> tuple[Path, str, str]:
    """Re-verify the quarantined archive and return files, entrypoint and its hash."""
    package_dir = _resolve_quarantine_package(quarantine_base, package)
    archive = _verify_package_archive(package_dir, package)
    entrypoint = _entrypoint_from_archive(archive)
    files_dir = _resolve_files_dir(package_dir)
    _locate_entrypoint(files_dir, entrypoint)
    return files_dir, entrypoint, hashlib.sha256(entrypoint.encode("utf-8")).hexdigest()


def copy_package_tree(files_dir: Path, dest_root: Path) -> None:
    """Copy package files after rejecting links, special files, oversize or collisions."""
    total = 0
    stack: list[tuple[Path, tuple[str, ...]]] = [(files_dir, ())]
    while stack:
        source_dir, rel_parts = stack.pop()
        try:
            entries = sorted(os.scandir(source_dir), key=lambda entry: entry.name)
        except OSError:
            raise SkillEvaluationError("quarantine_unavailable") from None
        for entry in entries:
            name = entry.name
            if (
                not name
                or name in {".", ".."}
                or "/" in name
                or "\\" in name
                or "\x00" in name
                or any(ord(char) < 32 or ord(char) == 127 for char in name)
            ):
                raise SkillEvaluationError("evaluation_denied_invalid")
            new_parts = (*rel_parts, name)
            if not rel_parts and name == HARNESS_DIR_NAME:
                raise SkillEvaluationError("evaluation_denied_invalid")
            source = source_dir / name
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError:
                raise SkillEvaluationError("quarantine_unavailable") from None
            if entry.is_symlink() or is_junction(source):
                raise SkillEvaluationError("evaluation_denied_invalid")
            target = dest_root.joinpath(*new_parts)
            if stat.S_ISDIR(metadata.st_mode):
                target.mkdir(mode=0o755, exist_ok=True)
                _chmod(target, 0o755)
                stack.append((source, new_parts))
            elif stat.S_ISREG(metadata.st_mode):
                if metadata.st_size > MAX_EVALUATION_WORKSPACE_BYTES - total:
                    raise SkillEvaluationError("evaluation_denied_invalid")
                try:
                    content = source.read_bytes()
                except OSError:
                    raise SkillEvaluationError("quarantine_unavailable") from None
                total += len(content)
                if total > MAX_EVALUATION_WORKSPACE_BYTES:
                    raise SkillEvaluationError("evaluation_denied_invalid")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                _chmod(target, 0o644)
            else:
                raise SkillEvaluationError("evaluation_denied_invalid")


def _chmod(path: Path, mode: int) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def write_harness(root: Path, entrypoint: str) -> None:
    harness_dir = root / HARNESS_DIR_NAME
    harness_dir.mkdir(mode=0o755)
    _chmod(harness_dir, 0o755)
    script = harness_dir / "run.sh"
    script.write_text(FIXED_HARNESS_SCRIPT, encoding="utf-8")
    _chmod(script, 0o755)
    entry_file = harness_dir / "entrypoint"
    entry_file.write_text(entrypoint, encoding="utf-8")
    _chmod(entry_file, 0o644)
    _chmod(root, 0o777)


def _failure_reason(result: SandboxResult) -> ReasonCode:
    if result.timed_out:
        return "timeout"
    if result.truncated:
        return "output_truncated"
    if result.status == "unavailable":
        code = result.error_code or ""
        if code in _RUN_UNAVAILABLE_CODES:
            return cast(ReasonCode, code)
        return "container_unavailable"
    if result.status == "refused":
        return "container_unavailable"
    if result.error_code == "container_error":
        return "container_error"
    if result.status == "failed" and result.exit_code == 97:
        return "harness_rejected"
    if result.status == "failed" and result.exit_code == 98:
        return "entrypoint_unavailable"
    return "nonzero_exit"


def evaluate_skill(
    store: EvaluationStore,
    quarantine_base: Path,
    identifier: str,
    *,
    backend: SandboxBackend,
    profile: EvaluationProfile,
    actor: str = "user",
) -> EvaluationRecord:
    """Run one fixed-harness T2 evaluation for an executable-trust package."""
    package = _resolve_package(store, identifier)
    _require_evaluable(package)
    _validate_profile(profile)
    if backend is None or not backend.capabilities.sufficient:
        raise SkillEvaluationError("t2_unavailable")

    store.require_audit_intact()
    binding = {
        "package_id": package.package_id,
        "package_hash": package.package_hash,
        "harness_version": EVALUATION_HARNESS_VERSION,
        "validator_version": VALIDATOR_VERSION,
        "image_digest": profile.image_digest,
        "seccomp_profile_hash": profile.seccomp_profile_hash,
        "sandbox_profile_version": profile.sandbox_profile_version,
    }
    existing = store.get_evaluation_for_binding(**binding)
    if existing is not None:
        return existing
    files_dir, entrypoint, entrypoint_sha256 = verify_quarantined_package(quarantine_base, package)

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="eis-skill-eval-") as scratch:
        root = Path(scratch) / "workspace"
        root.mkdir()
        copy_package_tree(files_dir, root)
        write_harness(root, entrypoint)
        request = SandboxRequest(
            run_id=f"run_{uuid.uuid4().hex}",
            profile_id=SANDBOX_PROFILE_VERSION,
            argv=FIXED_HARNESS_ARGV,
            project_root=root,
            env={"PYTHONDONTWRITEBYTECODE": "1"},
            timeout_seconds=EVALUATION_TIMEOUT_SECONDS,
            output_cap_bytes=EVALUATION_OUTPUT_CAP_BYTES,
            writable_copy=False,
            cpu_limit=EVALUATION_CPU_LIMIT,
            memory_limit=EVALUATION_MEMORY_LIMIT,
            pids_limit=EVALUATION_PIDS_LIMIT,
        )
        try:
            # Exactly one backend run; failures are recorded as evidence and
            # never automatically retried for the same binding.
            result = backend.run(request)
        except Exception:
            result = SandboxResult(
                status="failed",
                exit_code=None,
                stdout=b"",
                stderr=b"",
                truncated=False,
                timed_out=False,
                error_code="container_error",
            )
        elapsed_ms = min(MAX_DURATION_MS, max(0, int((time.monotonic() - started) * 1000)))

    stdout = bytes(result.stdout)[:EVALUATION_OUTPUT_CAP_BYTES]
    stderr = bytes(result.stderr)[:EVALUATION_OUTPUT_CAP_BYTES]
    passed = (
        result.status == "success"
        and result.exit_code == 0
        and not result.timed_out
        and not result.truncated
    )
    outcome: EvaluationResult = "passed" if passed else "failed"
    reason: ReasonCode | None = None if passed else _failure_reason(result)
    raw_exit = result.exit_code
    exit_code = (
        raw_exit
        if isinstance(raw_exit, int)
        and not isinstance(raw_exit, bool)
        and -256 <= raw_exit <= 65535
        else None
    )
    draft = EvaluationDraft(
        package_id=package.package_id,
        package_hash=package.package_hash,
        skill_name=package.name,
        version=package.version,
        entrypoint_sha256=entrypoint_sha256,
        harness_version=EVALUATION_HARNESS_VERSION,
        validator_version=VALIDATOR_VERSION,
        image_digest=profile.image_digest,
        seccomp_profile_hash=profile.seccomp_profile_hash,
        sandbox_profile_version=profile.sandbox_profile_version,
        result=outcome,
        reason_code=reason,
        exit_code=exit_code,
        timed_out=bool(result.timed_out),
        truncated=bool(result.truncated),
        duration_ms=elapsed_ms,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(stderr).hexdigest(),
        stdout_bytes=len(stdout),
        stderr_bytes=len(stderr),
    )
    return store.record_evaluation(draft, actor=actor)
