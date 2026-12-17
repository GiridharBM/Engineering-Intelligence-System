# SPDX-License-Identifier: Apache-2.0

"""Bounded explicit runtime for executable-trust skills inside T2 (ADR-074).

Invocation resolves only registry packages and the current active pointer,
requires a current passed T2 evaluation, the active digest-bound A5 activation
approval, unexpired effective grants, an intact audit chain and a fresh
PolicyService allow before execution, then runs the package entrypoint through
the fixed trusted T2 harness in a read-only disposable workspace. Raw
stdout/stderr and generated files are never persisted or returned; only safe
status/reason codes, hashes, byte counts and timing metadata are recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import stat
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from eis.core.approvals import (
    ApprovalError,
    ApprovalRecord,
    skill_activation_digest_from_record,
)
from eis.core.incidents import IncidentError
from eis.core.policy_service import PolicyService
from eis.core.project_roots import ProjectRootRepository, is_junction, root_status
from eis.core.sandbox import (
    SandboxBackend,
    SandboxCapabilities,
    SandboxRequest,
    SandboxResult,
    copy_ignore,
)
from eis.core.skill_activation import (
    SKILL_ACTIVATION_ACTION,
    SKILL_ACTIVATION_RISK_CLASS,
)
from eis.core.skill_evaluation import (
    EVALUATION_HARNESS_VERSION,
    FIXED_HARNESS_ARGV,
    HARNESS_DIR_NAME,
    SANDBOX_PROFILE_VERSION,
    EvaluationProfile,
    EvaluationRecord,
    SkillEvaluationError,
    copy_package_tree,
    evaluation_profile_from_config,
    load_t2_evaluation_config,
    verify_quarantined_package,
    write_harness,
)
from eis.core.skill_grants import GrantStore, effective_capabilities, validate_principal
from eis.core.skill_invocations import effective_capability_hash
from eis.core.skill_packages import (
    VALIDATOR_VERSION,
    ActiveVersionRecord,
    SkillPackageError,
    SkillPackageRecord,
    resolve_package_record,
)
from eis.policy import (
    Action,
    PolicyContext,
    PolicyDecision,
    PolicyEngine,
    PolicyInputError,
    PolicyRequest,
    Principal,
    Resource,
)

SKILL_EXECUTION_TIMEOUT_SECONDS = 30
SKILL_EXECUTION_OUTPUT_CAP_BYTES = 65536
SKILL_EXECUTION_CPU_LIMIT = "1"
SKILL_EXECUTION_MEMORY_LIMIT = "1g"
SKILL_EXECUTION_PIDS_LIMIT = 64
MAX_EXECUTION_DURATION_MS = 3_600_000
MAX_PROJECT_COPY_BYTES = 64 * 1024 * 1024
MAX_PROJECT_COPY_ENTRIES = 10_000

ExecutionStatus = Literal["running", "completed", "failed", "execution_unverified"]
TerminalExecutionStatus = Literal["completed", "failed", "execution_unverified"]

EXECUTION_REASON_CODES = frozenset(
    {
        "completed",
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
        "execution_unverified",
    }
)
_FAILED_REASONS = EXECUTION_REASON_CODES - {"completed", "execution_unverified"}

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_PREFIXED_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_PACKAGE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^run_[0-9a-f]{32}$")
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_PRINCIPAL_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}(:[A-Za-z0-9][A-Za-z0-9_.\-]{0,63})?$"
)
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SkillRuntimeError(RuntimeError):
    """Content-free invocation denial/failure; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class SkillExecutionStart:
    invocation_id: str
    skill_name: str
    version: str
    package_id: str
    package_hash: str
    evaluation_id: str
    approval_id: str
    principal: str
    project_id: str | None
    effective_capability_hash: str
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    harness_version: str
    validator_version: str
    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str
    entrypoint_sha256: str
    started_at_ms: int


@dataclass(frozen=True)
class SkillExecutionFinish:
    status: TerminalExecutionStatus
    reason_code: str
    ended_at_ms: int
    duration_ms: int
    exit_code: int | None = None
    stdout_sha256: str | None = None
    stderr_sha256: str | None = None
    stdout_bytes: int = 0
    stderr_bytes: int = 0


@dataclass(frozen=True)
class SkillExecutionRecord:
    invocation_id: str
    skill_name: str
    version: str
    package_id: str
    package_hash: str
    evaluation_id: str
    approval_id: str
    principal: str
    project_id: str | None
    effective_capability_hash: str
    policy_decision_id: str
    policy_version: str
    policy_hash: str
    harness_version: str
    validator_version: str
    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str
    entrypoint_sha256: str
    status: ExecutionStatus
    reason_code: str | None
    started_at_ms: int
    ended_at_ms: int | None
    duration_ms: int | None
    exit_code: int | None
    stdout_sha256: str | None
    stderr_sha256: str | None
    stdout_bytes: int
    stderr_bytes: int


class SkillRuntimeStore(GrantStore, Protocol):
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

    def require_audit_intact(self) -> None: ...

    def record_skill_execution_start(
        self, draft: SkillExecutionStart, *, actor: str = "user"
    ) -> SkillExecutionRecord: ...

    def record_skill_execution_terminal(
        self, invocation_id: str, finish: SkillExecutionFinish, *, actor: str = "user"
    ) -> SkillExecutionRecord: ...

    def reconcile_unverified_skill_executions(
        self, *, actor: str = "system", now_ms: int | None = None
    ) -> tuple[SkillExecutionRecord, ...]: ...

    def get_skill_execution(self, invocation_id: str) -> SkillExecutionRecord | None: ...


def validate_execution_start(draft: SkillExecutionStart) -> None:
    if not isinstance(draft, SkillExecutionStart):
        raise SkillRuntimeError("invalid_skill_execution")
    if not _RUN_ID_RE.fullmatch(draft.invocation_id):
        raise SkillRuntimeError("invalid_skill_execution")
    if not _SKILL_NAME_RE.fullmatch(draft.skill_name) or not _VERSION_RE.fullmatch(draft.version):
        raise SkillRuntimeError("invalid_skill_execution")
    if not _PACKAGE_ID_RE.fullmatch(draft.package_id) or not _HASH_RE.fullmatch(draft.package_hash):
        raise SkillRuntimeError("invalid_skill_execution")
    for value in (draft.evaluation_id, draft.approval_id, draft.policy_decision_id):
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 128
            or any(char in value for char in "\x00\r\n")
        ):
            raise SkillRuntimeError("invalid_skill_execution")
    if not isinstance(draft.principal, str) or not _PRINCIPAL_RE.fullmatch(draft.principal):
        raise SkillRuntimeError("invalid_skill_execution")
    if draft.project_id is not None and (
        not isinstance(draft.project_id, str) or not _PROJECT_ID_RE.fullmatch(draft.project_id)
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    if not _HASH_RE.fullmatch(draft.effective_capability_hash) or not _HASH_RE.fullmatch(
        draft.policy_hash
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    if not _HASH_RE.fullmatch(draft.entrypoint_sha256):
        raise SkillRuntimeError("invalid_skill_execution")
    for value in (
        draft.policy_version,
        draft.harness_version,
        draft.validator_version,
        draft.sandbox_profile_version,
    ):
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 64
            or any(char in value for char in "\x00\r\n")
        ):
            raise SkillRuntimeError("invalid_skill_execution")
    if not _PREFIXED_HASH_RE.fullmatch(draft.image_digest) or not _PREFIXED_HASH_RE.fullmatch(
        draft.seccomp_profile_hash
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    if (
        isinstance(draft.started_at_ms, bool)
        or not isinstance(draft.started_at_ms, int)
        or draft.started_at_ms < 1
    ):
        raise SkillRuntimeError("invalid_skill_execution")


def validate_execution_finish(start: SkillExecutionStart, finish: SkillExecutionFinish) -> None:
    if not isinstance(finish, SkillExecutionFinish):
        raise SkillRuntimeError("invalid_skill_execution")
    if finish.status not in {"completed", "failed", "execution_unverified"}:
        raise SkillRuntimeError("invalid_skill_execution")
    if not _REASON_RE.fullmatch(finish.reason_code):
        raise SkillRuntimeError("invalid_skill_execution")
    if finish.status == "completed":
        if finish.reason_code != "completed":
            raise SkillRuntimeError("invalid_skill_execution")
    elif finish.status == "execution_unverified":
        if finish.reason_code != "execution_unverified":
            raise SkillRuntimeError("invalid_skill_execution")
    elif finish.reason_code not in _FAILED_REASONS:
        raise SkillRuntimeError("invalid_skill_execution")
    if (
        isinstance(finish.ended_at_ms, bool)
        or not isinstance(finish.ended_at_ms, int)
        or finish.ended_at_ms < start.started_at_ms
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    if (
        isinstance(finish.duration_ms, bool)
        or not isinstance(finish.duration_ms, int)
        or not 0 <= finish.duration_ms <= MAX_EXECUTION_DURATION_MS
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    if finish.exit_code is not None and (
        isinstance(finish.exit_code, bool)
        or not isinstance(finish.exit_code, int)
        or not -256 <= finish.exit_code <= 65535
    ):
        raise SkillRuntimeError("invalid_skill_execution")
    for hash_value in (finish.stdout_sha256, finish.stderr_sha256):
        if hash_value is not None and (
            not isinstance(hash_value, str) or not _HASH_RE.fullmatch(hash_value)
        ):
            raise SkillRuntimeError("invalid_skill_execution")
    for size_value in (finish.stdout_bytes, finish.stderr_bytes):
        if (
            isinstance(size_value, bool)
            or not isinstance(size_value, int)
            or not 0 <= size_value <= SKILL_EXECUTION_OUTPUT_CAP_BYTES
        ):
            raise SkillRuntimeError("invalid_skill_execution")
    if finish.status == "execution_unverified":
        if (
            finish.exit_code is not None
            or finish.stdout_sha256 is not None
            or finish.stderr_sha256 is not None
            or finish.stdout_bytes != 0
            or finish.stderr_bytes != 0
        ):
            raise SkillRuntimeError("invalid_skill_execution")
    elif finish.stdout_sha256 is None or finish.stderr_sha256 is None:
        raise SkillRuntimeError("invalid_skill_execution")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _current_profile() -> EvaluationProfile:
    config = load_t2_evaluation_config()
    if config is None:
        raise SkillRuntimeError("t2_unavailable")
    try:
        profile = evaluation_profile_from_config(config.image, config.seccomp_profile)
    except SkillEvaluationError:
        raise SkillRuntimeError("t2_unavailable") from None
    if profile.sandbox_profile_version != SANDBOX_PROFILE_VERSION:
        raise SkillRuntimeError("t2_unavailable")
    return profile


def _backend_ready(backend: SandboxBackend | None) -> bool:
    if backend is None:
        return False
    try:
        caps = backend.capabilities
    except Exception:
        return False
    if not isinstance(caps, SandboxCapabilities):
        return False
    return bool(
        caps.platform.startswith("linux")
        and caps.engine
        and caps.immutable_image
        and caps.non_root
        and caps.no_network
        and caps.read_only_rootfs
        and caps.read_only_project_mount
        and caps.capabilities_dropped
        and caps.no_new_privileges
        and caps.seccomp
        and caps.pids_limit
        and caps.resource_limits
        and caps.disposable_copy
    )


def _parse_principal(value: str) -> Principal:
    if not isinstance(value, str) or not _PRINCIPAL_RE.fullmatch(value):
        raise SkillRuntimeError("invalid_principal")
    try:
        validate_principal(value)
        principal = Principal.parse(value)
    except (IncidentError, PolicyInputError):
        raise SkillRuntimeError("invalid_principal") from None
    if principal.kind not in {"agent", "user"}:
        raise SkillRuntimeError("invalid_principal")
    return principal


def _resolve_package(store: SkillRuntimeStore, identifier: str) -> SkillPackageRecord:
    if not isinstance(identifier, str):
        raise SkillRuntimeError("invalid_identifier")
    try:
        package = resolve_package_record(store, identifier)  # type: ignore[arg-type]
    except SkillPackageError as exc:
        raise SkillRuntimeError(exc.code) from None
    if package.trust_class == "quarantined-declarative":
        raise SkillRuntimeError("invocation_denied_not_executable")
    if package.trust_class != "quarantined-executable" or package.status != "quarantined":
        raise SkillRuntimeError("invocation_denied_invalid")
    if not package.name or not package.version:
        raise SkillRuntimeError("invocation_denied_invalid")
    return package


def _require_active_pointer(
    store: SkillRuntimeStore, package: SkillPackageRecord
) -> ActiveVersionRecord:
    if not package.name or not package.version:
        raise SkillRuntimeError("invocation_denied_invalid")
    pointer = store.get_active_pointer(package.name)
    if (
        pointer is None
        or pointer.status != "active"
        or pointer.package_id != package.package_id
        or pointer.package_hash != package.package_hash
        or pointer.version != package.version
    ):
        raise SkillRuntimeError("skill_not_active")
    return pointer


def _require_current_evaluation(
    store: SkillRuntimeStore, package: SkillPackageRecord, profile: EvaluationProfile
) -> EvaluationRecord:
    if not package.name or not package.version:
        raise SkillRuntimeError("invocation_denied_invalid")
    try:
        evaluation = store.get_evaluation_for_binding(
            package_id=package.package_id,
            package_hash=package.package_hash,
            harness_version=EVALUATION_HARNESS_VERSION,
            validator_version=VALIDATOR_VERSION,
            image_digest=profile.image_digest,
            seccomp_profile_hash=profile.seccomp_profile_hash,
            sandbox_profile_version=profile.sandbox_profile_version,
        )
    except IncidentError:
        raise SkillRuntimeError("evaluation_required") from None
    if evaluation is None:
        raise SkillRuntimeError("evaluation_required")
    if (
        evaluation.result != "passed"
        or evaluation.reason_code is not None
        or evaluation.timed_out
        or evaluation.truncated
        or evaluation.package_id != package.package_id
        or evaluation.package_hash != package.package_hash
        or evaluation.skill_name != package.name
        or evaluation.version != package.version
        or evaluation.harness_version != EVALUATION_HARNESS_VERSION
        or evaluation.validator_version != VALIDATOR_VERSION
        or evaluation.sandbox_profile_version != SANDBOX_PROFILE_VERSION
        or evaluation.image_digest != profile.image_digest
        or evaluation.seccomp_profile_hash != profile.seccomp_profile_hash
        or not _HASH_RE.fullmatch(evaluation.entrypoint_sha256)
    ):
        raise SkillRuntimeError("evaluation_not_passed")
    return evaluation


def _require_activation_approval(
    store: SkillRuntimeStore,
    engine: PolicyEngine,
    package: SkillPackageRecord,
    pointer: ActiveVersionRecord,
    evaluation: EvaluationRecord,
    profile: EvaluationProfile,
) -> ApprovalRecord:
    if not package.name or not package.version:
        raise SkillRuntimeError("invocation_denied_invalid")
    try:
        approval = store.get_consumed_skill_activation_approval(
            skill_name=package.name,
            package_id=package.package_id,
            package_hash=package.package_hash,
            version=package.version,
        )
    except IncidentError:
        raise SkillRuntimeError("activation_approval_required") from None
    if approval is None:
        raise SkillRuntimeError("activation_approval_required")
    if (
        approval.action != SKILL_ACTIVATION_ACTION
        or approval.risk_class != SKILL_ACTIVATION_RISK_CLASS
        or approval.status != "consumed"
        or approval.resource != f"skill:{package.name}@{package.version}"
        or approval.skill_package_id != package.package_id
        or approval.skill_package_hash != package.package_hash
        or approval.skill_name != package.name
        or approval.skill_version != package.version
        or pointer.package_id != package.package_id
        or pointer.package_hash != package.package_hash
        or approval.evaluation_id != evaluation.evaluation_id
        or approval.entrypoint_sha256 != evaluation.entrypoint_sha256
        or approval.harness_version != evaluation.harness_version
        or approval.validator_version != evaluation.validator_version
        or approval.image_digest != profile.image_digest
        or approval.seccomp_profile_hash != profile.seccomp_profile_hash
        or approval.sandbox_profile_version != profile.sandbox_profile_version
    ):
        raise SkillRuntimeError("activation_approval_changed")
    try:
        expected = skill_activation_digest_from_record(approval)
    except ApprovalError:
        raise SkillRuntimeError("stored_approval_binding_invalid") from None
    if not hmac.compare_digest(expected, approval.request_digest):
        raise SkillRuntimeError("stored_approval_binding_invalid")
    if not set(approval.effective_capabilities) <= set(approval.requested_capabilities):
        raise SkillRuntimeError("stored_approval_binding_invalid")
    if (
        engine.policy_version != approval.policy_version
        or engine.policy_hash != approval.policy_hash
    ):
        raise SkillRuntimeError("approval_policy_changed")
    return approval


def _policy_allow_any(
    policy: PolicyService,
    *,
    principals: tuple[Principal, ...],
    action: str,
    resource: Resource,
) -> PolicyDecision:
    last_error = False
    for principal in principals:
        try:
            decision = policy.evaluate(
                PolicyRequest(
                    principal=principal,
                    action=Action(action),
                    resource=resource,
                    context=PolicyContext(source="cli"),
                )
            )
        except PolicyInputError:
            last_error = True
            continue
        if decision.effect == "allow":
            return decision
    if last_error:
        raise SkillRuntimeError("invocation_denied_policy") from None
    raise SkillRuntimeError("invocation_denied_policy")


def _resolve_project_root(project_roots: ProjectRootRepository, project_id: str) -> Path:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise SkillRuntimeError("invalid_project_id")
    try:
        record = project_roots.get(project_id)
    except Exception:
        raise SkillRuntimeError("project_root_unavailable") from None
    if record is None:
        raise SkillRuntimeError("project_not_registered")
    if root_status(record) != "available":
        raise SkillRuntimeError("project_root_unavailable")
    root = Path(record.root_path)
    try:
        resolved = root.resolve(strict=True)
    except OSError:
        raise SkillRuntimeError("project_root_unavailable") from None
    if not resolved.is_dir():
        raise SkillRuntimeError("project_root_unavailable")
    return resolved


def _workspace_keys(workspace: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = set()
    for path in workspace.rglob("*"):
        try:
            relative = path.relative_to(workspace)
        except ValueError:
            raise SkillRuntimeError("workspace_copy_failed") from None
        key = "/".join(part.casefold() for part in relative.parts)
        metadata = path.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            directories.add(key)
        else:
            files.add(key)
    return files, directories


def _copy_project_into_workspace(project_root: Path, workspace: Path) -> None:
    """Merge a filtered project copy without overwriting package/harness files."""
    existing_files, existing_dirs = _workspace_keys(workspace)
    total_bytes = 0
    entries = 0
    stack: list[tuple[Path, tuple[str, ...]]] = [(project_root, ())]
    while stack:
        source_dir, rel_parts = stack.pop()
        try:
            raw_entries = sorted(os.scandir(source_dir), key=lambda entry: entry.name)
        except OSError:
            raise SkillRuntimeError("workspace_copy_failed") from None
        names = [entry.name for entry in raw_entries]
        ignored = copy_ignore(str(source_dir), names)
        for entry in raw_entries:
            name = entry.name
            if name in ignored:
                continue
            if (
                not name
                or name in {".", ".."}
                or "/" in name
                or "\\" in name
                or "\x00" in name
                or any(ord(char) < 32 or ord(char) == 127 for char in name)
            ):
                raise SkillRuntimeError("workspace_copy_failed")
            source = source_dir / name
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError:
                raise SkillRuntimeError("workspace_copy_failed") from None
            if entry.is_symlink() or is_junction(source):
                continue
            new_parts = (*rel_parts, name)
            if new_parts[0].casefold() == HARNESS_DIR_NAME.casefold():
                raise SkillRuntimeError("workspace_conflict")
            key = "/".join(part.casefold() for part in new_parts)
            target = workspace.joinpath(*new_parts)
            if stat.S_ISDIR(metadata.st_mode):
                if key in existing_files:
                    raise SkillRuntimeError("workspace_conflict")
                if key not in existing_dirs:
                    try:
                        target.mkdir(parents=True, exist_ok=True)
                        os.chmod(target, 0o755)
                    except OSError:
                        raise SkillRuntimeError("workspace_copy_failed") from None
                    existing_dirs.add(key)
                entries += 1
                if entries > MAX_PROJECT_COPY_ENTRIES:
                    raise SkillRuntimeError("workspace_copy_failed")
                stack.append((source, new_parts))
            elif stat.S_ISREG(metadata.st_mode):
                if key in existing_files or key in existing_dirs:
                    raise SkillRuntimeError("workspace_conflict")
                if metadata.st_size > MAX_PROJECT_COPY_BYTES - total_bytes:
                    raise SkillRuntimeError("workspace_copy_failed")
                try:
                    content = source.read_bytes()
                except OSError:
                    raise SkillRuntimeError("workspace_copy_failed") from None
                total_bytes += len(content)
                entries += 1
                if total_bytes > MAX_PROJECT_COPY_BYTES or entries > MAX_PROJECT_COPY_ENTRIES:
                    raise SkillRuntimeError("workspace_copy_failed")
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content)
                    os.chmod(target, 0o644)
                except OSError:
                    raise SkillRuntimeError("workspace_copy_failed") from None
                existing_files.add(key)


def _failure_reason(result: SandboxResult) -> str:
    if result.timed_out:
        return "timeout"
    if result.truncated:
        return "output_truncated"
    if result.status == "unavailable":
        code = result.error_code or ""
        if code in {
            "isolation_unavailable",
            "workspace_copy_failed",
            "backend_unavailable",
            "invalid_profile",
            "invalid_run_id",
        }:
            return code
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


def _safe_exit_code(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and -256 <= value <= 65535:
        return value
    return None


def reconcile_unverified_executions(
    store: SkillRuntimeStore,
    *,
    actor: str = "system",
    now_ms: int | None = None,
) -> tuple[SkillExecutionRecord, ...]:
    """Append execution_unverified terminals to orphan starts; never executes again."""
    return store.reconcile_unverified_skill_executions(actor=actor, now_ms=now_ms)


def invoke_executable_skill(
    store: SkillRuntimeStore,
    policy: PolicyService,
    engine: PolicyEngine,
    project_roots: ProjectRootRepository,
    quarantine_base: Path,
    identifier: str,
    *,
    principal: str,
    backend: SandboxBackend | None,
    project_id: str | None = None,
    actor: str = "user",
    now_ms: int | None = None,
) -> SkillExecutionRecord:
    """Explicitly invoke one active executable-trust skill in the fixed T2 profile."""
    now = _now_ms() if now_ms is None else now_ms
    if isinstance(now, bool) or not isinstance(now, int) or now < 1:
        raise SkillRuntimeError("invalid_time")
    if policy.policy_version != engine.policy_version or policy.policy_hash != engine.policy_hash:
        raise SkillRuntimeError("policy_context_mismatch")
    principal_obj = _parse_principal(principal)
    principal_text = principal_obj.canonical
    package = _resolve_package(store, identifier)
    pointer = _require_active_pointer(store, package)
    profile = _current_profile()
    if not _backend_ready(backend):
        raise SkillRuntimeError("t2_unavailable")
    evaluation = _require_current_evaluation(store, package, profile)
    approval = _require_activation_approval(store, engine, package, pointer, evaluation, profile)
    try:
        grant = store.get_active_grant(package.name or "", principal_text)
    except IncidentError:
        raise SkillRuntimeError("grant_required") from None
    if (
        grant is None
        or grant.status != "active"
        or grant.package_id != package.package_id
        or grant.package_hash != package.package_hash
        or grant.version != package.version
    ):
        raise SkillRuntimeError("grant_required")
    if now >= grant.expires_at_ms:
        raise SkillRuntimeError("grant_expired")
    effective = effective_capabilities(
        store, engine, package.name or "", principal_text, now_ms=now
    )
    if not effective:
        raise SkillRuntimeError("grant_not_effective")
    if not set(effective) <= set(approval.effective_capabilities):
        raise SkillRuntimeError("approval_capability_mismatch")
    if approval.expires_at_ms <= now:
        raise SkillRuntimeError("approval_expired")
    resource = Resource("skill", identifier=f"{package.name}@{package.version}")
    invoke_principals: tuple[Principal, ...] = (Principal("user"), principal_obj)
    if principal_obj == Principal("user"):
        invoke_principals = (Principal("user"),)
    invoke_decision = _policy_allow_any(
        policy,
        principals=invoke_principals,
        action="skill.invoke",
        resource=resource,
    )
    project_root: Path | None = None
    if project_id is not None:
        if "project.read" not in effective:
            raise SkillRuntimeError("project_scope_denied")
        project_root = _resolve_project_root(project_roots, project_id)
        project_principals: tuple[Principal, ...] = (principal_obj,)
        if principal_obj != Principal("user"):
            project_principals = (principal_obj, Principal("user"))
        _policy_allow_any(
            policy,
            principals=project_principals,
            action="project.read",
            resource=Resource("project", identifier=project_id),
        )
    if not package.name or not package.version:
        raise SkillRuntimeError("invocation_denied_invalid")
    try:
        files_dir, entrypoint, entrypoint_sha256 = verify_quarantined_package(
            quarantine_base, package
        )
    except SkillEvaluationError as exc:
        raise SkillRuntimeError(exc.code) from None
    if entrypoint_sha256 != evaluation.entrypoint_sha256:
        raise SkillRuntimeError("evaluation_not_passed")
    store.require_audit_intact()
    store.reconcile_unverified_skill_executions(actor="system", now_ms=now)
    invocation_id = f"run_{uuid.uuid4().hex}"
    started_at = _now_ms() if now_ms is None else now
    draft = SkillExecutionStart(
        invocation_id=invocation_id,
        skill_name=package.name,
        version=package.version,
        package_id=package.package_id,
        package_hash=package.package_hash,
        evaluation_id=evaluation.evaluation_id,
        approval_id=approval.approval_id,
        principal=principal_text,
        project_id=project_id,
        effective_capability_hash=effective_capability_hash(tuple(sorted(effective))),
        policy_decision_id=invoke_decision.decision_id,
        policy_version=invoke_decision.policy_version,
        policy_hash=invoke_decision.policy_hash,
        harness_version=evaluation.harness_version,
        validator_version=evaluation.validator_version,
        image_digest=profile.image_digest,
        seccomp_profile_hash=profile.seccomp_profile_hash,
        sandbox_profile_version=profile.sandbox_profile_version,
        entrypoint_sha256=entrypoint_sha256,
        started_at_ms=started_at,
    )
    validate_execution_start(draft)

    with tempfile.TemporaryDirectory(prefix="eis-skill-run-") as scratch:
        root = Path(scratch) / "workspace"
        root.mkdir()
        try:
            copy_package_tree(files_dir, root)
            write_harness(root, entrypoint)
            if project_root is not None:
                _copy_project_into_workspace(project_root, root)
        except SkillEvaluationError as exc:
            raise SkillRuntimeError(exc.code) from None
        except OSError:
            raise SkillRuntimeError("workspace_copy_failed") from None
        store.record_skill_execution_start(draft, actor=actor)
        request = SandboxRequest(
            run_id=invocation_id,
            profile_id=SANDBOX_PROFILE_VERSION,
            argv=FIXED_HARNESS_ARGV,
            project_root=root,
            env={"PYTHONDONTWRITEBYTECODE": "1"},
            timeout_seconds=SKILL_EXECUTION_TIMEOUT_SECONDS,
            output_cap_bytes=SKILL_EXECUTION_OUTPUT_CAP_BYTES,
            writable_copy=False,
            cpu_limit=SKILL_EXECUTION_CPU_LIMIT,
            memory_limit=SKILL_EXECUTION_MEMORY_LIMIT,
            pids_limit=SKILL_EXECUTION_PIDS_LIMIT,
        )
        monotonic_started = time.monotonic()
        try:
            assert backend is not None
            result = backend.run(request)
        except Exception:
            elapsed = min(
                MAX_EXECUTION_DURATION_MS,
                max(0, int((time.monotonic() - monotonic_started) * 1000)),
            )
            ended = max(started_at, _now_ms() if now_ms is None else now)
            finish = SkillExecutionFinish(
                status="execution_unverified",
                reason_code="execution_unverified",
                ended_at_ms=ended,
                duration_ms=elapsed,
            )
            validate_execution_finish(draft, finish)
            store.record_skill_execution_terminal(invocation_id, finish, actor=actor)
            record = store.get_skill_execution(invocation_id)
            if record is None:
                raise SkillRuntimeError("execution_write_failed") from None
            return record
        elapsed = min(
            MAX_EXECUTION_DURATION_MS,
            max(0, int((time.monotonic() - monotonic_started) * 1000)),
        )
        ended = max(started_at, _now_ms() if now_ms is None else now)
        stdout = bytes(result.stdout)[:SKILL_EXECUTION_OUTPUT_CAP_BYTES]
        stderr = bytes(result.stderr)[:SKILL_EXECUTION_OUTPUT_CAP_BYTES]
        completed = (
            result.status == "success"
            and result.exit_code == 0
            and not result.timed_out
            and not result.truncated
        )
        status: TerminalExecutionStatus = "completed" if completed else "failed"
        reason = "completed" if completed else _failure_reason(result)
        if reason not in EXECUTION_REASON_CODES:
            reason = "container_error"
        finish = SkillExecutionFinish(
            status=status,
            reason_code=reason,
            ended_at_ms=ended,
            duration_ms=elapsed,
            exit_code=_safe_exit_code(result.exit_code),
            stdout_sha256=hashlib.sha256(stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(stderr).hexdigest(),
            stdout_bytes=len(stdout),
            stderr_bytes=len(stderr),
        )
        validate_execution_finish(draft, finish)
        store.record_skill_execution_terminal(invocation_id, finish, actor=actor)
        record = store.get_skill_execution(invocation_id)
        if record is None:
            raise SkillRuntimeError("execution_write_failed")
        return record
