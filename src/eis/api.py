# SPDX-License-Identifier: Apache-2.0

"""Local HTTP API with public liveness/metadata and authenticated runtime routes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypedDict, cast

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from eis import __version__
from eis.api_dashboard import register_dashboard_routes
from eis.config import ConfigurationError, Settings, load_settings
from eis.core.api_auth import load_or_create_token, token_matches
from eis.core.approval_review import build_approval_review
from eis.core.approvals import ApprovalError, ApprovalRecord
from eis.core.audit_chain import AuditIntegrityError
from eis.core.builtin_skills import BuiltinSkillError, load_builtin_catalog
from eis.core.evidence import LocalEvidenceResolver
from eis.core.execution import ExecutionDenied, ExecutionGateway
from eis.core.incidents import IncidentError
from eis.core.integrity import IntegrityError, require_integrity
from eis.core.policy_service import PolicyService
from eis.core.project_roots import ProjectRootError, root_status
from eis.core.project_scans import (
    ProjectScanError,
    ScanProfile,
    ScanSnapshot,
    create_project_incremental_scan_snapshot,
    create_project_scan_snapshot,
    validate_project_id,
)
from eis.core.project_tools import ReadOnlyProjectTools
from eis.core.repo_walker import WalkConfig, WalkError
from eis.core.runtime import RuntimeStateError, SessionTaskRuntime, TaskRecord
from eis.core.skill_activation import SkillActivationError, approve_skill_activation_approval
from eis.core.skill_evaluation import EvaluationRecord
from eis.core.skill_grants import GrantRecord, grant_skill_capabilities, revoke_skill_grant
from eis.core.skill_invocations import SkillInvocationRecord
from eis.core.skill_packages import (
    ActiveVersionRecord,
    SkillPackageError,
    SkillPackageRecord,
    activate_skill,
    deactivate_skill,
    resolve_package_record,
    revoke_skill,
)
from eis.core.skill_runtime import SkillExecutionRecord
from eis.core.structured_logging import CorrelationLoggingMiddleware
from eis.core.task_approval import RegisteredProjectWriteProposer
from eis.core.timeline import (
    MAX_TIMELINE_LIMIT,
    TimelineConflict,
    TimelineEntry,
    TimelineError,
    build_timeline,
)
from eis.policy import (
    Action,
    PolicyContext,
    PolicyEngine,
    PolicyError,
    PolicyInputError,
    PolicyRequest,
    Principal,
    Resource,
    load_default_policy,
    load_policy,
)
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.delegations import SqliteDelegationStore
from eis.storage.gateway import build_sqlite_gateway
from eis.storage.plans import PlanStore
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore
from eis.storage.review_records import SqliteReviewRecordStore
from eis.storage.sessions import SessionTaskStore
from eis.storage.skills import SkillPackageStore
from eis.storage.synthesis import SqliteSynthesisStore
from eis.storage.task_links import SqliteTaskLinkStore


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    name: str
    version: str


class MetaResponse(BaseModel):
    name: str
    version: str
    mode: Literal["single-user"]
    model_provider: str | None
    model_configured: bool
    model: str | None
    allow_cloud: bool
    project_roots: int
    policy_default: Literal["deny"]
    policy_version: str
    policy_hash: str


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SessionCreate(StrictModel):
    title: str = Field(default="Untitled", min_length=1, max_length=200)
    project_id: str | None = Field(default=None, min_length=1, max_length=200)


class SessionResponse(BaseModel):
    session_id: str
    title: str
    status: str
    project_id: str | None
    created_at_ms: int
    updated_at_ms: int
    closed_at_ms: int | None


class TaskSubmit(StrictModel):
    goal: str = Field(min_length=1, max_length=20_000)


class ReviewContinuation(StrictModel):
    step_ref: str = Field(pattern=r"^[A-Za-z0-9_-]{1,24}$")


class TaskResponse(BaseModel):
    task_id: str
    session_id: str
    state: str
    stop_reason: str | None
    request_hash: str | None
    response_hash: str | None
    usage: dict[str, int]
    approval_id: str | None = None
    approval_digest: str | None = None


class ApprovalSummary(BaseModel):
    approval_id: str
    task_id: str | None
    status: str
    resource: str
    summary: str
    expires_at_ms: int
    request_digest: str
    risk_class: str | None = None
    expired: bool = False
    reversible: bool | None = None
    backup_status: str | None = None
    material_complete: bool | None = None
    requires_confirmation: bool | None = None
    policy_decision_id: str | None = None


class _ApprovalReviewFields(TypedDict):
    risk_class: str
    expired: bool
    reversible: bool
    backup_status: str
    material_complete: bool
    requires_confirmation: bool
    policy_decision_id: str


def _approval_review_fields(record: ApprovalRecord) -> _ApprovalReviewFields:
    review = build_approval_review(record)
    return _ApprovalReviewFields(
        risk_class=review.risk_class,
        expired=review.expiry_state == "expired",
        reversible=review.reversible,
        backup_status=review.backup_status,
        material_complete=review.material_complete,
        requires_confirmation=review.requires_confirmation,
        policy_decision_id=review.policy_decision_id,
    )


class ApprovalDetail(ApprovalSummary):
    diff_text: str


class ApprovalDecision(StrictModel):
    decision: Literal["approve", "reject"]
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str = Field(default="", max_length=500)


class ApprovalExecution(StrictModel):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class ApprovalExecutionResponse(BaseModel):
    approval_id: str
    status: str
    run_id: str
    exit_code: int | None
    backup_id: str | None
    task_id: str | None
    task_state: str | None


class AuditVerifyResponse(BaseModel):
    ok: bool
    event_count: int
    failed_seq: int | None
    failure: str | None


class AuditEventSummary(BaseModel):
    seq: int
    occurred_at_ms: int
    event_type: str
    actor: str
    subject_type: str
    subject_id: str
    decision: str | None
    prev_hash: str
    event_hash: str


class AuditEventPage(BaseModel):
    items: list[AuditEventSummary]
    next_cursor: str | None
    integrity: AuditVerifyResponse


@dataclass(frozen=True)
class _AuditCursor:
    after_seq: int
    head_seq: int
    head_hash: str

    def body(self) -> dict[str, object]:
        return {
            "after_seq": self.after_seq,
            "head_hash": self.head_hash,
            "head_seq": self.head_seq,
            "v": 1,
        }


_CURSOR_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _encode_cursor(cursor: _AuditCursor, key: str) -> str:
    raw = json.dumps(cursor.body(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{_b64encode(raw)}.{_b64encode(signature)}"


def _decode_cursor(value: str, key: str) -> _AuditCursor:
    if not _CURSOR_RE.fullmatch(value):
        raise ValueError("invalid cursor encoding")
    body, signature = value.split(".", 1)
    raw = _b64decode(body)
    expected = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64decode(signature)):
        raise ValueError("cursor signature mismatch")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or set(payload) != {"after_seq", "head_seq", "head_hash", "v"}:
        raise ValueError("invalid cursor fields")
    if payload["v"] != 1:
        raise ValueError("unsupported cursor version")
    after, head = payload["after_seq"], payload["head_seq"]
    if type(after) is not int or type(head) is not int or after < 0 or head < 1 or after > head:
        raise ValueError("invalid cursor sequence")
    if not isinstance(payload["head_hash"], str) or not _HASH_RE.fullmatch(payload["head_hash"]):
        raise ValueError("invalid cursor head hash")
    return _AuditCursor(after, head, payload["head_hash"])


def _strict_audit_query(request: Request) -> None:
    names = [name for name, _ in request.query_params.multi_items()]
    if len(names) != len(set(names)):
        raise HTTPException(status_code=422, detail="duplicate_query_parameter")
    if not set(names) <= {"limit", "cursor"}:
        raise HTTPException(status_code=422, detail="unexpected_query_parameter")


class ProjectSummaryResponse(BaseModel):
    project_id: str
    root_status: str
    root_sha256: str | None
    root_identity: str | None
    settings_version: int | None
    label_count: int | None
    exclusion_count: int | None
    current_scan_id: str | None
    current_profile_id: str | None


class IncrementalSummaryResponse(BaseModel):
    mode: str
    baseline_scan_id: str | None
    fallback_reason: str | None
    reused_manifests: int
    reparsed_manifests: int


class SnapshotSummaryResponse(BaseModel):
    scan_id: str
    project_id: str
    status: str
    is_current: bool
    created_at_ms: int
    completed_at_ms: int
    walker_version: str
    detector_version: str
    parser_version: str
    config_hash: str
    summary_hash: str
    truncated: bool
    limit_reason: str | None
    stale_reason: str | None
    superseded_by: str | None
    case_collision_groups: int
    directories: int
    excluded: int
    file_count: int
    total_bytes: int
    detection_count: int
    manifest_count: int
    manifest_issue_count: int
    evidence_paths: list[str]
    incremental: IncrementalSummaryResponse | None


class SnapshotPageResponse(BaseModel):
    items: list[SnapshotSummaryResponse]
    next_cursor: str | None


class ProfileSummaryResponse(BaseModel):
    profile_id: str
    project_id: str
    snapshot_id: str
    status: str
    is_current: bool
    completeness: str
    confidence: str
    truncated: bool
    limit_reason: str | None
    stale_reason: str | None
    superseded_by: str | None
    created_at_ms: int
    profile_hash: str
    config_hash: str
    summary_hash: str
    walker_version: str
    detector_version: str
    parser_version: str
    language_count: int
    framework_count: int
    build_system_count: int
    dependency_count: int
    evidence_paths: list[str]


class ProfilePageResponse(BaseModel):
    items: list[ProfileSummaryResponse]
    next_cursor: str | None


class ProjectScanRequest(StrictModel):
    incremental: bool = False
    baseline_scan_id: str | None = Field(default=None, pattern=r"^scan_[0-9a-f]{32}$")
    max_files: int = Field(default=10_000, ge=1, le=100_000)
    max_depth: int = Field(default=32, ge=0, le=128)
    max_bytes: int = Field(default=256 * 1024 * 1024, ge=0, le=8 * 1024 * 1024 * 1024)
    exclude: list[str] = Field(default_factory=list, max_length=100)


class ProjectScanResponse(SnapshotSummaryResponse):
    mode: str
    baseline_scan_id: str | None
    fallback_reason: str | None
    reused_manifests: int
    reparsed_manifests: int


@dataclass(frozen=True)
class _ProjectCursor:
    project_id: str
    kind: str
    after_id: str
    head_id: str
    head_created_ms: int

    def body(self) -> dict[str, object]:
        return {
            "after_id": self.after_id,
            "head_created_ms": self.head_created_ms,
            "head_id": self.head_id,
            "kind": self.kind,
            "project_id": self.project_id,
            "v": 1,
        }


def _encode_project_cursor(cursor: _ProjectCursor, key: str) -> str:
    raw = json.dumps(cursor.body(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{_b64encode(raw)}.{_b64encode(signature)}"


def _decode_project_cursor(value: str, key: str) -> _ProjectCursor:
    if not _CURSOR_RE.fullmatch(value):
        raise ValueError("invalid cursor encoding")
    body, signature = value.split(".", 1)
    raw = _b64decode(body)
    expected = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64decode(signature)):
        raise ValueError("cursor signature mismatch")
    payload = json.loads(raw)
    expected_fields = {"after_id", "head_created_ms", "head_id", "kind", "project_id", "v"}
    if not isinstance(payload, dict) or set(payload) != expected_fields:
        raise ValueError("invalid cursor fields")
    if payload["v"] != 1 or payload["kind"] not in {"scan", "profile"}:
        raise ValueError("unsupported cursor")
    if type(payload["head_created_ms"]) is not int or payload["head_created_ms"] < 1:
        raise ValueError("invalid cursor head")
    for field in ("after_id", "head_id", "project_id"):
        if not isinstance(payload[field], str) or not payload[field] or len(payload[field]) > 128:
            raise ValueError("invalid cursor field")
    return _ProjectCursor(
        project_id=payload["project_id"],
        kind=payload["kind"],
        after_id=payload["after_id"],
        head_id=payload["head_id"],
        head_created_ms=payload["head_created_ms"],
    )


def _strict_project_query(request: Request) -> None:
    names = [name for name, _ in request.query_params.multi_items()]
    if len(names) != len(set(names)):
        raise HTTPException(status_code=422, detail="duplicate_query_parameter")
    if not set(names) <= {"limit", "cursor", "include_evidence"}:
        raise HTTPException(status_code=422, detail="unexpected_query_parameter")


@dataclass(frozen=True)
class _SkillCursor:
    kind: str
    scope: str
    after_id: str
    head_id: str
    head_created_ms: int

    def body(self) -> dict[str, object]:
        return {
            "after_id": self.after_id,
            "head_created_ms": self.head_created_ms,
            "head_id": self.head_id,
            "kind": self.kind,
            "scope": self.scope,
            "v": 1,
        }


_SKILL_CURSOR_KINDS = frozenset({"package", "evaluation", "invocation", "execution"})


def _encode_skill_cursor(cursor: _SkillCursor, key: str) -> str:
    raw = json.dumps(cursor.body(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{_b64encode(raw)}.{_b64encode(signature)}"


def _decode_skill_cursor(value: str, key: str) -> _SkillCursor:
    if not _CURSOR_RE.fullmatch(value):
        raise ValueError("invalid cursor encoding")
    body, signature = value.split(".", 1)
    raw = _b64decode(body)
    expected = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64decode(signature)):
        raise ValueError("cursor signature mismatch")
    payload = json.loads(raw)
    expected_fields = {"after_id", "head_created_ms", "head_id", "kind", "scope", "v"}
    if not isinstance(payload, dict) or set(payload) != expected_fields:
        raise ValueError("invalid cursor fields")
    if payload["v"] != 1 or payload["kind"] not in _SKILL_CURSOR_KINDS:
        raise ValueError("unsupported cursor")
    if type(payload["head_created_ms"]) is not int or payload["head_created_ms"] < 1:
        raise ValueError("invalid cursor head")
    for field in ("scope", "after_id", "head_id"):
        value_field = payload[field]
        if (
            not isinstance(value_field, str)
            or not 1 <= len(value_field) <= 128
            or any(char in value_field for char in "\x00\r\n")
        ):
            raise ValueError("invalid cursor field")
    return _SkillCursor(
        kind=str(payload["kind"]),
        scope=str(payload["scope"]),
        after_id=str(payload["after_id"]),
        head_id=str(payload["head_id"]),
        head_created_ms=int(payload["head_created_ms"]),
    )


@dataclass(frozen=True)
class _TimelineCursor:
    task_id: str
    after_key: str

    def body(self) -> dict[str, object]:
        return {"after_key": self.after_key, "task_id": self.task_id, "v": 1}


def _encode_timeline_cursor(cursor: _TimelineCursor, key: str) -> str:
    raw = json.dumps(cursor.body(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{_b64encode(raw)}.{_b64encode(signature)}"


def _decode_timeline_cursor(value: str, key: str) -> _TimelineCursor:
    if not _CURSOR_RE.fullmatch(value):
        raise ValueError("invalid cursor encoding")
    body, signature = value.split(".", 1)
    raw = _b64decode(body)
    expected = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64decode(signature)):
        raise ValueError("cursor signature mismatch")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or set(payload) != {"after_key", "task_id", "v"}:
        raise ValueError("invalid cursor fields")
    if payload["v"] != 1:
        raise ValueError("unsupported cursor")
    after_key = payload["after_key"]
    task_id = payload["task_id"]
    if (
        not isinstance(after_key, str)
        or not isinstance(task_id, str)
        or not 1 <= len(after_key) <= 200
        or not 1 <= len(task_id) <= 64
        or any(char in after_key + task_id for char in "\x00\r\n")
    ):
        raise ValueError("invalid cursor field")
    return _TimelineCursor(task_id=task_id, after_key=after_key)


def _strict_skill_query(*allowed: str) -> Callable[[Request], None]:
    allowed_names = set(allowed)

    def dependency(request: Request) -> None:
        names = [name for name, _ in request.query_params.multi_items()]
        if len(names) != len(set(names)):
            raise HTTPException(status_code=422, detail="duplicate_query_parameter")
        if not set(names) <= allowed_names:
            raise HTTPException(status_code=422, detail="unexpected_query_parameter")

    return dependency


class SkillActivateRequest(StrictModel):
    identifier: str = Field(min_length=1, max_length=64)


class SkillLifecycleRequest(StrictModel):
    pass


_EMPTY_SKILL_LIFECYCLE = SkillLifecycleRequest()


class SkillGrantRequest(StrictModel):
    identifier: str = Field(min_length=1, max_length=64)
    capability: list[str] = Field(min_length=1, max_length=20)
    ttl_seconds: int = Field(default=2_592_000, ge=1, le=315_360_000)


class SkillRevokeGrantRequest(StrictModel):
    grant_id: str = Field(min_length=36, max_length=36, pattern=r"^grt_[0-9a-f]{32}$")


class SkillGrantSummary(StrictModel):
    grant_id: str
    skill_name: str
    version: str
    package_id: str
    package_hash: str
    principal: str
    capabilities: list[str]
    status: str
    expires_at_ms: int


class TimelineHypothesisResponse(StrictModel):
    rank: int
    statement: str
    discriminating_check: str
    confidence: float
    uncertainties: list[str]
    evidence_refs: list[str]
    sources: list[str]


class TimelineConflictResponse(StrictModel):
    kind: str
    statements: list[str]
    sources: list[str]
    confidences: list[float]
    evidence_refs: list[str]
    note: str
    status: str


class TimelineEntryResponse(StrictModel):
    entry_id: str
    kind: str
    at_ms: int
    task_id: str
    role: str | None
    status: str
    reason_code: str | None
    delegation_id: str | None
    synthesis_id: str | None
    linked: bool
    evidence_refs: list[str]
    unauthorized_evidence: int
    hypotheses: list[TimelineHypothesisResponse]
    conflicts: list[TimelineConflictResponse]
    dissent: list[TimelineConflictResponse]
    aggregate_status: str | None
    result_available: bool | None


class TimelinePageResponse(StrictModel):
    task_id: str
    entries: list[TimelineEntryResponse]
    next_cursor: str | None


class SkillBuiltinSummary(StrictModel):
    skill_id: str
    name: str
    version: str
    package_hash: str
    report_hash: str
    capability_count: int


class SkillStageSummary(StrictModel):
    stage: str
    status: str
    code: str | None


class SkillPackageSummary(StrictModel):
    package_id: str
    package_hash: str
    name: str | None
    version: str | None
    trust_class: str
    status: str
    parser_version: str
    validator_version: str
    entry_count: int
    total_bytes: int
    capability_count: int
    stage_count: int
    failed_stage_count: int
    report_hash: str
    created_at_ms: int


class SkillPackageDetail(SkillPackageSummary):
    stages: list[SkillStageSummary]


class SkillPackagePage(StrictModel):
    items: list[SkillPackageSummary]
    next_cursor: str | None


class SkillPointerSummary(StrictModel):
    skill_name: str
    package_id: str
    package_hash: str
    version: str
    status: str
    created_at_ms: int
    updated_at_ms: int


class SkillEvaluationSummary(StrictModel):
    evaluation_id: str
    package_id: str
    package_hash: str
    skill_name: str | None
    version: str | None
    result: str
    reason_code: str | None
    exit_code: int | None
    timed_out: bool
    truncated: bool
    duration_ms: int
    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int
    entrypoint_sha256: str
    harness_version: str
    validator_version: str
    image_digest: str
    seccomp_profile_hash: str
    sandbox_profile_version: str
    created_at_ms: int


class SkillEvaluationPage(StrictModel):
    items: list[SkillEvaluationSummary]
    next_cursor: str | None


class SkillInvocationSummary(StrictModel):
    invocation_id: str
    task_id: str
    session_id: str
    skill_id: str
    skill_name: str
    version: str
    package_hash: str
    effective_capability_hash: str
    status: str
    reason_code: str | None
    input_sha256: str
    input_bytes: int
    output_sha256: str | None
    output_bytes: int
    started_at_ms: int
    ended_at_ms: int | None


class SkillInvocationPage(StrictModel):
    items: list[SkillInvocationSummary]
    next_cursor: str | None


class SkillExecutionSummary(StrictModel):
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
    status: str
    reason_code: str | None
    exit_code: int | None
    duration_ms: int | None
    stdout_sha256: str | None
    stderr_sha256: str | None
    stdout_bytes: int
    stderr_bytes: int
    started_at_ms: int
    ended_at_ms: int | None


class SkillExecutionPage(StrictModel):
    items: list[SkillExecutionSummary]
    next_cursor: str | None


def _skill_package_summary(record: SkillPackageRecord) -> SkillPackageSummary:
    return SkillPackageSummary(
        package_id=record.package_id,
        package_hash=record.package_hash,
        name=record.name,
        version=record.version,
        trust_class=record.trust_class,
        status=record.status,
        parser_version=record.parser_version,
        validator_version=record.validator_version,
        entry_count=record.entry_count,
        total_bytes=record.total_bytes,
        capability_count=len(record.capabilities),
        stage_count=len(record.stages),
        failed_stage_count=sum(1 for stage in record.stages if stage.status == "fail"),
        report_hash=record.report_hash,
        created_at_ms=record.created_at_ms,
    )


def _skill_pointer_summary(record: ActiveVersionRecord) -> SkillPointerSummary:
    return SkillPointerSummary(
        skill_name=record.skill_name,
        package_id=record.package_id,
        package_hash=record.package_hash,
        version=record.version,
        status=record.status,
        created_at_ms=record.created_at_ms,
        updated_at_ms=record.updated_at_ms,
    )


def _skill_evaluation_summary(record: EvaluationRecord) -> SkillEvaluationSummary:
    return SkillEvaluationSummary(
        evaluation_id=record.evaluation_id,
        package_id=record.package_id,
        package_hash=record.package_hash,
        skill_name=record.skill_name,
        version=record.version,
        result=record.result,
        reason_code=record.reason_code,
        exit_code=record.exit_code,
        timed_out=record.timed_out,
        truncated=record.truncated,
        duration_ms=record.duration_ms,
        stdout_sha256=record.stdout_sha256,
        stderr_sha256=record.stderr_sha256,
        stdout_bytes=record.stdout_bytes,
        stderr_bytes=record.stderr_bytes,
        entrypoint_sha256=record.entrypoint_sha256,
        harness_version=record.harness_version,
        validator_version=record.validator_version,
        image_digest=record.image_digest,
        seccomp_profile_hash=record.seccomp_profile_hash,
        sandbox_profile_version=record.sandbox_profile_version,
        created_at_ms=record.created_at_ms,
    )


def _skill_invocation_summary(record: SkillInvocationRecord) -> SkillInvocationSummary:
    return SkillInvocationSummary(
        invocation_id=record.invocation_id,
        task_id=record.task_id,
        session_id=record.session_id,
        skill_id=record.skill_id,
        skill_name=record.skill_name,
        version=record.version,
        package_hash=record.package_hash,
        effective_capability_hash=record.effective_capability_hash,
        status=record.status,
        reason_code=record.reason_code,
        input_sha256=record.input_sha256,
        input_bytes=record.input_bytes,
        output_sha256=record.output_sha256,
        output_bytes=record.output_bytes,
        started_at_ms=record.started_at_ms,
        ended_at_ms=record.ended_at_ms,
    )


def _skill_execution_summary(record: SkillExecutionRecord) -> SkillExecutionSummary:
    return SkillExecutionSummary(
        invocation_id=record.invocation_id,
        skill_name=record.skill_name,
        version=record.version,
        package_id=record.package_id,
        package_hash=record.package_hash,
        evaluation_id=record.evaluation_id,
        approval_id=record.approval_id,
        principal=record.principal,
        project_id=record.project_id,
        effective_capability_hash=record.effective_capability_hash,
        policy_decision_id=record.policy_decision_id,
        policy_version=record.policy_version,
        policy_hash=record.policy_hash,
        harness_version=record.harness_version,
        validator_version=record.validator_version,
        image_digest=record.image_digest,
        seccomp_profile_hash=record.seccomp_profile_hash,
        sandbox_profile_version=record.sandbox_profile_version,
        entrypoint_sha256=record.entrypoint_sha256,
        status=record.status,
        reason_code=record.reason_code,
        exit_code=record.exit_code,
        duration_ms=record.duration_ms,
        stdout_sha256=record.stdout_sha256,
        stderr_sha256=record.stderr_sha256,
        stdout_bytes=record.stdout_bytes,
        stderr_bytes=record.stderr_bytes,
        started_at_ms=record.started_at_ms,
        ended_at_ms=record.ended_at_ms,
    )


def _summary_int(summary: dict[str, object], key: str) -> int:
    value = summary.get(key)
    return value if type(value) is int and value >= 0 else 0


def _scan_section_int(summary: dict[str, object], key: str) -> int:
    scan = summary.get("scan")
    if isinstance(scan, dict):
        value = scan.get(key)
        return value if type(value) is int and value >= 0 else 0
    return 0


def _bounded_evidence(paths: list[str]) -> list[str]:
    unique = sorted(
        {path for path in paths if isinstance(path, str) and path}, key=lambda p: (p.casefold(), p)
    )
    return unique[:100]


def _snapshot_summary(snapshot: ScanSnapshot, *, include_evidence: bool) -> SnapshotSummaryResponse:
    evidence: list[str] = []
    if include_evidence:
        detections = snapshot.summary.get("detections")
        if isinstance(detections, list):
            for item in detections:
                if isinstance(item, dict) and isinstance(item.get("evidence_paths"), list):
                    evidence.extend(
                        str(path) for path in item["evidence_paths"] if isinstance(path, str)
                    )
    manifests = snapshot.summary.get("manifests")
    issues = snapshot.summary.get("manifest_issues")
    detections = snapshot.summary.get("detections")
    incremental_block = snapshot.summary.get("incremental")
    incremental: IncrementalSummaryResponse | None = None
    if isinstance(incremental_block, dict):
        mode = incremental_block.get("mode")
        baseline = incremental_block.get("baseline_scan_id")
        fallback = incremental_block.get("fallback_reason")
        reused = incremental_block.get("reused_manifests")
        reparsed = incremental_block.get("reparsed_manifests")
        incremental = IncrementalSummaryResponse(
            mode=mode if isinstance(mode, str) else "full",
            baseline_scan_id=baseline if isinstance(baseline, str) else None,
            fallback_reason=fallback if isinstance(fallback, str) else None,
            reused_manifests=reused if type(reused) is int and reused >= 0 else 0,
            reparsed_manifests=reparsed if type(reparsed) is int and reparsed >= 0 else 0,
        )
    return SnapshotSummaryResponse(
        scan_id=snapshot.scan_id,
        project_id=snapshot.project_id,
        status=snapshot.status,
        is_current=snapshot.is_current,
        created_at_ms=snapshot.created_at_ms,
        completed_at_ms=snapshot.completed_at_ms,
        walker_version=snapshot.walker_version,
        detector_version=snapshot.detector_version,
        parser_version=snapshot.parser_version,
        config_hash=snapshot.config_hash,
        summary_hash=snapshot.summary_hash,
        truncated=snapshot.truncated,
        limit_reason=snapshot.limit_reason,
        stale_reason=snapshot.stale_reason,
        superseded_by=snapshot.superseded_by,
        case_collision_groups=_summary_int(snapshot.summary, "case_collision_groups"),
        directories=_scan_section_int(snapshot.summary, "directories"),
        excluded=_scan_section_int(snapshot.summary, "excluded"),
        file_count=_scan_section_int(snapshot.summary, "file_count"),
        total_bytes=_scan_section_int(snapshot.summary, "total_bytes"),
        detection_count=len(detections) if isinstance(detections, list) else 0,
        manifest_count=len(manifests) if isinstance(manifests, list) else 0,
        manifest_issue_count=len(issues) if isinstance(issues, list) else 0,
        evidence_paths=_bounded_evidence(evidence) if include_evidence else [],
        incremental=incremental,
    )


def _profile_count(profile: ScanProfile, key: str) -> int:
    value = profile.profile.get(key)
    return len(value) if isinstance(value, list) else 0


def _profile_summary(profile: ScanProfile, *, include_evidence: bool) -> ProfileSummaryResponse:
    evidence: list[str] = []
    if include_evidence:
        for key in ("build_systems", "frameworks", "languages"):
            items = profile.profile.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and isinstance(item.get("evidence_paths"), list):
                        evidence.extend(
                            str(path) for path in item["evidence_paths"] if isinstance(path, str)
                        )
    dependencies = profile.profile.get("dependencies")
    return ProfileSummaryResponse(
        profile_id=profile.profile_id,
        project_id=profile.project_id,
        snapshot_id=profile.snapshot_id,
        status=profile.status,
        is_current=profile.is_current,
        completeness=profile.completeness,
        confidence=profile.confidence,
        truncated=profile.truncated,
        limit_reason=profile.limit_reason,
        stale_reason=profile.stale_reason,
        superseded_by=profile.superseded_by,
        created_at_ms=profile.created_at_ms,
        profile_hash=profile.profile_hash,
        config_hash=profile.config_hash,
        summary_hash=profile.summary_hash,
        walker_version=profile.walker_version,
        detector_version=profile.detector_version,
        parser_version=profile.parser_version,
        language_count=_profile_count(profile, "languages"),
        framework_count=_profile_count(profile, "frameworks"),
        build_system_count=_profile_count(profile, "build_systems"),
        dependency_count=len(dependencies) if isinstance(dependencies, list) else 0,
        evidence_paths=_bounded_evidence(evidence) if include_evidence else [],
    )


RuntimeFactory = Callable[[], SessionTaskRuntime]
TokenProvider = Callable[[], str]


def _runtime(settings: Settings) -> SessionTaskRuntime:
    database = default_database(settings)
    roots = ProjectRootStore(
        database,
        reserved_paths=(settings.data_dir, settings.config_dir),
    )
    policy = PolicyService(PolicyEngine(load_default_policy()), SqlitePolicyDecisionSink(database))
    integrity = AuditChainStore(database)
    approvals = ApprovalStore(database)
    gateway = (
        build_sqlite_gateway(settings, policy=policy)
        if settings.provider_config is not None
        else None
    )
    return SessionTaskRuntime(
        SessionTaskStore(database),
        policy,
        gateway,
        project_tools=ReadOnlyProjectTools(project_roots=roots, policy=policy, audit=integrity),
        plans=PlanStore(database),
        write_proposals=RegisteredProjectWriteProposer(
            roots=roots,
            policy=policy,
            approvals=approvals,
            integrity=integrity,
            backup_dir=settings.data_dir / "backups",
        ),
    )


def _session_response(record: object) -> SessionResponse:
    return SessionResponse.model_validate(record, from_attributes=True)


def _integrity_gate(database: SqliteDatabase) -> None:
    try:
        require_integrity(database)
    except IntegrityError as exc:
        raise HTTPException(status_code=503, detail="integrity_check_failed") from exc


def _timeline_entry(entry: TimelineEntry) -> TimelineEntryResponse:
    def conflict(item: TimelineConflict) -> TimelineConflictResponse:
        return TimelineConflictResponse(
            kind=item.kind,
            statements=list(item.statements),
            sources=list(item.sources),
            confidences=list(item.confidences),
            evidence_refs=list(item.evidence_refs),
            note=item.note,
            status=item.status,
        )

    return TimelineEntryResponse(
        entry_id=entry.entry_id,
        kind=entry.kind,
        at_ms=entry.at_ms,
        task_id=entry.task_id,
        role=entry.role,
        status=entry.status,
        reason_code=entry.reason_code,
        delegation_id=entry.delegation_id,
        synthesis_id=entry.synthesis_id,
        linked=entry.linked,
        evidence_refs=list(entry.evidence_refs),
        unauthorized_evidence=entry.unauthorized_evidence,
        hypotheses=[
            TimelineHypothesisResponse(
                rank=item.rank,
                statement=item.statement,
                discriminating_check=item.discriminating_check,
                confidence=item.confidence,
                uncertainties=list(item.uncertainties),
                evidence_refs=list(item.evidence_refs),
                sources=list(item.sources),
            )
            for item in entry.hypotheses
        ],
        conflicts=[conflict(item) for item in entry.conflicts],
        dissent=[conflict(item) for item in entry.dissent],
        aggregate_status=entry.aggregate_status,
        result_available=entry.result_available,
    )


def _task_response(
    task: TaskRecord, *, approval_id: str | None = None, approval_digest: str | None = None
) -> TaskResponse:
    return TaskResponse(
        task_id=task.task_id,
        session_id=task.session_id,
        state=task.state,
        stop_reason=task.stop_reason,
        request_hash=task.request_hash,
        response_hash=task.response_hash,
        usage=dict(task.usage),
        approval_id=approval_id,
        approval_digest=approval_digest,
    )


def create_app(
    *,
    runtime_factory: RuntimeFactory | None = None,
    token_provider: TokenProvider | None = None,
) -> FastAPI:
    """Create the API without binding a network listener."""
    app = FastAPI(
        title="EIS",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    app.add_middleware(
        CorrelationLoggingMiddleware,
        logger=logging.getLogger("eis.api"),
    )
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "[::1]"],
    )
    settings_cache: Settings | None = None

    def settings() -> Settings:
        nonlocal settings_cache
        if settings_cache is None:
            settings_cache = load_settings()
        return settings_cache

    def expected_token() -> str:
        if token_provider is not None:
            return token_provider()
        return load_or_create_token(load_settings(require_provider=False).config_dir)

    def authorize(authorization: str | None = Header(default=None)) -> None:
        scheme, _, supplied = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token_matches(expected_token(), supplied):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="authentication_required",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def runtime() -> SessionTaskRuntime:
        if runtime_factory is not None:
            return runtime_factory()
        try:
            return _runtime(settings())
        except (ConfigurationError, PolicyError) as exc:
            raise HTTPException(status_code=503, detail="runtime_unavailable") from exc

    def execution_gateway(
        approval_id: str,
    ) -> tuple[ApprovalStore, SessionTaskStore, ExecutionGateway, ApprovalRecord]:
        configured = settings()
        database = default_database(configured)
        approvals = ApprovalStore(database)
        record = approvals.get(approval_id)
        if record is None:
            raise HTTPException(status_code=404, detail="approval_not_found")
        _, separator, rest = record.resource.partition(":")
        project_id, path_separator, _ = rest.partition("/")
        if not separator or not path_separator or not project_id:
            raise HTTPException(status_code=409, detail="approval_resource_invalid")
        roots = ProjectRootStore(
            database,
            reserved_paths=(configured.data_dir, configured.config_dir),
        )
        root = roots.get(project_id)
        if root is None or root_status(root) != "available":
            raise HTTPException(status_code=409, detail="registered_project_unavailable")
        policy_path = os.environ.get("EIS_POLICY_FILE")
        selected_policy = load_policy(Path(policy_path)) if policy_path else load_default_policy()
        policy = PolicyService(PolicyEngine(selected_policy), SqlitePolicyDecisionSink(database))
        gateway = ExecutionGateway(
            project_roots={project_id: Path(root.root_path)},
            trusted_projects=frozenset(),
            backup_dir=configured.data_dir / "backups",
            policy=policy,
            approvals=approvals,
            integrity=AuditChainStore(database),
        )
        return approvals, SessionTaskStore(database), gateway, record

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse(name="EIS", version=__version__)

    @app.get("/api/v1/meta", response_model=MetaResponse, tags=["system"])
    def meta() -> MetaResponse:
        try:
            configured = settings()
        except ConfigurationError as exc:
            raise HTTPException(status_code=503, detail="configuration_unavailable") from exc
        policy = load_default_policy()
        roots = ProjectRootStore(
            default_database(configured),
            reserved_paths=(configured.data_dir, configured.config_dir),
        )
        return MetaResponse(
            name="EIS",
            version=__version__,
            mode="single-user",
            model_provider=configured.model_provider,
            model_configured=configured.provider_config is not None,
            model=(configured.provider_config.model if configured.provider_config else None),
            allow_cloud=configured.allow_cloud,
            project_roots=len(roots.list()),
            policy_default=policy.default,
            policy_version=policy.version,
            policy_hash=policy.document_hash,
        )

    @app.post("/api/v1/sessions", response_model=SessionResponse, dependencies=[Depends(authorize)])
    def create_session(payload: SessionCreate) -> SessionResponse:
        runtime_instance = runtime()
        if payload.project_id is not None:
            configured = settings()
            roots = ProjectRootStore(
                default_database(configured),
                reserved_paths=(configured.data_dir, configured.config_dir),
            )
            root = roots.get(payload.project_id)
            if root is None or root_status(root) != "available":
                raise HTTPException(status_code=404, detail="registered_project_not_found")
        try:
            return _session_response(
                runtime_instance.create_session(
                    title=payload.title,
                    project_id=payload.project_id,
                    actor="api_user",
                )
            )
        except (RuntimeStateError, ProjectRootError, PolicyError) as exc:
            raise HTTPException(status_code=422, detail="invalid_session") from exc

    @app.get(
        "/api/v1/sessions",
        response_model=list[SessionResponse],
        dependencies=[Depends(authorize)],
    )
    def list_sessions(limit: int = 100) -> list[SessionResponse]:
        try:
            return [_session_response(item) for item in runtime().list_sessions(limit=limit)]
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid_limit") from exc

    @app.get(
        "/api/v1/sessions/{session_id}",
        response_model=SessionResponse,
        dependencies=[Depends(authorize)],
    )
    def get_session(session_id: str) -> SessionResponse:
        record = runtime().get_session(session_id)
        if record is None:
            raise HTTPException(status_code=404, detail="session_not_found")
        return _session_response(record)

    @app.post(
        "/api/v1/sessions/{session_id}/close",
        response_model=SessionResponse,
        dependencies=[Depends(authorize)],
    )
    def close_session(session_id: str) -> SessionResponse:
        try:
            return _session_response(runtime().close_session(session_id, actor="api_user"))
        except RuntimeStateError as exc:
            raise HTTPException(status_code=404, detail="session_not_found") from exc

    @app.post(
        "/api/v1/sessions/{session_id}/tasks",
        response_model=TaskResponse,
        dependencies=[Depends(authorize)],
    )
    async def submit_task(session_id: str, payload: TaskSubmit) -> TaskResponse:
        try:
            runtime_instance = runtime()
            task = runtime_instance.create_task(session_id, payload.goal, actor="api_user")
            outcome = await runtime_instance.run_plan(task.task_id)
        except RuntimeStateError as exc:
            raise HTTPException(status_code=404, detail="session_unavailable") from exc
        except (AuditIntegrityError, PolicyError) as exc:
            raise HTTPException(status_code=503, detail="task_runtime_unavailable") from exc
        return _task_response(
            outcome.task,
            approval_id=outcome.approval_id,
            approval_digest=outcome.approval_digest,
        )

    @app.get(
        "/api/v1/tasks/{task_id}",
        response_model=TaskResponse,
        dependencies=[Depends(authorize)],
    )
    def get_task(task_id: str) -> TaskResponse:
        task = runtime().get_task(task_id)
        if task is None:
            raise HTTPException(status_code=404, detail="task_not_found")
        return _task_response(task)

    @app.get(
        "/api/v1/tasks/{task_id}/review-timeline",
        response_model=TimelinePageResponse,
        dependencies=[Depends(authorize), Depends(_strict_skill_query("limit", "cursor"))],
    )
    def get_task_review_timeline(
        task_id: str, limit: int = 20, cursor: str | None = None
    ) -> TimelinePageResponse:
        try:
            if isinstance(limit, bool) or not 1 <= limit <= MAX_TIMELINE_LIMIT:
                raise HTTPException(status_code=422, detail="invalid_limit")
            after = None
            if cursor is not None:
                decoded = _decode_timeline_cursor(cursor, expected_token())
                if decoded.task_id != task_id:
                    raise HTTPException(status_code=422, detail="cursor_scope_mismatch")
                after = decoded.after_key
            database = default_database(settings())
            task_store = SessionTaskStore(database)
            task = task_store.get_task(task_id)
            if task is None:
                raise HTTPException(status_code=404, detail="task_not_found")
            session = task_store.get_session(task.session_id)
            page = build_timeline(
                task_id,
                tasks=task_store,
                links=SqliteTaskLinkStore(database),
                delegations=SqliteDelegationStore(database),
                syntheses=SqliteSynthesisStore(database),
                reviews=SqliteReviewRecordStore(database),
                resolver=LocalEvidenceResolver(
                    database,
                    session_id=task.session_id,
                    project_id=session.project_id if session is not None else None,
                    parent_task_id=task_id,
                ),
                limit=limit,
                after=after,
            )
        except ValueError:
            raise HTTPException(status_code=422, detail="invalid_cursor") from None
        except TimelineError as exc:
            status = 404 if exc.code == "task_not_found" else 422
            raise HTTPException(status_code=status, detail=exc.code) from None
        next_cursor = (
            _encode_timeline_cursor(
                _TimelineCursor(task_id=task_id, after_key=page.next_cursor),
                expected_token(),
            )
            if page.next_cursor is not None
            else None
        )
        return TimelinePageResponse(
            task_id=page.task_id,
            entries=[_timeline_entry(item) for item in page.entries],
            next_cursor=next_cursor,
        )

    @app.post(
        "/api/v1/tasks/{task_id}/cancel",
        response_model=TaskResponse,
        dependencies=[Depends(authorize)],
    )
    def cancel_task(task_id: str) -> TaskResponse:
        try:
            outcome = runtime().cancel_task(task_id, actor="api_user")
        except (PolicyError, RuntimeStateError, AuditIntegrityError) as exc:
            raise HTTPException(status_code=409, detail="task_cancel_rejected") from exc
        return _task_response(outcome.task)

    @app.post(
        "/api/v1/tasks/{task_id}/review/continue",
        response_model=TaskResponse,
        dependencies=[Depends(authorize)],
    )
    async def continue_task_review(task_id: str, payload: ReviewContinuation) -> TaskResponse:
        try:
            outcome = await runtime().continue_plan_review(
                task_id, payload.step_ref, actor="api_user"
            )
        except (PolicyError, RuntimeStateError, AuditIntegrityError) as exc:
            raise HTTPException(status_code=409, detail="review_continuation_rejected") from exc
        return _task_response(outcome.task)

    @app.get(
        "/api/v1/approvals",
        response_model=list[ApprovalSummary],
        dependencies=[Depends(authorize)],
    )
    def list_approvals(limit: int = 100) -> list[ApprovalSummary]:
        try:
            records = ApprovalStore(default_database(settings())).list_pending(limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid_limit") from exc
        return [
            ApprovalSummary(
                approval_id=record.approval_id,
                task_id=record.task_id,
                status=record.status,
                resource=record.resource,
                summary=record.summary,
                expires_at_ms=record.expires_at_ms,
                request_digest=record.request_digest,
                **_approval_review_fields(record),
            )
            for record in records
        ]

    @app.get(
        "/api/v1/approvals/{approval_id}",
        response_model=ApprovalDetail,
        dependencies=[Depends(authorize)],
    )
    def get_approval(approval_id: str) -> ApprovalDetail:
        record = ApprovalStore(default_database(settings())).get(approval_id)
        if record is None:
            raise HTTPException(status_code=404, detail="approval_not_found")
        return ApprovalDetail(
            approval_id=record.approval_id,
            task_id=record.task_id,
            status=record.status,
            resource=record.resource,
            summary=record.summary,
            expires_at_ms=record.expires_at_ms,
            request_digest=record.request_digest,
            diff_text=record.diff_text or "",
            **_approval_review_fields(record),
        )

    @app.post(
        "/api/v1/approvals/{approval_id}/decision",
        response_model=ApprovalSummary,
        dependencies=[Depends(authorize)],
    )
    def decide_approval(approval_id: str, payload: ApprovalDecision) -> ApprovalSummary:
        configured = settings()
        database = default_database(configured)
        _integrity_gate(database)
        existing = ApprovalStore(database).get(approval_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="approval_not_found")
        if existing.action == "skill.install":
            try:
                approvals = ApprovalStore(database)
                if payload.decision == "approve":
                    policy_path = os.environ.get("EIS_POLICY_FILE")
                    selected_policy = (
                        load_policy(Path(policy_path)) if policy_path else load_default_policy()
                    )
                    engine = PolicyEngine(selected_policy)
                    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
                    updated = approve_skill_activation_approval(
                        SkillPackageStore(database),
                        approvals,
                        service,
                        engine,
                        approval_id,
                        payload.digest,
                        reason=payload.note,
                    )
                else:
                    updated = approvals.decide(
                        approval_id,
                        grant=False,
                        confirmed_digest=payload.digest,
                        reason=payload.note,
                    )
            except (
                SkillActivationError,
                ApprovalError,
                PolicyError,
                IncidentError,
                AuditIntegrityError,
            ) as exc:
                raise HTTPException(status_code=409, detail="approval_decision_rejected") from exc
            return ApprovalSummary(
                approval_id=updated.approval_id,
                task_id=updated.task_id,
                status=updated.status,
                resource=updated.resource,
                summary=updated.summary,
                expires_at_ms=updated.expires_at_ms,
                request_digest=updated.request_digest,
                **_approval_review_fields(updated),
            )
        _, sessions, gateway, record = execution_gateway(approval_id)
        try:
            if payload.decision == "approve":
                updated = gateway.grant(approval_id, confirmed_digest=payload.digest)
            else:
                updated = gateway.reject(
                    approval_id,
                    confirmed_digest=payload.digest,
                    reason=payload.note,
                )
            if updated.status == "rejected" and updated.task_id is not None:
                try:
                    sessions.fail_task_after_approval_rejection(
                        updated.task_id, approval_id, actor="api_user"
                    )
                except RuntimeStateError:
                    task = sessions.get_task(updated.task_id)
                    if task is None or task.state != "failed":
                        raise
        except (ApprovalError, ExecutionDenied, AuditIntegrityError) as exc:
            raise HTTPException(status_code=409, detail="approval_decision_rejected") from exc
        except RuntimeStateError as exc:
            raise HTTPException(status_code=409, detail="approval_task_state_conflict") from exc
        return ApprovalSummary(
            approval_id=updated.approval_id,
            task_id=updated.task_id,
            status=updated.status,
            resource=updated.resource,
            summary=updated.summary,
            expires_at_ms=updated.expires_at_ms,
            request_digest=updated.request_digest,
            **_approval_review_fields(updated),
        )

    @app.post(
        "/api/v1/approvals/{approval_id}/execute",
        response_model=ApprovalExecutionResponse,
        dependencies=[Depends(authorize)],
    )
    def execute_approval(approval_id: str, payload: ApprovalExecution) -> ApprovalExecutionResponse:
        _integrity_gate(default_database(settings()))
        approvals, sessions, gateway, record = execution_gateway(approval_id)
        try:
            # Retry after execution but before/around task completion is recoverable:
            # never repeat a consumed write; require durable successful evidence.
            if record.status == "consumed":
                if payload.digest != record.request_digest:
                    raise ApprovalError("confirmed digest does not match approval")
                run = approvals.successful_execution(approval_id)
                if run is None:
                    if record.task_id is not None:
                        sessions.fail_task_after_approval_without_evidence(
                            record.task_id, approval_id, actor="api_user"
                        )
                    raise HTTPException(status_code=409, detail="approval_execution_unverified")
                if record.task_id is None:
                    raise ApprovalError("no linked task for the recorded execution")
                recovered_task = sessions.complete_task_after_approval(
                    record.task_id, approval_id, actor="api_user"
                )
                return ApprovalExecutionResponse(
                    approval_id=approval_id,
                    status="success",
                    run_id=run.run_id,
                    exit_code=run.exit_code,
                    backup_id=run.backup_id,
                    task_id=recovered_task.task_id,
                    task_state=recovered_task.state,
                )
            result = gateway.execute_write(approval_id, confirmed_digest=payload.digest)
            task: TaskRecord | None = None
            if result.status == "success" and record.task_id is not None:
                task = sessions.complete_task_after_approval(
                    record.task_id, approval_id, actor="api_user"
                )
        except (ApprovalError, ExecutionDenied, AuditIntegrityError) as exc:
            raise HTTPException(status_code=409, detail="approval_execution_rejected") from exc
        except RuntimeStateError as exc:
            raise HTTPException(status_code=409, detail="approval_task_state_conflict") from exc
        return ApprovalExecutionResponse(
            approval_id=approval_id,
            status=result.status,
            run_id=result.run_id,
            exit_code=result.exit_code,
            backup_id=result.backup_id,
            task_id=task.task_id if task is not None else record.task_id,
            task_state=task.state if task is not None else None,
        )

    @app.get(
        "/api/v1/audit/verify",
        response_model=AuditVerifyResponse,
        dependencies=[Depends(authorize)],
    )
    def verify_audit() -> AuditVerifyResponse:
        audit = AuditChainStore(default_database(settings())).status()
        return AuditVerifyResponse(
            ok=audit.ok,
            event_count=audit.event_count,
            failed_seq=audit.failed_seq,
            failure=audit.failure,
        )

    @app.get(
        "/api/v1/audit/events",
        response_model=AuditEventPage,
        dependencies=[Depends(authorize), Depends(_strict_audit_query)],
    )
    def browse_audit_events(
        limit: int = Query(default=50, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
    ) -> AuditEventPage:
        audit = AuditChainStore(default_database(settings()))
        status = audit.status()
        if not status.ok:
            raise HTTPException(status_code=503, detail="audit_chain_invalid")
        if cursor is None:
            after_seq, head_seq = 0, status.event_count
            expected_head_hash = status.head_hash
        else:
            try:
                decoded = _decode_cursor(cursor, expected_token())
            except (ValueError, UnicodeError, json.JSONDecodeError):
                raise HTTPException(status_code=422, detail="invalid_cursor") from None
            if decoded.head_seq > status.event_count:
                raise HTTPException(status_code=409, detail="stale_cursor")
            after_seq, head_seq = decoded.after_seq, decoded.head_seq
            expected_head_hash = decoded.head_hash
        events = audit.events_up_to(head_seq)
        prefix = audit.status_for(events)
        if not prefix.ok or len(events) != head_seq or prefix.head_hash != expected_head_hash:
            raise HTTPException(status_code=503, detail="audit_chain_invalid")
        selected = [item for item in events if item.seq > after_seq][:limit]
        next_cursor = None
        if after_seq + len(selected) < head_seq:
            next_cursor = _encode_cursor(
                _AuditCursor(after_seq + len(selected), head_seq, expected_head_hash),
                expected_token(),
            )
        return AuditEventPage(
            items=[
                AuditEventSummary(
                    seq=item.seq,
                    occurred_at_ms=item.occurred_at_ms,
                    event_type=item.event_type,
                    actor=item.actor,
                    subject_type=item.subject_type,
                    subject_id=item.subject_id,
                    decision=item.decision,
                    prev_hash=item.prev_hash,
                    event_hash=item.event_hash,
                )
                for item in selected
            ],
            next_cursor=next_cursor,
            integrity=AuditVerifyResponse(
                ok=True,
                event_count=head_seq,
                failed_seq=None,
                failure=None,
            ),
        )

    def project_stores() -> tuple[ProjectRootStore, ProjectScanStore]:
        configured = settings()
        database = default_database(configured)
        roots = ProjectRootStore(
            database,
            reserved_paths=(configured.data_dir, configured.config_dir),
        )
        return roots, ProjectScanStore(database)

    def _api_project_id(project_id: str) -> str:
        try:
            return validate_project_id(project_id)
        except ProjectScanError as exc:
            raise HTTPException(status_code=422, detail=exc.code) from None

    def _http_project_error(exc: ProjectScanError | WalkError) -> HTTPException:
        code = exc.code
        if code in {
            "project_unavailable",
            "snapshot_not_found",
            "profile_not_found",
            "snapshot_not_current",
            "profile_not_current",
        }:
            return HTTPException(status_code=404, detail=code)
        if code == "project_root_replaced":
            return HTTPException(status_code=409, detail=code)
        return HTTPException(status_code=422, detail=code)

    def _paginate(
        items: list[object],
        *,
        kind: str,
        project_id: str,
        limit: int,
        cursor: str | None,
        item_id: Callable[[object], str],
        item_created: Callable[[object], int],
    ) -> tuple[list[object], str | None]:
        start = 0
        if cursor is not None:
            try:
                decoded = _decode_project_cursor(cursor, expected_token())
            except (ValueError, UnicodeError, json.JSONDecodeError):
                raise HTTPException(status_code=422, detail="invalid_cursor") from None
            if decoded.project_id != project_id or decoded.kind != kind:
                raise HTTPException(status_code=422, detail="invalid_cursor")
            if not items:
                raise HTTPException(status_code=409, detail="stale_cursor")
            if (
                item_id(items[0]) != decoded.head_id
                or item_created(items[0]) != decoded.head_created_ms
            ):
                raise HTTPException(status_code=409, detail="stale_cursor")
            ids = [item_id(item) for item in items]
            if decoded.after_id not in ids:
                raise HTTPException(status_code=409, detail="stale_cursor")
            start = ids.index(decoded.after_id) + 1
        selected = items[start : start + limit]
        next_cursor = None
        if items and start + len(selected) < len(items):
            next_cursor = _encode_project_cursor(
                _ProjectCursor(
                    project_id=project_id,
                    kind=kind,
                    after_id=item_id(selected[-1]),
                    head_id=item_id(items[0]),
                    head_created_ms=item_created(items[0]),
                ),
                expected_token(),
            )
        return selected, next_cursor

    @app.get(
        "/api/v1/projects/{project_id}",
        response_model=ProjectSummaryResponse,
        dependencies=[Depends(authorize)],
        tags=["projects"],
    )
    def get_project(project_id: str) -> ProjectSummaryResponse:
        project_id = _api_project_id(project_id)
        roots, scans = project_stores()
        try:
            record = roots.get(project_id)
            if record is None:
                history = scans.list_snapshots(project_id, limit=1, actor="api_user")
                if not history:
                    raise HTTPException(status_code=404, detail="project_not_found")
                latest = history[0]
                return ProjectSummaryResponse(
                    project_id=project_id,
                    root_status="removed",
                    root_sha256=latest.root_sha256,
                    root_identity=latest.root_identity,
                    settings_version=None,
                    label_count=None,
                    exclusion_count=None,
                    current_scan_id=None,
                    current_profile_id=None,
                )
            configured_settings = scans.get_settings(project_id)
            current_scan_id: str | None = None
            current_profile_id: str | None = None
            try:
                current_scan_id = scans.get_current_snapshot(project_id, actor="api_user").scan_id
            except ProjectScanError:
                current_scan_id = None
            try:
                current_profile_id = scans.get_current_profile(
                    project_id, actor="api_user"
                ).profile_id
            except ProjectScanError:
                current_profile_id = None
            return ProjectSummaryResponse(
                project_id=project_id,
                root_status=root_status(record),
                root_sha256=hashlib.sha256(record.root_path.encode("utf-8")).hexdigest(),
                root_identity=record.root_identity,
                settings_version=configured_settings.version,
                label_count=len(configured_settings.labels),
                exclusion_count=len(configured_settings.exclusions),
                current_scan_id=current_scan_id,
                current_profile_id=current_profile_id,
            )
        except HTTPException:
            raise
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except ProjectScanError as exc:
            raise _http_project_error(exc) from None

    @app.get(
        "/api/v1/projects/{project_id}/scans",
        response_model=SnapshotPageResponse,
        dependencies=[Depends(authorize), Depends(_strict_project_query)],
        tags=["projects"],
    )
    def list_project_scans(
        project_id: str,
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
        include_evidence: bool = Query(default=False),
    ) -> SnapshotPageResponse:
        project_id = _api_project_id(project_id)
        _roots, scans = project_stores()
        try:
            items = list(scans.list_snapshots(project_id, limit=100, actor="api_user"))
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except ProjectScanError as exc:
            raise _http_project_error(exc) from None
        selected, next_cursor = _paginate(
            list(items),
            kind="scan",
            project_id=project_id,
            limit=limit,
            cursor=cursor,
            item_id=lambda item: item.scan_id,  # type: ignore[attr-defined]
            item_created=lambda item: item.created_at_ms,  # type: ignore[attr-defined]
        )
        return SnapshotPageResponse(
            items=[
                _snapshot_summary(item, include_evidence=include_evidence)  # type: ignore[arg-type]
                for item in selected
            ],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/projects/{project_id}/scans/current",
        response_model=SnapshotSummaryResponse,
        dependencies=[Depends(authorize), Depends(_strict_project_query)],
        tags=["projects"],
    )
    def get_current_project_scan(
        project_id: str,
        include_evidence: bool = Query(default=False),
    ) -> SnapshotSummaryResponse:
        project_id = _api_project_id(project_id)
        _roots, scans = project_stores()
        try:
            snapshot = scans.get_current_snapshot(project_id, actor="api_user")
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except ProjectScanError as exc:
            raise _http_project_error(exc) from None
        return _snapshot_summary(snapshot, include_evidence=include_evidence)

    @app.get(
        "/api/v1/projects/{project_id}/profiles",
        response_model=ProfilePageResponse,
        dependencies=[Depends(authorize), Depends(_strict_project_query)],
        tags=["projects"],
    )
    def list_project_profiles(
        project_id: str,
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
        include_evidence: bool = Query(default=False),
    ) -> ProfilePageResponse:
        project_id = _api_project_id(project_id)
        _roots, scans = project_stores()
        try:
            items = list(scans.list_profiles(project_id, limit=100, actor="api_user"))
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except ProjectScanError as exc:
            raise _http_project_error(exc) from None
        selected, next_cursor = _paginate(
            list(items),
            kind="profile",
            project_id=project_id,
            limit=limit,
            cursor=cursor,
            item_id=lambda item: item.profile_id,  # type: ignore[attr-defined]
            item_created=lambda item: item.created_at_ms,  # type: ignore[attr-defined]
        )
        return ProfilePageResponse(
            items=[
                _profile_summary(item, include_evidence=include_evidence)  # type: ignore[arg-type]
                for item in selected
            ],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/projects/{project_id}/profiles/current",
        response_model=ProfileSummaryResponse,
        dependencies=[Depends(authorize), Depends(_strict_project_query)],
        tags=["projects"],
    )
    def get_current_project_profile(
        project_id: str,
        include_evidence: bool = Query(default=False),
    ) -> ProfileSummaryResponse:
        project_id = _api_project_id(project_id)
        _roots, scans = project_stores()
        try:
            profile = scans.get_current_profile(project_id, actor="api_user")
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except ProjectScanError as exc:
            raise _http_project_error(exc) from None
        return _profile_summary(profile, include_evidence=include_evidence)

    @app.post(
        "/api/v1/projects/{project_id}/scans",
        response_model=ProjectScanResponse,
        dependencies=[Depends(authorize)],
        tags=["projects"],
    )
    def run_project_scan(project_id: str, payload: ProjectScanRequest) -> ProjectScanResponse:
        project_id = _api_project_id(project_id)
        roots, scans = project_stores()
        try:
            scan_config = WalkConfig(
                max_files=payload.max_files,
                max_depth=payload.max_depth,
                max_total_bytes=payload.max_bytes,
                exclude_patterns=tuple(payload.exclude),
            )
        except ValueError:
            raise HTTPException(status_code=422, detail="invalid_scan_config") from None
        try:
            if payload.incremental or payload.baseline_scan_id is not None:
                created = create_project_incremental_scan_snapshot(
                    roots,
                    scans,
                    project_id,
                    walk_config=scan_config,
                    baseline_scan_id=payload.baseline_scan_id,
                    actor="api_user",
                )
            else:
                created = create_project_scan_snapshot(
                    roots,
                    scans,
                    project_id,
                    walk_config=scan_config,
                    actor="api_user",
                )
        except AuditIntegrityError:
            raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
        except (ProjectScanError, WalkError) as exc:
            raise _http_project_error(exc) from None
        info = created.incremental
        summary = _snapshot_summary(created.snapshot, include_evidence=False)
        return ProjectScanResponse(
            **summary.model_dump(),
            mode=info.mode if info else "full",
            baseline_scan_id=info.baseline_scan_id if info else None,
            fallback_reason=info.fallback_reason if info else None,
            reused_manifests=info.reused_manifests if info else 0,
            reparsed_manifests=info.reparsed_manifests if info else 0,
        )

    def skill_stores() -> tuple[SkillPackageStore, SessionTaskStore]:
        database = default_database(settings())
        return SkillPackageStore(database), SessionTaskStore(database)

    def api_skill_id(value: str | None, pattern: str, code: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise HTTPException(status_code=422, detail=code)
        return value

    def paginate_skill(
        items: list[object],
        *,
        kind: str,
        scope: str,
        limit: int,
        cursor: str | None,
        item_id: Callable[[object], str],
        item_created: Callable[[object], int],
    ) -> tuple[list[object], str | None]:
        start = 0
        if cursor is not None:
            try:
                decoded = _decode_skill_cursor(cursor, expected_token())
            except (ValueError, UnicodeError, json.JSONDecodeError):
                raise HTTPException(status_code=422, detail="invalid_cursor") from None
            if decoded.kind != kind or decoded.scope != scope:
                raise HTTPException(status_code=422, detail="invalid_cursor")
            if not items:
                raise HTTPException(status_code=409, detail="stale_cursor")
            if (
                item_id(items[0]) != decoded.head_id
                or item_created(items[0]) != decoded.head_created_ms
            ):
                raise HTTPException(status_code=409, detail="stale_cursor")
            ids = [item_id(item) for item in items]
            if decoded.after_id not in ids:
                raise HTTPException(status_code=409, detail="stale_cursor")
            start = ids.index(decoded.after_id) + 1
        selected = items[start : start + limit]
        next_cursor = None
        if items and start + len(selected) < len(items):
            next_cursor = _encode_skill_cursor(
                _SkillCursor(
                    kind=kind,
                    scope=scope,
                    after_id=item_id(selected[-1]),
                    head_id=item_id(items[0]),
                    head_created_ms=item_created(items[0]),
                ),
                expected_token(),
            )
        return selected, next_cursor

    @app.get(
        "/api/v1/skills/builtins",
        response_model=list[SkillBuiltinSummary],
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def list_skill_builtins() -> list[SkillBuiltinSummary]:
        try:
            catalog = load_builtin_catalog()
        except BuiltinSkillError:
            raise HTTPException(status_code=503, detail="builtins_unavailable") from None
        return [
            SkillBuiltinSummary(
                skill_id=skill.skill_id,
                name=skill.name,
                version=skill.version,
                package_hash=skill.package_hash,
                report_hash=skill.report_hash,
                capability_count=len(skill.capabilities),
            )
            for skill in catalog
        ]

    @app.get(
        "/api/v1/skills/packages",
        response_model=SkillPackagePage,
        dependencies=[Depends(authorize), Depends(_strict_skill_query("limit", "cursor"))],
        tags=["skills"],
    )
    def list_skill_packages(
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
    ) -> SkillPackagePage:
        store, _sessions = skill_stores()
        try:
            items = list(store.list_packages(limit=100))
        except IncidentError as exc:
            raise HTTPException(status_code=422, detail=exc.code) from None
        selected, next_cursor = paginate_skill(
            list(items),
            kind="package",
            scope="all",
            limit=limit,
            cursor=cursor,
            item_id=lambda item: str(cast(SkillPackageRecord, item).package_id),
            item_created=lambda item: int(cast(SkillPackageRecord, item).created_at_ms),
        )
        return SkillPackagePage(
            items=[_skill_package_summary(cast(SkillPackageRecord, item)) for item in selected],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/skills/pointers",
        response_model=list[SkillPointerSummary],
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def list_skill_pointers() -> list[SkillPointerSummary]:
        store, _sessions = skill_stores()
        try:
            records = store.list_pointers(limit=100)
        except IncidentError as exc:
            raise HTTPException(status_code=422, detail=exc.code) from None
        return [_skill_pointer_summary(record) for record in records]

    @app.get(
        "/api/v1/skills/evaluations",
        response_model=SkillEvaluationPage,
        dependencies=[
            Depends(authorize),
            Depends(_strict_skill_query("package_id", "limit", "cursor")),
        ],
        tags=["skills"],
    )
    def list_skill_evaluations(
        package_id: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
    ) -> SkillEvaluationPage:
        package_id = api_skill_id(package_id, r"^pkg_[0-9a-f]{32}$", "invalid_package_id")
        store, _sessions = skill_stores()
        try:
            store.get_package(package_id)
        except IncidentError:
            raise HTTPException(status_code=404, detail="package_not_found") from None
        try:
            items = list(store.list_evaluations(package_id=package_id, limit=100))
        except IncidentError as exc:
            raise HTTPException(status_code=422, detail=exc.code) from None
        selected, next_cursor = paginate_skill(
            list(items),
            kind="evaluation",
            scope=f"package:{package_id}",
            limit=limit,
            cursor=cursor,
            item_id=lambda item: str(cast(EvaluationRecord, item).evaluation_id),
            item_created=lambda item: int(cast(EvaluationRecord, item).created_at_ms),
        )
        return SkillEvaluationPage(
            items=[_skill_evaluation_summary(cast(EvaluationRecord, item)) for item in selected],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/skills/invocations",
        response_model=SkillInvocationPage,
        dependencies=[
            Depends(authorize),
            Depends(_strict_skill_query("task_id", "limit", "cursor")),
        ],
        tags=["skills"],
    )
    def list_skill_invocations(
        task_id: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
    ) -> SkillInvocationPage:
        if task_id is not None:
            task_id = api_skill_id(task_id, r"^tsk_[0-9a-f]{32}$", "invalid_task_id")
        _store, sessions = skill_stores()
        try:
            items = list(sessions.list_invocations(task_id=task_id, limit=100))
        except RuntimeStateError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        selected, next_cursor = paginate_skill(
            list(items),
            kind="invocation",
            scope=f"task:{task_id}" if task_id is not None else "all",
            limit=limit,
            cursor=cursor,
            item_id=lambda item: str(cast(SkillInvocationRecord, item).invocation_id),
            item_created=lambda item: int(cast(SkillInvocationRecord, item).started_at_ms),
        )
        return SkillInvocationPage(
            items=[
                _skill_invocation_summary(cast(SkillInvocationRecord, item)) for item in selected
            ],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/skills/executions",
        response_model=SkillExecutionPage,
        dependencies=[Depends(authorize), Depends(_strict_skill_query("limit", "cursor"))],
        tags=["skills"],
    )
    def list_skill_executions_route(
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=512),
    ) -> SkillExecutionPage:
        store, _sessions = skill_stores()
        try:
            items = list(store.list_skill_executions(limit=100))
        except IncidentError as exc:
            raise HTTPException(status_code=422, detail=exc.code) from None
        selected, next_cursor = paginate_skill(
            list(items),
            kind="execution",
            scope="all",
            limit=limit,
            cursor=cursor,
            item_id=lambda item: str(cast(SkillExecutionRecord, item).invocation_id),
            item_created=lambda item: int(cast(SkillExecutionRecord, item).started_at_ms),
        )
        return SkillExecutionPage(
            items=[_skill_execution_summary(cast(SkillExecutionRecord, item)) for item in selected],
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/skills/packages/{package_id}",
        response_model=SkillPackageDetail,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def get_skill_package(package_id: str) -> SkillPackageDetail:
        package_id = api_skill_id(package_id, r"^pkg_[0-9a-f]{32}$", "invalid_package_id")
        store, _sessions = skill_stores()
        try:
            record = store.get_package(package_id)
        except (IncidentError, SkillPackageError):
            raise HTTPException(status_code=404, detail="package_not_found") from None
        return SkillPackageDetail(
            **_skill_package_summary(record).model_dump(),
            stages=[
                SkillStageSummary(stage=stage.stage, status=stage.status, code=stage.code)
                for stage in record.stages
            ],
        )

    def _skill_grant_summary(grant: GrantRecord) -> SkillGrantSummary:
        return SkillGrantSummary(
            grant_id=grant.grant_id,
            skill_name=grant.skill_name,
            version=grant.version,
            package_id=grant.package_id,
            package_hash=grant.package_hash,
            principal=grant.principal,
            capabilities=list(grant.capabilities),
            status=grant.status,
            expires_at_ms=grant.expires_at_ms,
        )

    def skill_policy_context() -> tuple[PolicyService, PolicyEngine]:
        policy_path = os.environ.get("EIS_POLICY_FILE")
        try:
            selected = load_policy(Path(policy_path)) if policy_path else load_default_policy()
        except (OSError, PolicyError, ValueError):
            raise HTTPException(status_code=503, detail="policy_unavailable") from None
        engine = PolicyEngine(selected)
        return (
            PolicyService(engine, SqlitePolicyDecisionSink(default_database(settings()))),
            engine,
        )

    def skill_policy_service() -> PolicyService:
        return skill_policy_context()[0]

    def skill_policy_allow(
        service: PolicyService,
        *,
        action: str,
        skill_name: str,
        version: str | None = None,
    ) -> None:
        resource_id = f"{skill_name}@{version}" if version else skill_name
        resources = [Resource("skill", identifier=resource_id)]
        for resource in resources:
            try:
                decision = service.evaluate(
                    PolicyRequest(
                        principal=Principal("user"),
                        action=Action(action),
                        resource=resource,
                        context=PolicyContext(source="cli"),
                    )
                )
            except PolicyInputError:
                raise HTTPException(status_code=422, detail="policy_invalid") from None
            except AuditIntegrityError:
                raise HTTPException(status_code=503, detail="audit_integrity_failure") from None
            if decision.effect == "allow":
                return
        raise HTTPException(status_code=409, detail="policy_denied")

    def skill_mutation_error(exc: Exception) -> HTTPException:
        if isinstance(exc, AuditIntegrityError):
            return HTTPException(status_code=503, detail="audit_integrity_failure")
        code = getattr(exc, "code", None) or str(exc)
        if code in {
            "invalid_identifier",
            "invalid_skill_name",
            "invalid_policy",
            "invalid_capability",
            "reserved_capability",
            "unsupported_capability",
            "duplicate_capability",
            "empty_capability_set",
            "too_many_capabilities",
            "invalid_expiry",
            "invalid_grant_request",
        }:
            return HTTPException(status_code=422, detail=code)
        if code in {"package_not_found", "skill_not_found", "grant_not_found"}:
            return HTTPException(status_code=404, detail=code)
        if code == "audit_integrity_failure":
            return HTTPException(status_code=503, detail=code)
        if code in {
            "activation_denied_executable",
            "activation_denied_invalid",
            "skill_not_active",
            "activation_write_failed",
            "grant_denied_invalid",
            "grant_conflict",
            "grant_write_failed",
            "activation_approval_required",
            "activation_approval_changed",
            "stored_approval_binding_invalid",
            "approval_policy_changed",
            "grant_denied_policy",
        }:
            return HTTPException(status_code=409, detail=code)
        return HTTPException(status_code=422, detail=code)

    @app.post(
        "/api/v1/skills/activate",
        response_model=SkillPointerSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_activate_skill(payload: SkillActivateRequest) -> SkillPointerSummary:
        if not re.fullmatch(r"(?:pkg_[0-9a-f]{32}|[0-9a-f]{64})", payload.identifier):
            raise HTTPException(status_code=422, detail="invalid_identifier")
        store, _sessions = skill_stores()
        try:
            package = resolve_package_record(store, payload.identifier)
        except (SkillPackageError, IncidentError) as exc:
            raise skill_mutation_error(exc) from None
        if package.trust_class == "quarantined-executable":
            raise HTTPException(status_code=409, detail="activation_denied_executable")
        if (
            package.trust_class != "quarantined-declarative"
            or package.status != "quarantined"
            or not package.name
            or not package.version
        ):
            raise HTTPException(status_code=409, detail="activation_denied_invalid")
        service = skill_policy_service()
        skill_policy_allow(
            service, action="skill.install", skill_name=package.name, version=package.version
        )
        try:
            pointer = activate_skill(store, payload.identifier, actor="user")
        except (SkillPackageError, IncidentError, AuditIntegrityError) as exc:
            raise skill_mutation_error(exc) from None
        return _skill_pointer_summary(pointer)

    def post_skill_lifecycle(
        skill_name: str, action: str, payload: SkillLifecycleRequest
    ) -> SkillPointerSummary:
        del payload
        if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,63}$", skill_name):
            raise HTTPException(status_code=422, detail="invalid_skill_name")
        store, _sessions = skill_stores()
        existing = store.get_pointer(skill_name)
        if existing is None:
            raise HTTPException(status_code=404, detail="skill_not_found")
        service = skill_policy_service()
        skill_policy_allow(
            service, action="skill.revoke", skill_name=skill_name, version=existing.version
        )
        try:
            pointer = (
                deactivate_skill(store, skill_name, actor="user")
                if action == "deactivate"
                else revoke_skill(store, skill_name, actor="user")
            )
        except (SkillPackageError, IncidentError, AuditIntegrityError) as exc:
            raise skill_mutation_error(exc) from None
        return _skill_pointer_summary(pointer)

    @app.post(
        "/api/v1/skills/{skill_name}/deactivate",
        response_model=SkillPointerSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_deactivate_skill(
        skill_name: str, payload: SkillLifecycleRequest = _EMPTY_SKILL_LIFECYCLE
    ) -> SkillPointerSummary:
        return post_skill_lifecycle(skill_name, "deactivate", payload)

    @app.post(
        "/api/v1/skills/{skill_name}/revoke",
        response_model=SkillPointerSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_revoke_skill(
        skill_name: str, payload: SkillLifecycleRequest = _EMPTY_SKILL_LIFECYCLE
    ) -> SkillPointerSummary:
        return post_skill_lifecycle(skill_name, "revoke", payload)

    @app.post(
        "/api/v1/skills/grant",
        response_model=SkillGrantSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_skill_grant(payload: SkillGrantRequest) -> SkillGrantSummary:
        if not re.fullmatch(r"(?:pkg_[0-9a-f]{32}|[0-9a-f]{64})", payload.identifier):
            raise HTTPException(status_code=422, detail="invalid_identifier")
        store, _sessions = skill_stores()
        policy, engine = skill_policy_context()
        try:
            grant = grant_skill_capabilities(
                store,
                policy,
                engine,
                payload.identifier,
                principal="user",
                approved=tuple(payload.capability),
                ttl_ms=payload.ttl_seconds * 1000,
                actor="user",
                grantor="user",
            )
        except (SkillPackageError, IncidentError, AuditIntegrityError) as exc:
            raise skill_mutation_error(exc) from None
        return _skill_grant_summary(grant)

    def revoke_user_grant(grant_id: str) -> SkillGrantSummary:
        store, _sessions = skill_stores()
        try:
            existing = store.get_grant(grant_id)
        except IncidentError as exc:
            raise skill_mutation_error(exc) from None
        if existing.principal != "user":
            raise HTTPException(status_code=404, detail="grant_not_found")
        policy, _engine = skill_policy_context()
        try:
            grant = revoke_skill_grant(store, policy, grant_id, actor="user", grantor="user")
        except (SkillPackageError, IncidentError, AuditIntegrityError) as exc:
            raise skill_mutation_error(exc) from None
        return _skill_grant_summary(grant)

    @app.post(
        "/api/v1/skills/revoke-grant",
        response_model=SkillGrantSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_revoke_skill_grant(payload: SkillRevokeGrantRequest) -> SkillGrantSummary:
        return revoke_user_grant(payload.grant_id)

    @app.post(
        "/api/v1/skills/revoke-grant/{grant_id}",
        response_model=SkillGrantSummary,
        dependencies=[Depends(authorize), Depends(_strict_skill_query())],
        tags=["skills"],
    )
    def post_revoke_skill_grant_by_id(
        grant_id: str, payload: SkillLifecycleRequest = _EMPTY_SKILL_LIFECYCLE
    ) -> SkillGrantSummary:
        del payload
        return revoke_user_grant(grant_id)

    register_dashboard_routes(
        app,
        database_for=lambda: default_database(load_settings(require_provider=False)),
        authorize=authorize,
        strict_query=_strict_skill_query,
        dist=Path(__file__).resolve().parent / "_resources" / "dashboard",
    )

    return app


app = create_app()
