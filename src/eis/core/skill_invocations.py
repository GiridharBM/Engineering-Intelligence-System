# SPDX-License-Identifier: Apache-2.0

"""Content-free, append-only records for declarative skill invocations.

An invocation binds one task to one pinned built-in skill package. The start
record is written before any model work and a matching terminal record is
appended once the bounded run ends. Neither record stores prompts, model
responses, skill instructions, tool results or credentials: only identifiers,
hashes, byte counts, timestamps and allowlisted status/reason codes.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Literal

InvocationStatus = Literal[
    "running",
    "completed",
    "failed",
    "interrupted",
    "cancelled",
]
TerminalStatus = Literal["completed", "failed", "interrupted", "cancelled"]

TERMINAL_STATUSES: frozenset[str] = frozenset({"completed", "failed", "interrupted", "cancelled"})
COMPLETED_REASONS: frozenset[str] = frozenset(
    {"human_review_required", "approval_required", "completed"}
)
INTERRUPTED_REASON = "interrupted"
CANCELLED_REASON = "cancelled"

_INVOCATION_ID_RE = re.compile(r"^siv_[0-9a-f]{32}$")
_TASK_ID_RE = re.compile(r"^tsk_[0-9a-f]{32}$")
_SESSION_ID_RE = re.compile(r"^ses_[0-9a-f]{32}$")
_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,127}$")
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class SkillInvocationError(RuntimeError):
    """Content-free invalid invocation record or state transition."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class SkillInvocationStart:
    skill_id: str
    skill_name: str
    version: str
    package_hash: str
    effective_capability_hash: str
    input_sha256: str
    input_bytes: int


@dataclass(frozen=True)
class SkillInvocationFinish:
    status: TerminalStatus
    reason_code: str
    output_sha256: str | None = None
    output_bytes: int = 0


@dataclass(frozen=True)
class SkillInvocationRecord:
    invocation_id: str
    task_id: str
    session_id: str
    skill_id: str
    skill_name: str
    version: str
    package_hash: str
    effective_capability_hash: str
    input_sha256: str
    input_bytes: int
    started_at_ms: int
    status: InvocationStatus
    reason_code: str | None
    ended_at_ms: int | None
    output_sha256: str | None
    output_bytes: int


def effective_capability_hash(capabilities: tuple[str, ...] = ()) -> str:
    """Hash the sorted effective capability set attached to an invocation."""
    payload = json.dumps(
        {"capabilities": sorted(set(capabilities))},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def safe_failed_reason(reason: str) -> str:
    """Return a bounded content-free failed-run reason code."""
    if (
        isinstance(reason, str)
        and _REASON_RE.fullmatch(reason)
        and reason not in COMPLETED_REASONS
        and reason not in {INTERRUPTED_REASON, CANCELLED_REASON}
    ):
        return reason
    return "runtime_error"


def validate_invocation_start(draft: SkillInvocationStart) -> None:
    if not _SKILL_ID_RE.fullmatch(draft.skill_id):
        raise SkillInvocationError("invalid_skill_invocation")
    if not _SKILL_NAME_RE.fullmatch(draft.skill_name):
        raise SkillInvocationError("invalid_skill_invocation")
    if not _VERSION_RE.fullmatch(draft.version):
        raise SkillInvocationError("invalid_skill_invocation")
    for value in (
        draft.package_hash,
        draft.effective_capability_hash,
        draft.input_sha256,
    ):
        if not _HASH_RE.fullmatch(value):
            raise SkillInvocationError("invalid_skill_invocation")
    if (
        isinstance(draft.input_bytes, bool)
        or not isinstance(draft.input_bytes, int)
        or draft.input_bytes < 0
    ):
        raise SkillInvocationError("invalid_skill_invocation")


def validate_invocation_finish(draft: SkillInvocationFinish) -> None:
    if draft.status not in TERMINAL_STATUSES:
        raise SkillInvocationError("invalid_skill_invocation")
    if not _REASON_RE.fullmatch(draft.reason_code):
        raise SkillInvocationError("invalid_skill_invocation")
    if draft.status == "completed":
        if draft.reason_code not in COMPLETED_REASONS:
            raise SkillInvocationError("invalid_skill_invocation")
    elif draft.status == "interrupted":
        if draft.reason_code != INTERRUPTED_REASON:
            raise SkillInvocationError("invalid_skill_invocation")
    elif draft.status == "cancelled":
        if draft.reason_code != CANCELLED_REASON:
            raise SkillInvocationError("invalid_skill_invocation")
    elif draft.reason_code in COMPLETED_REASONS or draft.reason_code in {
        INTERRUPTED_REASON,
        CANCELLED_REASON,
    }:
        raise SkillInvocationError("invalid_skill_invocation")
    if draft.output_sha256 is not None and not _HASH_RE.fullmatch(draft.output_sha256):
        raise SkillInvocationError("invalid_skill_invocation")
    if (
        isinstance(draft.output_bytes, bool)
        or not isinstance(draft.output_bytes, int)
        or draft.output_bytes < 0
    ):
        raise SkillInvocationError("invalid_skill_invocation")
    if (draft.output_sha256 is None) != (draft.output_bytes == 0):
        raise SkillInvocationError("invalid_skill_invocation")


def validate_invocation_ids(*, invocation_id: str, task_id: str, session_id: str) -> None:
    if not _INVOCATION_ID_RE.fullmatch(invocation_id):
        raise SkillInvocationError("invalid_skill_invocation")
    if not _TASK_ID_RE.fullmatch(task_id) or not _SESSION_ID_RE.fullmatch(session_id):
        raise SkillInvocationError("invalid_skill_invocation")
