# SPDX-License-Identifier: Apache-2.0

"""Durable specialist review role decisions (ADR-082).

One append-only row per selected role and review: whether the role completed,
failed or was skipped, with a content-free reason. No statements, prompts or
model output are stored here; the timeline joins these decisions with the
existing delegation, synthesis and task-link records.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

ReviewRoleStatus = Literal["completed", "failed", "skipped"]


@dataclass(frozen=True)
class ReviewRoleDecision:
    role_name: str
    status: ReviewRoleStatus
    reason_code: str | None = None


@dataclass(frozen=True)
class ReviewRoleRecord:
    review_id: str
    task_id: str
    role_name: str
    status: ReviewRoleStatus
    reason_code: str | None
    created_at_ms: int


class ReviewRecordStore(Protocol):
    def record_review(
        self,
        task_id: str,
        review_id: str,
        decisions: tuple[ReviewRoleDecision, ...],
        *,
        actor: str = "user",
    ) -> tuple[ReviewRoleRecord, ...]: ...

    def list_reviews(self, task_id: str, *, limit: int = 100) -> tuple[ReviewRoleRecord, ...]: ...
