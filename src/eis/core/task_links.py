# SPDX-License-Identifier: Apache-2.0

"""Durable links from a task to its specialist delegation and synthesis records (ADR-081).

Links are append-only, validated against the referenced record's own parent
task binding, and written atomically with a content-free audit event. They
carry no prompts or model output and survive restart without any provider call.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

TaskLinkKind = Literal["delegation", "synthesis"]
TASK_LINK_KINDS = frozenset({"delegation", "synthesis"})


@dataclass(frozen=True)
class TaskLink:
    task_id: str
    kind: TaskLinkKind
    record_id: str
    created_at_ms: int


class TaskLinkStore(Protocol):
    def record_link(
        self, task_id: str, kind: str, record_id: str, *, actor: str = "user"
    ) -> TaskLink: ...

    def list_links(self, task_id: str, *, limit: int = 100) -> tuple[TaskLink, ...]: ...
