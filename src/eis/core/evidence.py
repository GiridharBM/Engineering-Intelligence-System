# SPDX-License-Identifier: Apache-2.0

"""Authorized local evidence resolution for synthesis (ADR-080).

An evidence reference is an opaque bounded ID, never a path or URL. This
resolver verifies that the referenced row exists in a known local evidence
table and that it is authorized for the parent task: the same session for
tasks, the same project (or unscoped local evidence) for execution and
incident records, the parent task for approvals and specialist/synthesis
records, and the global local registry for packages and grants. Anything else
is unknown, and unknown references cannot support facts.
"""

from __future__ import annotations

from collections.abc import Callable

from eis.core.specialists import SpecialistError, validate_evidence_ref
from eis.storage.db import SqliteDatabase


class LocalEvidenceResolver:
    """Verify opaque evidence references against authorized local rows."""

    def __init__(
        self,
        database: SqliteDatabase,
        *,
        session_id: str,
        project_id: str | None,
        parent_task_id: str,
    ) -> None:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("invalid_session")
        if project_id is not None and not isinstance(project_id, str):
            raise ValueError("invalid_project")
        if not isinstance(parent_task_id, str) or not parent_task_id:
            raise ValueError("invalid_task")
        self._database = database
        self._session_id = session_id
        self._project_id = project_id
        self._parent_task_id = parent_task_id

    def is_known(self, reference: str) -> bool:
        try:
            validate_evidence_ref(reference)
        except SpecialistError:
            return False
        prefix = reference.split("_", 1)[0]
        query = self._query(prefix, reference)
        if query is None:
            return False
        statement, parameters = query
        with self._database.session() as connection:
            return connection.execute(statement, parameters).fetchone() is not None

    def _query(self, prefix: str, identifier: str) -> tuple[str, tuple[object, ...]] | None:
        if prefix == "tsk":
            return (
                "SELECT 1 FROM tasks WHERE id = ? AND session_id = ?",
                (identifier, self._session_id),
            )
        if prefix == "run":
            return (
                "SELECT 1 FROM skill_execution_events WHERE invocation_id = ? "
                "AND (project_id IS NULL OR project_id = ?)",
                (identifier, self._project_id),
            )
        if prefix == "inc":
            return (
                "SELECT 1 FROM incidents WHERE id = ? AND (project_id IS NULL OR project_id = ?)",
                (identifier, self._project_id),
            )
        if prefix == "pkg":
            return ("SELECT 1 FROM skill_packages WHERE id = ?", (identifier,))
        if prefix == "grt":
            return ("SELECT 1 FROM skill_grants WHERE id = ?", (identifier,))
        if prefix == "apr":
            return (
                "SELECT 1 FROM approvals WHERE id = ? AND task_id = ?",
                (identifier, self._parent_task_id),
            )
        if prefix == "dlg":
            return (
                "SELECT 1 FROM specialist_delegation_events "
                "WHERE delegation_id = ? AND parent_task_id = ? AND phase = 'started'",
                (identifier, self._parent_task_id),
            )
        if prefix == "syn":
            return (
                "SELECT 1 FROM synthesis_events "
                "WHERE synthesis_id = ? AND parent_task_id = ? AND phase = 'started'",
                (identifier, self._parent_task_id),
            )
        return None


def local_evidence_factory(database: SqliteDatabase) -> Callable[..., LocalEvidenceResolver]:
    """Build a per-task resolver factory for the runtime."""

    def build(
        *, session_id: str, project_id: str | None, parent_task_id: str
    ) -> LocalEvidenceResolver:
        return LocalEvidenceResolver(
            database,
            session_id=session_id,
            project_id=project_id,
            parent_task_id=parent_task_id,
        )

    return build
