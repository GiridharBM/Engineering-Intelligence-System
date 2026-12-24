# SPDX-License-Identifier: Apache-2.0

"""M10 authenticated metadata-only dashboard routes (ADR-103)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, StreamingResponse

from eis.core.dashboard import activity_timeline, audit_stream_events, sse_frame
from eis.core.verification_reports import (
    AcceptedRiskStore,
    ReportError,
    build_report,
    export_preview,
)
from eis.storage.verification import SqliteVerificationStore

_PROJECT_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


def register_dashboard_routes(
    app: FastAPI,
    *,
    database_for: Callable[[], Any],
    authorize: Callable[..., None],
    strict_query: Callable[..., Callable[[Any], None]],
    dist: Path | None = None,
) -> None:
    def _limit(value: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 100:
            raise HTTPException(status_code=400, detail="invalid_limit")
        return value

    def _project(project_id: str) -> str:
        if not _PROJECT_RE.fullmatch(project_id):
            raise HTTPException(status_code=400, detail="invalid_project")
        return project_id

    @app.get(
        "/api/v1/verifications",
        dependencies=[Depends(authorize), Depends(strict_query("project_id", "limit"))],
        tags=["verifications"],
    )
    def get_verifications(
        project_id: str | None = None,
        limit: int = 50,
        authorization: str | None = Header(default=None),
    ) -> dict[str, object]:
        del authorization
        if project_id is not None:
            _project(project_id)
        _limit(limit)
        runs = SqliteVerificationStore(database_for()).list_runs(project_id=project_id, limit=limit)
        return {
            "runs": [
                {
                    "run_id": run.run_id,
                    "project_id": run.project_id,
                    "scanner_id": run.scanner_id,
                    "profile_id": run.profile_id,
                    "status": run.status,
                    "reason_code": run.reason_code,
                    "output_sha256": run.output_sha256,
                    "started_at_ms": run.started_at_ms,
                    "limitations": list(run.coverage.limitations) if run.coverage else [],
                }
                for run in runs
            ]
        }

    @app.get(
        "/api/v1/verifications/{run_id}",
        dependencies=[Depends(authorize), Depends(strict_query())],
        tags=["verifications"],
    )
    def get_verification(run_id: str) -> dict[str, object]:
        store = SqliteVerificationStore(database_for())
        try:
            run = store.get_run(run_id)
            tests = store.get_test_results(run_id)
        except ValueError:
            raise HTTPException(status_code=404, detail="run_not_found") from None
        return {
            "run_id": run.run_id,
            "project_id": run.project_id,
            "scanner_id": run.scanner_id,
            "status": run.status,
            "reason_code": run.reason_code,
            "output_sha256": run.output_sha256,
            "limitations": list(run.coverage.limitations) if run.coverage else [],
            "test_results": None
            if tests is None
            else {
                "total": tests.total,
                "passed": tests.passed,
                "failed": tests.failed,
                "errors": tests.errors,
                "skipped": tests.skipped,
                "duration_ms": tests.duration_ms,
            },
        }

    @app.get(
        "/api/v1/findings",
        dependencies=[Depends(authorize), Depends(strict_query("run_id", "limit"))],
        tags=["verifications"],
    )
    def get_findings(run_id: str, limit: int = 50) -> dict[str, object]:
        _limit(limit)
        try:
            findings = SqliteVerificationStore(database_for()).list_findings(run_id, limit=limit)
        except ValueError:
            raise HTTPException(status_code=404, detail="run_not_found") from None
        return {
            "findings": [
                {
                    "fingerprint": finding.fingerprint,
                    "scanner": finding.scanner,
                    "rule_id": finding.rule_id,
                    "severity": finding.severity,
                    "category": finding.category,
                    "file_path": finding.file_path,
                    "line": finding.line,
                    "title": finding.title,
                    "evidence_ref": finding.evidence_ref,
                }
                for finding in findings
            ]
        }

    def _dashboard_report(kind: str, project_id: str, commit: str | None) -> dict[str, object]:
        _project(project_id)
        database = database_for()
        try:
            built = build_report(
                SqliteVerificationStore(database),
                AcceptedRiskStore(database),
                project_id,
                assessed_commit=commit,
                include_findings=kind == "security",
            )
        except (ReportError, ValueError):
            raise HTTPException(status_code=400, detail="invalid_project") from None
        return {
            "project_id": built.project_id,
            "report": kind,
            "assessed_commit": built.assessed_commit,
            "commit_disclosed": built.commit_disclosed,
            "items": [
                {"key": item.key, "state": item.state, "run_id": item.run_id}
                for item in built.items
            ],
            "coverage": list(built.coverage),
            "untested": list(built.untested),
            "limitations": list(built.limitations),
            "accepted_risk_count": built.accepted_risk_count,
            "severity_counts": dict(built.severity_counts),
            "finding_total": built.finding_total,
        }

    @app.get(
        "/api/v1/reports/security",
        dependencies=[Depends(authorize), Depends(strict_query("project_id", "commit"))],
        tags=["reports"],
    )
    def get_security_report(project_id: str, commit: str | None = None) -> dict[str, object]:
        return _dashboard_report("security", project_id, commit)

    @app.get(
        "/api/v1/reports/readiness",
        dependencies=[Depends(authorize), Depends(strict_query("project_id", "commit"))],
        tags=["reports"],
    )
    def get_readiness_report(project_id: str, commit: str | None = None) -> dict[str, object]:
        return _dashboard_report("readiness", project_id, commit)

    @app.get(
        "/api/v1/exports/preview",
        dependencies=[Depends(authorize), Depends(strict_query("project_id", "commit"))],
        tags=["reports"],
    )
    def get_export_preview(project_id: str, commit: str | None = None) -> dict[str, object]:
        _project(project_id)
        database = database_for()
        built = build_report(
            SqliteVerificationStore(database),
            AcceptedRiskStore(database),
            project_id,
            assessed_commit=commit,
            include_findings=True,
        )
        return export_preview(built)

    @app.get(
        "/api/v1/timeline",
        dependencies=[Depends(authorize), Depends(strict_query("limit"))],
        tags=["dashboard"],
    )
    def get_activity_timeline(limit: int = 50) -> dict[str, object]:
        return activity_timeline(database_for(), limit=_limit(limit))

    @app.get(
        "/api/v1/events",
        dependencies=[Depends(authorize), Depends(strict_query("limit"))],
        tags=["dashboard"],
    )
    def get_event_stream(limit: int = 50) -> StreamingResponse:
        _limit(limit)
        database = database_for()

        def stream() -> Iterator[str]:
            for event in audit_stream_events(database, limit=limit):
                yield sse_frame(event, event="audit")
            yield sse_frame({"status": "complete"}, event="done")

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    if dist is not None:
        csp = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "referrer-policy no-referrer"
        )

        @app.get("/dashboard", include_in_schema=False)
        def dashboard_index() -> FileResponse:
            index = dist / "index.html"
            if not index.is_file():
                raise HTTPException(status_code=503, detail="dashboard_not_built")
            return FileResponse(index, headers={"Content-Security-Policy": csp})

        @app.get("/dashboard/{asset_path:path}", include_in_schema=False)
        def dashboard_asset(asset_path: str) -> FileResponse:
            if not asset_path:
                return dashboard_index()
            if ".." in asset_path.split("/") or asset_path.startswith("/") or "\x00" in asset_path:
                raise HTTPException(status_code=400, detail="invalid_asset")
            target = (dist / asset_path).resolve()
            if not target.is_relative_to(dist.resolve()) or not target.is_file():
                raise HTTPException(status_code=404, detail="asset_not_found")
            return FileResponse(target, headers={"Content-Security-Policy": csp})
