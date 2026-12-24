# SPDX-License-Identifier: Apache-2.0

"""M10 authenticated dashboard API parity, SSE and privacy (ADR-103)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eis.api import create_app
from eis.config import load_settings
from eis.storage.db import default_database

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
PRIVATE = "DASHBOARD-PRIVATE-SENTINEL"


def _client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    return TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")


def _seed_verification(database: Path) -> str:
    run_id = "vrun_" + "f" * 32
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO verification_runs "
            "(id, project_id, scanner_id, scanner_sha256, profile_id, principal, "
            "policy_decision_id, policy_version, policy_hash, max_output_bytes, "
            "timeout_seconds, started_at) VALUES "
            "(?, 'demo', 'gitleaks', ?, 'gitleaks', 'agent:eis.primary', "
            "'dec', 'v1', ?, 1024, 60, 1000)",
            (run_id, "a" * 64, "b" * 64),
        )
        connection.execute(
            "INSERT INTO verification_run_outcomes "
            "(run_id, status, reason_code, coverage_json, output_sha256, output_bytes, "
            "finding_count, ended_at, duration_ms) VALUES "
            "(?, 'failed', 'findings_present', ?, ?, 12, 1, 1001, 1)",
            (
                run_id,
                json.dumps(
                    {
                        "limitations": ["partial_coverage"],
                        "scanned_files": 2,
                        "skipped_files": 0,
                        "truncated": False,
                    }
                ),
                "c" * 64,
            ),
        )
        connection.execute(
            "INSERT INTO verification_findings "
            "(run_id, fingerprint, scanner, rule_id, severity, category, file_path, "
            "line, title, evidence_ref) VALUES "
            "(?, ?, 'gitleaks', 'safe.rule', 'high', 'secret', 'src/a.py', 1, 'safe title', 'ref')",
            (run_id, "d" * 64),
        )
    return run_id


def test_dashboard_api_parity_and_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(tmp_path, monkeypatch)
    database = default_database(load_settings(require_provider=False))
    database.migrate()
    run_id = _seed_verification(database.path)

    assert client.get("/api/v1/verifications").status_code == 401
    assert client.get("/api/v1/events").status_code == 401

    runs = client.get("/api/v1/verifications?project_id=demo&limit=10", headers=AUTH)
    assert runs.status_code == 200 and runs.json()["runs"][0]["run_id"] == run_id
    assert client.get("/api/v1/verifications?project_id=../bad", headers=AUTH).status_code == 400
    assert client.get("/api/v1/verifications?limit=999", headers=AUTH).status_code == 400

    one = client.get(f"/api/v1/verifications/{run_id}", headers=AUTH)
    assert one.status_code == 200 and one.json()["status"] == "failed"
    assert client.get("/api/v1/verifications/vrun_missing", headers=AUTH).status_code == 404

    findings = client.get(f"/api/v1/findings?run_id={run_id}", headers=AUTH)
    assert findings.status_code == 200 and findings.json()["findings"][0]["severity"] == "high"

    security = client.get("/api/v1/reports/security?project_id=demo&commit=abc1234", headers=AUTH)
    assert security.status_code == 200
    body = security.json()
    assert body["assessed_commit"] == "abc1234" and body["severity_counts"]["high"] == 1
    assert body["untested"] and "partial_coverage" in body["limitations"]
    readiness = client.get("/api/v1/reports/readiness?project_id=demo", headers=AUTH)
    assert readiness.status_code == 200 and readiness.json()["report"] == "readiness"

    preview = client.get("/api/v1/exports/preview?project_id=demo", headers=AUTH)
    assert preview.status_code == 200
    assert preview.json()["export_performed"] is False
    assert preview.json()["c2_consent_required"] is True

    timeline = client.get("/api/v1/timeline?limit=20", headers=AUTH)
    assert timeline.status_code == 200 and timeline.json()["items"]
    assert all("payload" not in item for item in timeline.json()["items"])

    sse = client.get("/api/v1/events?limit=5", headers=AUTH)
    assert sse.status_code == 200 and "text/event-stream" in sse.headers["content-type"]
    assert "event: done" in sse.text
    assert PRIVATE not in sse.text


def test_dashboard_api_contract_and_openapi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    spec = client.get("/api/v1/openapi.json")
    assert spec.status_code == 200
    paths = set(spec.json()["paths"])
    assert {
        "/api/v1/verifications",
        "/api/v1/verifications/{run_id}",
        "/api/v1/findings",
        "/api/v1/reports/security",
        "/api/v1/reports/readiness",
        "/api/v1/exports/preview",
        "/api/v1/timeline",
        "/api/v1/events",
    } <= paths
    assert hashlib.sha256(json.dumps(spec.json(), sort_keys=True).encode()).hexdigest()

    static = client.get("/dashboard")
    assert static.status_code == 200
    assert "Content-Security-Policy" in static.headers
    assert "default-src 'self'" in static.headers["Content-Security-Policy"]
    assert "EIS Dashboard" in static.text
    assert client.get("/dashboard/../api.py").status_code in {400, 404}
    asset = static.text.split('src="')[1].split('"')[0]
    built = client.get("/dashboard/" + asset.removeprefix("/dashboard/"))
    assert built.status_code == 200 and "javascript" in built.headers["content-type"]
