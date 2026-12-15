# SPDX-License-Identifier: Apache-2.0

"""M2 project HTTP API: bearer auth, safe summaries, cursors, explicit scans."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from eis.api import create_app
from eis.config import load_settings
from eis.core.project_scans import (
    create_project_scan_snapshot,
    derive_project_profile,
)
from eis.core.repo_walker import WalkConfig
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SENTINEL = "sentinel-secret-value"
ROOT_ID = "demo"


def _write(root: object, relative: str, content: str) -> None:
    path = root / relative  # type: ignore[operator]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _setup(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> tuple[TestClient, ProjectRootStore, ProjectScanStore, SqliteDatabase, object]:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))  # type: ignore[operator]
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))  # type: ignore[operator]
    root = tmp_path / "project"  # type: ignore[operator]
    root.mkdir(parents=True, exist_ok=True)
    _write(root, "app.py", SENTINEL + "\n")
    _write(
        root,
        "package.json",
        '{"name":"demo","version":"1.0.0","dependencies":{"' + SENTINEL + '":"1.0.0"}}',
    )
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(
        database,
        reserved_paths=(settings.data_dir, settings.config_dir),
    )
    roots.register(ROOT_ID, root, actor="test")
    scans = ProjectScanStore(database)
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    return client, roots, scans, database, root


def _count(database: SqliteDatabase, table: str) -> int:
    with database.connect() as connection:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def test_project_routes_require_bearer_auth(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _roots, _scans, _database, _root = _setup(tmp_path, monkeypatch)
    for method, path in (
        ("GET", f"/api/v1/projects/{ROOT_ID}"),
        ("GET", f"/api/v1/projects/{ROOT_ID}/scans"),
        ("GET", f"/api/v1/projects/{ROOT_ID}/scans/current"),
        ("GET", f"/api/v1/projects/{ROOT_ID}/profiles"),
        ("GET", f"/api/v1/projects/{ROOT_ID}/profiles/current"),
        ("POST", f"/api/v1/projects/{ROOT_ID}/scans"),
    ):
        denied = client.request(method, path, json={} if method == "POST" else None)
        assert denied.status_code == 401, path
        wrong = client.request(
            method,
            path,
            json={} if method == "POST" else None,
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert wrong.status_code == 401, path


def test_openapi_project_contract_is_strict() -> None:
    schema = create_app(token_provider=lambda: TOKEN).openapi()
    for path in (
        "/api/v1/projects/{project_id}",
        "/api/v1/projects/{project_id}/scans",
        "/api/v1/projects/{project_id}/scans/current",
        "/api/v1/projects/{project_id}/profiles",
        "/api/v1/projects/{project_id}/profiles/current",
    ):
        assert path in schema["paths"]
    request_schema = schema["components"]["schemas"]["ProjectScanRequest"]
    assert request_schema["additionalProperties"] is False
    assert "root_path" not in request_schema["properties"]


def test_project_summary_and_safe_scan_profile_summaries(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, roots, scans, _database, root = _setup(tmp_path, monkeypatch)
    snapshot = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    profile = derive_project_profile(scans, ROOT_ID, actor="test")

    summary = client.get(f"/api/v1/projects/{ROOT_ID}", headers=AUTH)
    assert summary.status_code == 200, summary.text
    body = summary.json()
    assert body["project_id"] == ROOT_ID
    assert body["root_status"] == "available"
    assert len(body["root_sha256"]) == 64
    assert body["current_scan_id"] == snapshot.scan_id
    assert body["current_profile_id"] == profile.profile_id
    assert body["label_count"] == 0
    assert SENTINEL not in summary.text
    assert str(root) not in summary.text

    scans_page = client.get(f"/api/v1/projects/{ROOT_ID}/scans", headers=AUTH)
    assert scans_page.status_code == 200
    items = scans_page.json()["items"]
    assert [item["scan_id"] for item in items] == [snapshot.scan_id]
    assert items[0]["evidence_paths"] == []
    assert "app.py" not in scans_page.text
    assert SENTINEL not in scans_page.text

    evidence = client.get(f"/api/v1/projects/{ROOT_ID}/scans?include_evidence=true", headers=AUTH)
    assert evidence.status_code == 200
    assert "app.py" in evidence.json()["items"][0]["evidence_paths"]
    assert SENTINEL not in evidence.text
    assert str(root) not in evidence.text

    profiles_page = client.get(f"/api/v1/projects/{ROOT_ID}/profiles", headers=AUTH)
    profile_items = profiles_page.json()["items"]
    assert profile_items[0]["profile_id"] == profile.profile_id
    assert profile_items[0]["dependency_count"] == 1
    assert profile_items[0]["evidence_paths"] == []
    assert SENTINEL not in profiles_page.text

    current_profile = client.get(f"/api/v1/projects/{ROOT_ID}/profiles/current", headers=AUTH)
    assert current_profile.json()["profile_id"] == profile.profile_id
    current_scan = client.get(f"/api/v1/projects/{ROOT_ID}/scans/current", headers=AUTH)
    assert current_scan.json()["scan_id"] == snapshot.scan_id


def test_missing_and_malformed_project_and_query_validation(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _roots, _scans, _database, _root = _setup(tmp_path, monkeypatch)

    missing = client.get("/api/v1/projects/missing", headers=AUTH)
    assert missing.status_code == 404

    malformed = client.get("/api/v1/projects/bad%20id/scans", headers=AUTH)
    assert malformed.status_code == 422

    for query in ("limit=0", "limit=101", "limit=abc", "foo=1", "limit=1&limit=2"):
        response = client.get(f"/api/v1/projects/{ROOT_ID}/scans?{query}", headers=AUTH)
        assert response.status_code == 422, query

    bad_cursor = client.get(f"/api/v1/projects/{ROOT_ID}/scans?cursor=not-a-cursor", headers=AUTH)
    assert bad_cursor.status_code == 422
    assert bad_cursor.json()["detail"] == "invalid_cursor"


def test_scan_pagination_stale_and_cross_project_cursors(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, roots, scans, _database, root = _setup(tmp_path, monkeypatch)
    other_root = tmp_path / "other"  # type: ignore[operator]
    other_root.mkdir()
    _write(other_root, "other.py", "other = 1\n")
    roots.register("other", other_root, actor="test")
    ids = [
        create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot.scan_id
        for _ in range(3)
    ]

    first = client.get(f"/api/v1/projects/{ROOT_ID}/scans?limit=2", headers=AUTH)
    assert first.status_code == 200
    page1 = first.json()
    assert [item["scan_id"] for item in page1["items"]] == [ids[2], ids[1]]
    cursor = page1["next_cursor"]
    assert cursor

    second = client.get(f"/api/v1/projects/{ROOT_ID}/scans?limit=2&cursor={cursor}", headers=AUTH)
    assert second.status_code == 200
    assert [item["scan_id"] for item in second.json()["items"]] == [ids[0]]
    assert second.json()["next_cursor"] is None

    cross_project = client.get(
        f"/api/v1/projects/other/scans?limit=2&cursor={cursor}", headers=AUTH
    )
    assert cross_project.status_code == 422

    cross_kind = client.get(
        f"/api/v1/projects/{ROOT_ID}/profiles?limit=2&cursor={cursor}", headers=AUTH
    )
    assert cross_kind.status_code == 422

    tampered = cursor[:-2] + ("aa" if not cursor.endswith("aa") else "bb")
    forged = client.get(f"/api/v1/projects/{ROOT_ID}/scans?limit=2&cursor={tampered}", headers=AUTH)
    assert forged.status_code == 422

    posted = client.post(f"/api/v1/projects/{ROOT_ID}/scans", json={}, headers=AUTH)
    assert posted.status_code == 200
    stale = client.get(f"/api/v1/projects/{ROOT_ID}/scans?limit=2&cursor={cursor}", headers=AUTH)
    assert stale.status_code == 409
    assert stale.json()["detail"] == "stale_cursor"


def test_explicit_scan_full_incremental_and_fallback(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _roots, scans, _database, _root = _setup(tmp_path, monkeypatch)

    unknown_field = client.post(
        f"/api/v1/projects/{ROOT_ID}/scans",
        json={"root_path": "/tmp/elsewhere"},
        headers=AUTH,
    )
    assert unknown_field.status_code == 422

    invalid_limit = client.post(
        f"/api/v1/projects/{ROOT_ID}/scans", json={"max_files": 0}, headers=AUTH
    )
    assert invalid_limit.status_code == 422

    full = client.post(f"/api/v1/projects/{ROOT_ID}/scans", json={}, headers=AUTH)
    assert full.status_code == 200, full.text
    assert full.json()["mode"] == "full"
    assert full.json()["evidence_paths"] == []
    assert SENTINEL not in full.text

    incremental = client.post(
        f"/api/v1/projects/{ROOT_ID}/scans", json={"incremental": True}, headers=AUTH
    )
    assert incremental.status_code == 200
    body = incremental.json()
    assert body["mode"] == "incremental"
    assert body["baseline_scan_id"] == full.json()["scan_id"]
    assert body["reused_manifests"] >= 1

    fallback = client.post(
        f"/api/v1/projects/{ROOT_ID}/scans",
        json={"incremental": True, "baseline_scan_id": f"scan_{'0' * 32}"},
        headers=AUTH,
    )
    assert fallback.status_code == 200
    assert fallback.json()["mode"] == "full_fallback"
    assert fallback.json()["fallback_reason"] == "baseline_unavailable"

    excluded = client.post(
        f"/api/v1/projects/{ROOT_ID}/scans", json={"exclude": ["*.py"]}, headers=AUTH
    )
    assert excluded.status_code == 200
    assert excluded.json()["file_count"] < body["file_count"]

    listed = client.get(f"/api/v1/projects/{ROOT_ID}/scans?limit=100", headers=AUTH)
    assert len(listed.json()["items"]) == 4
    assert scans.get_current_snapshot(ROOT_ID).scan_id == excluded.json()["scan_id"]


def test_partial_snapshot_and_stale_profile_reporting(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, roots, scans, _database, _root = _setup(tmp_path, monkeypatch)
    created = create_project_scan_snapshot(
        roots, scans, ROOT_ID, walk_config=WalkConfig(max_files=1), actor="test"
    ).snapshot
    assert created.truncated is True
    profile = derive_project_profile(scans, ROOT_ID, actor="test")
    assert profile.completeness == "partial"

    page = client.get(f"/api/v1/projects/{ROOT_ID}/profiles/current", headers=AUTH)
    assert page.json()["completeness"] == "partial"
    assert page.json()["confidence"] == "low"

    scan_page = client.get(f"/api/v1/projects/{ROOT_ID}/scans/current", headers=AUTH)
    assert scan_page.json()["truncated"] is True


def test_root_removal_and_replacement(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    client, roots, scans, _database, root = _setup(tmp_path, monkeypatch)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    derive_project_profile(scans, ROOT_ID, actor="test")

    assert roots.remove(ROOT_ID, actor="test") is True
    summary = client.get(f"/api/v1/projects/{ROOT_ID}", headers=AUTH)
    assert summary.status_code == 200
    assert summary.json()["root_status"] == "removed"
    assert summary.json()["current_scan_id"] is None

    history = client.get(f"/api/v1/projects/{ROOT_ID}/scans", headers=AUTH)
    assert history.status_code == 200
    assert history.json()["items"][0]["status"] == "stale"
    assert history.json()["items"][0]["stale_reason"] == "root_removed"

    current = client.get(f"/api/v1/projects/{ROOT_ID}/scans/current", headers=AUTH)
    assert current.status_code == 404

    posted = client.post(f"/api/v1/projects/{ROOT_ID}/scans", json={}, headers=AUTH)
    assert posted.status_code == 404


def test_root_replacement_reports_status_and_rejects_scan(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, roots, scans, _database, root = _setup(tmp_path, monkeypatch)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    moved = tmp_path / "project-moved"  # type: ignore[operator]
    root.rename(moved)  # type: ignore[attr-defined]
    root.mkdir()  # type: ignore[attr-defined]
    _write(root, "app.py", "replacement = True\n")

    summary = client.get(f"/api/v1/projects/{ROOT_ID}", headers=AUTH)
    assert summary.json()["root_status"] == "replaced"
    posted = client.post(f"/api/v1/projects/{ROOT_ID}/scans", json={}, headers=AUTH)
    assert posted.status_code == 409
    assert posted.json()["detail"] == "project_root_replaced"


def test_broken_audit_chain_fails_closed_without_scan(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, roots, scans, database, _root = _setup(tmp_path, monkeypatch)
    create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test")
    before = _count(database, "project_snapshots")
    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")

    posted = client.post(f"/api/v1/projects/{ROOT_ID}/scans", json={}, headers=AUTH)
    assert posted.status_code == 503
    assert posted.json()["detail"] == "audit_integrity_failure"
    assert _count(database, "project_snapshots") == before
    assert SENTINEL not in posted.text


def test_project_isolation_summaries(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    client, roots, scans, _database, _root = _setup(tmp_path, monkeypatch)
    other_root = tmp_path / "other"  # type: ignore[operator]
    other_root.mkdir()
    _write(other_root, "other.py", "other = 1\n")
    roots.register("other", other_root, actor="test")
    demo_scan = create_project_scan_snapshot(roots, scans, ROOT_ID, actor="test").snapshot
    other_scan = create_project_scan_snapshot(roots, scans, "other", actor="test").snapshot

    demo = client.get(f"/api/v1/projects/{ROOT_ID}/scans", headers=AUTH)
    assert [item["scan_id"] for item in demo.json()["items"]] == [demo_scan.scan_id]
    assert other_scan.scan_id not in demo.text

    other = client.get("/api/v1/projects/other/scans", headers=AUTH)
    assert [item["scan_id"] for item in other.json()["items"]] == [other_scan.scan_id]
    assert demo_scan.scan_id not in other.text

    missing_current = client.get("/api/v1/projects/other/profiles/current", headers=AUTH)
    assert missing_current.status_code == 404
