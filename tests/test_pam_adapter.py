# SPDX-License-Identifier: Apache-2.0

"""M3 PAM adapter: null default, bounded HTTP contract, consent, fallback."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import cast

import httpx
import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import ConsentRecord, DataClass, ModelProviderName, load_settings
from eis.core.consent import ConsentGate, ConsentRequired
from eis.core.incidents import create_incident
from eis.core.pam import (
    HttpPAMAdapter,
    NullPAMAdapter,
    PamConfig,
    PamConfigError,
    pam_status,
)
from eis.core.retrieval import retrieve_incidents
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.incidents import IncidentStore
from eis.storage.project_roots import ProjectRootStore

SENTINEL = "sentinel-secret-value"
TOKEN_SENTINEL = "pam-token-sentinel"
runner = CliRunner()
Handler = Callable[[httpx.Request], httpx.Response]


class FakeTransport:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


def _adapter(
    transport: FakeTransport,
    *,
    authorize: Callable[[str], None] | None = None,
    clock: list[int] | None = None,
) -> HttpPAMAdapter:
    client = httpx.Client(transport=httpx.MockTransport(transport))
    return HttpPAMAdapter(
        PamConfig(base_url="http://pam.invalid", token=TOKEN_SENTINEL),
        authorize=authorize or (lambda _dc: None),
        client=client,
        clock_ms=(lambda: clock[0]) if clock is not None else None,
    )


def _search_body(results: list[object]) -> dict[str, object]:
    return {"index_version": "2026-11-01", "results": results, "truncated": False}


def _result(document_id: str, score: float = 0.9, snippet: str = "short") -> dict[str, object]:
    return {
        "document_id": document_id,
        "score": score,
        "snippet": snippet,
        "metadata": {"kind": "incident"},
    }


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, IncidentStore]:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register("demo", root, actor="test")
    other_root = tmp_path / "other"
    other_root.mkdir()
    roots.register("other", other_root, actor="test")
    return database, roots, IncidentStore(database)


def test_null_adapter_leaves_retrieval_unchanged(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    create_incident(
        roots, store, title="timeout failure", symptoms="timed out", creator="test", actor="test"
    )
    baseline = retrieve_incidents(store, "timeout")
    with_null = retrieve_incidents(store, "timeout", pam_adapter=NullPAMAdapter())
    assert [h.incident_id for h in with_null.hits] == [h.incident_id for h in baseline.hits]
    assert with_null.pam_notice == "disabled"
    assert NullPAMAdapter().health().available is False


def test_http_search_maps_candidates_and_discards_snippets(tmp_path: Path) -> None:
    _database, roots, store = _fixture(tmp_path)
    incident = create_incident(
        roots, store, title="timeout failure", symptoms="timed out", creator="test", actor="test"
    )
    transport = FakeTransport(
        lambda request: httpx.Response(
            200,
            json=_search_body(
                [
                    _result(f"pam:{incident.incident_id}", 0.9, snippet=SENTINEL),
                    _result("pam:external-1", 0.5),
                ]
            ),
        )
    )
    outcome = _adapter(transport).search("timeout", top_k=5)
    assert outcome.status == "ok"
    assert outcome.candidates[0].incident_id == incident.incident_id
    assert outcome.candidates[1].incident_id is None
    assert SENTINEL not in repr(outcome)
    request = transport.requests[0]
    assert request.method == "POST"
    assert request.url.path == "/v1/search"
    assert request.headers["authorization"] == f"Bearer {TOKEN_SENTINEL}"


def test_http_schema_and_size_validation(tmp_path: Path) -> None:
    bad_bodies: list[object] = [
        {"index_version": "v1", "results": [], "truncated": False, "extra": 1},
        _search_body([_result("pam:x", score=2.0)]),
        _search_body([_result("pam:x", snippet="s" * 501)]),
        _search_body([{**_result("pam:x"), "metadata": {"kind": "bogus"}}]),
        _search_body([_result("not-pam:x")]),
    ]
    for body in bad_bodies:
        transport = FakeTransport(lambda request, b=body: httpx.Response(200, json=b))
        outcome = _adapter(transport).search("timeout")
        assert outcome.status == "unavailable", body
        assert outcome.notice == "invalid_response"
        assert outcome.candidates == ()

    malformed = FakeTransport(
        lambda request: httpx.Response(
            200, content=b"not json", headers={"content-type": "application/json"}
        )
    )
    assert _adapter(malformed).search("timeout").notice == "invalid_response"

    oversized = FakeTransport(
        lambda request: httpx.Response(
            200, content=b"x" * 300_000, headers={"content-type": "application/json"}
        )
    )
    assert _adapter(oversized).search("timeout").notice == "invalid_response"


def test_http_failure_retry_timeout_and_circuit_breaker() -> None:
    def flaky(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow", request=request)

    transport = FakeTransport(flaky)
    outcome = _adapter(transport).search("timeout")
    assert outcome.notice == "timeout"
    assert len(transport.requests) == 2  # one retry

    calls = {"count": 0}

    def flaky_once(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, json=_search_body([_result("pam:external-9")]))

    recovered = _adapter(FakeTransport(flaky_once)).search("timeout")
    assert recovered.status == "ok"

    clock = [1_000_000]
    failing = FakeTransport(lambda request: httpx.Response(500, content=SENTINEL))
    adapter = _adapter(failing, clock=clock)
    for _ in range(5):
        outcome = adapter.search("timeout")
        assert outcome.notice == "service_error"
        assert SENTINEL not in repr(outcome)
    calls_before = len(failing.requests)
    blocked = adapter.search("timeout")
    assert blocked.notice == "circuit_open"
    assert len(failing.requests) == calls_before
    clock[0] += 61_000
    assert adapter.search("timeout").notice == "service_error"
    assert len(failing.requests) == calls_before + 1


def test_result_cap_and_version_gate() -> None:
    transport = FakeTransport(
        lambda request: httpx.Response(
            200, json=_search_body([_result(f"pam:ext-{i}") for i in range(5)])
        )
    )
    outcome = _adapter(transport).search("timeout", top_k=2)
    assert outcome.status == "ok"
    assert len(outcome.candidates) == 2

    versioned = FakeTransport(
        lambda request: httpx.Response(200, json={"status": "ok", "api_version": 2})
    )
    adapter = _adapter(versioned)
    health = adapter.health()
    assert health.available is False
    assert health.notice == "unsupported_version"
    outcome = adapter.search("timeout")
    assert outcome.notice == "unsupported_version"
    assert all(req.url.path != "/v1/search" for req in versioned.requests)


def test_consent_denial_prevents_transport_and_c3_blocked(tmp_path: Path) -> None:
    def deny(data_class: str) -> None:
        raise PermissionError("no consent")

    transport = FakeTransport(lambda request: httpx.Response(200, json=_search_body([])))
    outcome = _adapter(transport, authorize=deny).search("timeout")
    assert outcome.status == "consent_required"
    assert outcome.notice == "consent_required"
    assert transport.requests == []

    allowed_transport = FakeTransport(lambda request: httpx.Response(200, json=_search_body([])))
    outcome_c3 = _adapter(allowed_transport).search("timeout", data_class="C3")
    assert outcome_c3.status == "consent_required"
    assert allowed_transport.requests == []

    gate = ConsentGate(
        records=[
            ConsentRecord(
                consent_id="cns_test",
                provider=cast(ModelProviderName, "pam"),
                data_classes=frozenset({cast(DataClass, "C2")}),
                purpose="pam search",
            )
        ]
    )
    gate.authorize(cast(ModelProviderName, "pam"), cast(DataClass, "C2"))
    with pytest.raises(ConsentRequired):
        gate.authorize(cast(ModelProviderName, "pam"), cast(DataClass, "C3"))


def test_config_validation_and_safe_status() -> None:
    assert PamConfig.from_environ({}) is None
    for bad in (
        "ftp://pam.invalid",
        "https://user:pass@pam.invalid",
        "https://pam.invalid?token=secret",
        "pam.invalid",
    ):
        with pytest.raises(PamConfigError):
            PamConfig.from_environ({"EIS_PAM_BASE_URL": bad})
    config = PamConfig.from_environ(
        {"EIS_PAM_BASE_URL": "https://pam.invalid/base/", "EIS_PAM_TOKEN": TOKEN_SENTINEL}
    )
    assert config is not None and config.base_url == "https://pam.invalid/base"
    status = pam_status(config, consent_state="required")
    assert status == {"configured": True, "consent": "required", "notice": "configured"}
    assert TOKEN_SENTINEL not in repr(status)
    assert "pam.invalid" not in repr(status)


def test_retrieval_integration_mapping_scope_and_fallback(tmp_path: Path) -> None:
    database, roots, store = _fixture(tmp_path)
    local = create_incident(
        roots,
        store,
        title="timeout failure",
        symptoms=f"failed with {SENTINEL}",
        project_id="demo",
        creator="test",
        actor="test",
    )
    other_incident = create_incident(
        roots,
        store,
        title="timeout elsewhere",
        symptoms="timed out",
        project_id="other",
        creator="test",
        actor="test",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_search_body(
                [
                    _result(f"pam:{local.incident_id}", 0.95, snippet=SENTINEL),
                    _result(f"pam:{other_incident.incident_id}", 0.9),
                    _result("pam:remote-only-1", 0.8),
                ]
            ),
        )

    transport = FakeTransport(handler)
    result = retrieve_incidents(
        store, "timeout", scope_project_id="demo", pam_adapter=_adapter(transport)
    )
    hit = next(h for h in result.hits if h.incident_id == local.incident_id)
    assert ("pam", 1) in hit.sources
    assert result.pam_scope_excluded == 1
    assert [remote.document_id for remote in result.pam_only] == ["pam:remote-only-1"]
    assert result.pam_only[0].source == "pam_semantic_only"
    assert result.pam_only[0].trust == "untrusted"
    assert SENTINEL not in repr(result)

    baseline_ids = [h.incident_id for h in retrieve_incidents(store, "timeout").hits]
    failing = FakeTransport(lambda request: httpx.Response(500, content=SENTINEL))
    fallback = retrieve_incidents(store, "timeout", pam_adapter=_adapter(failing))
    assert [h.incident_id for h in fallback.hits] == baseline_ids
    assert fallback.pam_notice == "service_error"
    assert SENTINEL not in repr(fallback)

    with database.connect() as connection:
        counts = {
            table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            for table in ("incidents", "incident_scores", "incident_verifications", "audit_events")
        }
    assert counts["incident_scores"] == 0
    payloads = ""
    with database.connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
    assert SENTINEL not in payloads


def test_cli_pam_status_and_opt_in_notice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv("EIS_PAM_BASE_URL", raising=False)
    monkeypatch.delenv("EIS_PAM_TOKEN", raising=False)
    root = tmp_path / "project"
    root.mkdir()
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = ProjectRootStore(database, reserved_paths=(settings.data_dir, settings.config_dir))
    roots.register("demo", root, actor="test")
    store = IncidentStore(database)
    create_incident(
        roots,
        store,
        title="Timeout failure",
        symptoms=f"failed with {SENTINEL}",
        project_id="demo",
        creator="test",
        actor="test",
    )

    status = runner.invoke(app, ["knowledge", "pam", "status"])
    assert status.exit_code == 0, status.output
    assert "pam_configured=false" in status.output
    assert "pam_consent=not_configured" in status.output

    monkeypatch.setenv("EIS_PAM_BASE_URL", "https://pam.invalid")
    monkeypatch.setenv("EIS_PAM_TOKEN", TOKEN_SENTINEL)
    configured_status = runner.invoke(app, ["knowledge", "pam", "status"])
    assert configured_status.exit_code == 0
    assert "pam_configured=true" in configured_status.output
    assert "pam.invalid" not in configured_status.output
    assert TOKEN_SENTINEL not in configured_status.output

    monkeypatch.delenv("EIS_PAM_BASE_URL", raising=False)
    monkeypatch.delenv("EIS_PAM_TOKEN", raising=False)
    retrieved = runner.invoke(app, ["knowledge", "retrieve", "timeout", "--pam"])
    assert retrieved.exit_code == 0, retrieved.output
    assert "pam_notice=not_configured" in retrieved.output
    assert "incident_id=inc_" in retrieved.output
    assert SENTINEL not in retrieved.output
    assert TOKEN_SENTINEL not in retrieved.output
