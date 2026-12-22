# SPDX-License-Identifier: Apache-2.0

"""Centralized egress authorization, pinning and ledger (ADR-085)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import httpx
import pytest

from eis.config import ConsentRecord
from eis.core.audit_chain import AuditIntegrityError
from eis.core.consent import ConsentGate
from eis.core.egress import (
    EgressAuthorizer,
    EgressDenied,
    EgressRequest,
    EgressTransport,
    egress_call,
    parse_egress_url,
    pinned_url,
)
from eis.core.pam import HttpPAMAdapter, PamConfig
from eis.core.policy_service import PolicyService
from eis.policy import Policy, PolicyEngine
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase
from eis.storage.egress_ledger import SqliteEgressLedger
from eis.storage.policy_decisions import SqlitePolicyDecisionSink

PUBLIC = "93.184.216.34"
PUBLIC_V6 = "2606:4700::1111"
URL_MARKER = "private-query-marker"


class FakeResolver:
    def __init__(self, addresses: dict[str, tuple[str, ...]]) -> None:
        self.addresses = addresses
        self.calls = 0

    def resolve(self, host: str, port: int) -> tuple[str, ...]:
        self.calls += 1
        return self.addresses.get(host, (PUBLIC,))


def _consent(
    *classes: str,
    provider: str = "openai",
    expires: int | None = None,
    revoked: int | None = None,
) -> ConsentGate:
    return ConsentGate(
        records=[
            ConsentRecord(
                consent_id="cns_egress",
                provider=provider,  # type: ignore[arg-type]
                data_classes=frozenset(classes),  # type: ignore[arg-type]
                purpose="egress tests",
                expires_at_ms=expires,
                revoked_at_ms=revoked,
            )
        ],
        clock_ms=lambda: 1_000,
    )


def _policy(database: SqliteDatabase, resource: str | None) -> PolicyService:
    rules = []
    if resource is not None:
        rules.append(
            {
                "id": "allow-egress",
                "principal": "system",
                "action": "egress.connect",
                "resource": resource,
                "effect": "allow",
            }
        )
    engine = PolicyEngine(
        Policy.from_dict({"version": "m6-egress-v1", "default": "deny", "rules": rules})
    )
    return PolicyService(engine, SqlitePolicyDecisionSink(database))


def _authorizer(
    tmp_path: Path,
    *,
    addresses: dict[str, tuple[str, ...]] | None = None,
    resource: str | None = "host:https://api.example.com:443",
    classes: tuple[str, ...] = ("C1",),
    consent_provider: str = "openai",
    expires: int | None = None,
    revoked: int | None = None,
) -> tuple[EgressAuthorizer, SqliteEgressLedger, FakeResolver, SqliteDatabase]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    ledger = SqliteEgressLedger(database)
    resolver = FakeResolver(addresses or {})
    authorizer = EgressAuthorizer(
        policy=_policy(database, resource),
        consent=_consent(*classes, provider=consent_provider, expires=expires, revoked=revoked),
        ledger=ledger,
        resolver=resolver,
        clock_ms=lambda: 2_000,
    )
    return authorizer, ledger, resolver, database


def _request(
    url: str = "https://api.example.com/v1/models", data_class: str = "C1"
) -> EgressRequest:
    return EgressRequest(url=url, scope="openai", data_class=data_class, purpose="model_call")


def test_default_denial_explicit_allow_consent_expiry_and_c3(tmp_path: Path) -> None:
    no_consent, ledger, _resolver, _db = _authorizer(tmp_path / "no-consent", classes=())
    with pytest.raises(EgressDenied) as exc:
        no_consent.authorize(_request())
    assert exc.value.code == "consent_required"
    assert ledger.list_entries()[0].reason_code == "consent_required"

    expired, _ledger, _resolver, _db = _authorizer(tmp_path / "expired", expires=500)
    with pytest.raises(EgressDenied) as exc:
        expired.authorize(_request())
    assert exc.value.code == "consent_required"

    revoked, _ledger, _resolver, _db = _authorizer(tmp_path / "revoked", revoked=500)
    with pytest.raises(EgressDenied) as exc:
        revoked.authorize(_request())
    assert exc.value.code == "consent_required"

    c3, _ledger, _resolver, _db = _authorizer(tmp_path / "c3")
    with pytest.raises(EgressDenied) as exc:
        c3.authorize(_request(data_class="C3"))
    assert exc.value.code == "c3_forbidden"

    no_policy, _ledger, _resolver, _db = _authorizer(tmp_path / "no-policy", resource=None)
    with pytest.raises(EgressDenied) as exc:
        no_policy.authorize(_request())
    assert exc.value.code == "policy_denied"

    allowed, ledger, _resolver, _db = _authorizer(tmp_path / "allowed")
    grant = allowed.authorize(_request())
    assert grant.pinned_address == PUBLIC
    assert grant.host_header == "api.example.com"
    entries = ledger.list_entries()
    assert entries[0].phase == "authorized" and entries[0].decision == "allow"
    allowed.record_outcome(
        grant, status_code=200, response_bytes=10, duration_ms=5, reason_code="completed"
    )
    entries = ledger.list_entries()
    assert entries[0].phase == "outcome" and entries[0].decision == "completed"


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("ftp://api.example.com/file", "unsupported_scheme"),
        ("https://user:pass@api.example.com/v1", "embedded_credentials"),
        ("https://api.example.com/v1#fragment", "invalid_url"),
        ("https://api.example.com\\\\v1", "invalid_url"),
        ("https://2130706433/v1", "invalid_url"),
        ("https://0x7f.1/v1", "invalid_url"),
        ("https://127.0.0.01/v1", "invalid_url"),
        ("https://api.example.com:70000/v1", "invalid_port"),
        ("https:///v1", "invalid_url"),
        ("", "invalid_url"),
    ],
)
def test_url_validation(url: str, code: str) -> None:
    with pytest.raises(EgressDenied) as exc:
        parse_egress_url(url)
    assert exc.value.code == code


def test_address_validation_ssrf_and_loopback(tmp_path: Path) -> None:
    rebinding, _ledger, _resolver, _db = _authorizer(
        tmp_path / "rebinding", addresses={"api.example.com": ("127.0.0.1",)}
    )
    with pytest.raises(EgressDenied) as exc:
        rebinding.authorize(_request())
    assert exc.value.code == "loopback_resolution"

    private, _ledger, _resolver, _db = _authorizer(
        tmp_path / "private", addresses={"api.example.com": ("10.0.0.5",)}
    )
    with pytest.raises(EgressDenied) as exc:
        private.authorize(_request())
    assert exc.value.code == "private_address"

    plaintext, _ledger, _resolver, _db = _authorizer(
        tmp_path / "plaintext", resource="host:http://api.example.com:80"
    )
    with pytest.raises(EgressDenied) as exc:
        plaintext.authorize(_request("http://api.example.com/v1"))
    assert exc.value.code == "https_required"

    loopback, _ledger, _resolver, _db = _authorizer(
        tmp_path / "loopback",
        addresses={"localhost": ("127.0.0.1", "::1")},
        resource="host:http://localhost:8080",
    )
    grant = loopback.authorize(_request("http://localhost:8080/v1"))
    assert grant.pinned_address == "127.0.0.1"

    mismatch, _ledger, _resolver, _db = _authorizer(
        tmp_path / "mismatch",
        addresses={"localhost": (PUBLIC,)},
        resource="host:http://localhost:8080",
    )
    with pytest.raises(EgressDenied) as exc:
        mismatch.authorize(_request("http://localhost:8080/v1"))
    assert exc.value.code == "address_mismatch"

    ipv6, _ledger, _resolver, _db = _authorizer(
        tmp_path / "ipv6",
        addresses={"api.example.com": (PUBLIC_V6,)},
    )
    assert ipv6.authorize(_request()).pinned_address == PUBLIC_V6


class FakeInnerTransport(httpx.AsyncBaseTransport):
    def __init__(self, response: httpx.Response | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.response = response

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.response is not None:
            return httpx.Response(
                self.response.status_code,
                headers=self.response.headers,
                content=self.response.content,
                request=request,
            )
        return httpx.Response(200, json={"ok": True}, request=request)


def test_dns_rebinding_pinning_and_transport(tmp_path: Path) -> None:
    authorizer, ledger, resolver, _db = _authorizer(tmp_path)
    grant = authorizer.authorize(_request())
    assert pinned_url(grant, f"https://api.example.com/v1/models?q={URL_MARKER}") == (
        f"https://{PUBLIC}/v1/models?q={URL_MARKER}"
    )
    inner = FakeInnerTransport()
    transport = EgressTransport(inner)
    request = httpx.Request("GET", "https://api.example.com/v1/models")
    with egress_call(authorizer, scope="openai", data_class="C1", purpose="model_call"):
        response = asyncio.run(transport.handle_async_request(request))
    assert response.status_code == 200
    assert resolver.calls == 2  # one explicit grant + one transport authorization
    sent = inner.requests[0]
    assert sent.url.host == PUBLIC
    assert sent.headers["host"] == "api.example.com"
    assert sent.extensions["sni_hostname"] == "api.example.com"

    redirect_inner = FakeInnerTransport(
        httpx.Response(302, headers={"location": "https://evil.example/"})
    )
    with egress_call(authorizer, scope="openai", data_class="C1", purpose="model_call"):
        redirected = asyncio.run(EgressTransport(redirect_inner).handle_async_request(request))
    assert redirected.status_code == 302
    assert len(redirect_inner.requests) == 1

    oversized = EgressTransport(
        FakeInnerTransport(httpx.Response(200, content=b"x" * 10)), max_response_bytes=5
    )
    with (
        egress_call(authorizer, scope="openai", data_class="C1", purpose="model_call"),
        pytest.raises(EgressDenied) as exc,
    ):
        asyncio.run(oversized.handle_async_request(request))
    assert exc.value.code == "response_too_large"
    assert any(entry.reason_code == "response_too_large" for entry in ledger.list_entries())


def test_policy_denial_and_audit_failure_prevent_transport(tmp_path: Path) -> None:
    denied, _ledger, _resolver, _db = _authorizer(tmp_path / "denied", resource=None)
    inner = FakeInnerTransport()
    request = httpx.Request("GET", "https://api.example.com/v1/models")
    with (
        egress_call(denied, scope="openai", data_class="C1", purpose="model_call"),
        pytest.raises(EgressDenied),
    ):
        asyncio.run(EgressTransport(inner).handle_async_request(request))
    assert inner.requests == []

    broken, _ledger, _resolver, database = _authorizer(tmp_path / "broken")
    AuditChainStore(database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": "x"},
    )
    with database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with (
        egress_call(broken, scope="openai", data_class="C1", purpose="model_call"),
        pytest.raises(AuditIntegrityError),
    ):
        asyncio.run(EgressTransport(inner).handle_async_request(request))
    assert inner.requests == []


def test_ledger_is_safe_append_only_and_persists(tmp_path: Path) -> None:
    authorizer, ledger, _resolver, database = _authorizer(tmp_path)
    inner = FakeInnerTransport()
    request = httpx.Request(
        "GET", f"https://api.example.com/v1/models?q={URL_MARKER}&token={URL_MARKER}"
    )
    with egress_call(authorizer, scope="openai", data_class="C1", purpose="model_call"):
        asyncio.run(EgressTransport(inner).handle_async_request(request))
    entries = SqliteEgressLedger(database).list_entries()
    assert {entry.phase for entry in entries} == {"authorized", "outcome"}
    rendered = repr(entries)
    assert URL_MARKER not in rendered
    with database.connect() as connection:
        audit = "\n".join(
            str(row[0]) for row in connection.execute("SELECT payload_json FROM audit_events")
        )
        assert URL_MARKER not in audit
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute("DELETE FROM egress_ledger_events")
        connection.rollback()
    assert ledger.list_entries(limit=1)


class _FakePamClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []

    def stream(self, method: str, url: str, *, headers=None, json=None):
        self.calls.append((url, dict(headers or {})))
        return _FakePamResponse()


class _FakePamResponse:
    status_code = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def iter_bytes(self):
        yield b'{"ok": true}'


def test_pam_uses_authorized_pinned_destination(tmp_path: Path) -> None:
    authorizer, ledger, _resolver, _db = _authorizer(tmp_path, consent_provider="pam")
    client = _FakePamClient()
    adapter = HttpPAMAdapter(
        PamConfig(base_url="https://api.example.com", token="pam-token"),
        authorize=lambda data_class: None,
        client=client,  # type: ignore[arg-type]
        egress=authorizer,
    )
    body, notice = adapter._request_json("POST", "/search", json_body={})
    assert notice is None and body == {"ok": True}
    called_url, headers = client.calls[0]
    assert called_url.startswith(f"https://{PUBLIC}/search")
    assert headers["Host"] == "api.example.com"
    phases = {entry.phase for entry in ledger.list_entries()}
    assert phases == {"authorized", "outcome"}


def test_ipv6_literal_destination_uses_bracketed_policy_resource(tmp_path: Path) -> None:
    authorizer, _ledger, _resolver, _db = _authorizer(
        tmp_path,
        addresses={PUBLIC_V6: (PUBLIC_V6,)},
        resource=f"host:https://[{PUBLIC_V6}]:443",
    )
    grant = authorizer.authorize(_request(f"https://[{PUBLIC_V6}]/v1"))
    assert grant.pinned_address == PUBLIC_V6
    assert grant.host_header == PUBLIC_V6
