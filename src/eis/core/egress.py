# SPDX-License-Identifier: Apache-2.0

"""Centralized network egress authorization with a content-free ledger (ADR-085).

Every outbound HTTP request from provider or PAM traffic is authorized by an
explicit destination (scheme, host, port), the applicable policy decision and
data-class consent, in that order. Default deny. C3 never leaves the machine,
C2 requires consent, non-loopback destinations require HTTPS, and resolved
addresses are validated so a public name cannot reach a private or loopback
address. The authorized connection is pinned to a resolved address (with the
original Host header and TLS SNI), so a second DNS answer cannot redirect it.
Authorization and its ledger/audit write complete before the transport runs.
Only scheme/host/port/addresses/data class/counts are recorded, never prompts,
queries, bodies, credentials or URL path/query/userinfo.
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import re
import socket
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import urlsplit

import httpx

from eis.core.consent import ConsentGate
from eis.core.policy_service import PolicyService
from eis.policy import (
    Action,
    PolicyContext,
    PolicyInputError,
    PolicyRequest,
    Principal,
    Resource,
)

EGRESS_POLICY_ACTION = "egress.connect"
MAX_URL_CHARS = 2_048
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DATA_CLASSES = frozenset({"C0", "C1", "C2", "C3"})
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

EgressPhase = Literal["authorized", "denied", "outcome"]


class EgressDenied(RuntimeError):
    """A content-free egress denial or transport failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class EgressDestination:
    scheme: str
    host: str
    port: int

    @property
    def is_loopback(self) -> bool:
        return self.host in LOOPBACK_HOSTS or _is_loopback_literal(self.host)

    @property
    def policy_identifier(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


@dataclass(frozen=True)
class EgressRequest:
    url: str
    scope: str
    data_class: str
    purpose: str


@dataclass(frozen=True)
class EgressGrant:
    egress_id: str
    destination: EgressDestination
    pinned_address: str
    host_header: str
    sni_hostname: str
    data_class: str
    scope: str
    policy_decision_id: str
    consent_id: str


@dataclass(frozen=True)
class EgressLedgerEntry:
    egress_id: str
    phase: EgressPhase
    decision: str
    reason_code: str
    scope: str
    scheme: str
    host: str
    port: int
    resolved_addresses: tuple[str, ...]
    data_class: str
    policy_decision_id: str | None
    policy_version: str | None
    policy_hash: str | None
    consent_id: str | None
    status_code: int | None
    response_bytes: int | None
    duration_ms: int | None
    created_at_ms: int


class EgressLedgerStore(Protocol):
    def record_authorized(
        self, grant: EgressGrant, *, actor: str = "system"
    ) -> EgressLedgerEntry: ...

    def record_denied(
        self,
        *,
        egress_id: str,
        destination: EgressDestination | None,
        scope: str,
        data_class: str,
        reason_code: str,
        policy_decision_id: str | None = None,
        policy_version: str | None = None,
        policy_hash: str | None = None,
        consent_id: str | None = None,
        resolved_addresses: tuple[str, ...] = (),
        actor: str = "system",
    ) -> EgressLedgerEntry: ...

    def record_outcome(
        self,
        grant: EgressGrant,
        *,
        status_code: int | None,
        response_bytes: int | None,
        duration_ms: int,
        reason_code: str,
        actor: str = "system",
    ) -> EgressLedgerEntry: ...

    def list_entries(self, *, limit: int = 50) -> tuple[EgressLedgerEntry, ...]: ...


class HostResolver(Protocol):
    def resolve(self, host: str, port: int) -> tuple[str, ...]: ...


class SocketResolver:
    """System resolver returning canonical, de-duplicated IP strings."""

    def resolve(self, host: str, port: int) -> tuple[str, ...]:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise EgressDenied("resolution_failed") from None
        addresses: list[str] = []
        for info in infos:
            address = str(ipaddress.ip_address(info[4][0]))
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise EgressDenied("resolution_failed")
        return tuple(sorted(addresses, key=lambda value: (":" in value, value)))


def _is_loopback_literal(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253 or host.endswith("."):
        return False
    labels = host.split(".")
    if len(labels) < 1 or all(label.isdigit() for label in labels):
        return False
    return all(_LABEL_RE.fullmatch(label) for label in labels)


def parse_egress_url(url: str) -> EgressDestination:
    """Strict URL validation: no userinfo, fragments, odd schemes or IP forms."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        raise EgressDenied("invalid_url")
    if any(ord(char) < 0x20 or char in " \\" for char in url):
        raise EgressDenied("invalid_url")
    if "\\\\" in url or "@" in url.split("?", 1)[0].split("/", 3)[2:3][0] if False else False:
        raise EgressDenied("invalid_url")
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise EgressDenied("invalid_url") from None
    if parsed.scheme not in {"http", "https"}:
        raise EgressDenied("unsupported_scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise EgressDenied("embedded_credentials")
    if parsed.fragment:
        raise EgressDenied("invalid_url")
    host = parsed.hostname
    if host is None or not host:
        raise EgressDenied("invalid_url")
    if "%" in host:
        raise EgressDenied("invalid_url")
    host = host.lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if _looks_numeric(host) or not _valid_hostname(host):
            raise EgressDenied("invalid_url") from None
    else:
        host = str(address)
    try:
        port = parsed.port
    except ValueError:
        raise EgressDenied("invalid_port") from None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise EgressDenied("invalid_port")
    return EgressDestination(parsed.scheme, host, port)


def _looks_numeric(host: str) -> bool:
    labels = host.split(".")
    return all(label.isdigit() or label.lower().startswith("0x") for label in labels)


def _mapped(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _address_kind(address: str) -> str:
    parsed = ipaddress.ip_address(address)
    kind = "public"
    targets = (parsed, _mapped(parsed))
    for target in targets:
        if target.is_loopback:
            return "loopback"
        if (
            target.is_private
            or target.is_link_local
            or target.is_multicast
            or target.is_reserved
            or target.is_unspecified
        ):
            kind = "blocked"
    return kind


def validate_destination_addresses(
    destination: EgressDestination, addresses: tuple[str, ...]
) -> str:
    """Return the pinned address or deny on SSRF/rebinding-prone resolution."""
    if not addresses:
        raise EgressDenied("resolution_failed")
    kinds = {_address_kind(address) for address in addresses}
    if destination.is_loopback:
        if kinds != {"loopback"}:
            raise EgressDenied("address_mismatch")
        return addresses[0]
    if "loopback" in kinds:
        raise EgressDenied("loopback_resolution")
    if "blocked" in kinds:
        raise EgressDenied("private_address")
    if destination.scheme != "https":
        raise EgressDenied("https_required")
    return addresses[0]


def _now_ms() -> int:
    return int(time.time() * 1000)


def _new_egress_id() -> str:
    import uuid

    return f"egr_{uuid.uuid4().hex}"


class EgressAuthorizer:
    """Authorize one destination and write the ledger before any connection."""

    def __init__(
        self,
        *,
        policy: PolicyService,
        consent: ConsentGate,
        ledger: EgressLedgerStore,
        resolver: HostResolver | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self._policy = policy
        self._consent = consent
        self._ledger = ledger
        self._resolver = resolver or SocketResolver()
        self._clock_ms = clock_ms or _now_ms

    def authorize(self, request: EgressRequest) -> EgressGrant:
        if not isinstance(request, EgressRequest):
            raise EgressDenied("invalid_request")
        if request.data_class not in _DATA_CLASSES:
            raise EgressDenied("invalid_data_class")
        scope = request.scope
        if not isinstance(scope, str) or not 1 <= len(scope) <= 64:
            raise EgressDenied("invalid_scope")
        egress_id = _new_egress_id()
        destination: EgressDestination | None = None
        addresses: tuple[str, ...] = ()
        try:
            destination = parse_egress_url(request.url)
            if request.data_class == "C3":
                raise EgressDenied("c3_forbidden")
            addresses = self._resolver.resolve(destination.host, destination.port)
            pinned = validate_destination_addresses(destination, addresses)
        except EgressDenied as exc:
            self._ledger.record_denied(
                egress_id=egress_id,
                destination=destination,
                scope=scope,
                data_class=request.data_class,
                reason_code=exc.code,
                resolved_addresses=addresses,
            )
            raise
        try:
            consent = self._consent.authorize(scope, request.data_class)  # type: ignore[arg-type]
        except PermissionError:
            self._ledger.record_denied(
                egress_id=egress_id,
                destination=destination,
                scope=scope,
                data_class=request.data_class,
                reason_code="consent_required",
                resolved_addresses=addresses,
            )
            raise EgressDenied("consent_required") from None
        try:
            decision = self._policy.evaluate(
                PolicyRequest(
                    principal=Principal("system"),
                    action=Action(EGRESS_POLICY_ACTION),
                    resource=Resource("host", identifier=destination.policy_identifier),
                    context=PolicyContext(source="system"),
                )
            )
        except PolicyInputError:
            self._ledger.record_denied(
                egress_id=egress_id,
                destination=destination,
                scope=scope,
                data_class=request.data_class,
                reason_code="invalid_policy_resource",
                consent_id=str(getattr(consent, "consent_id", "")) or None,
                resolved_addresses=addresses,
            )
            raise EgressDenied("invalid_policy_resource") from None
        if decision.effect != "allow":
            self._ledger.record_denied(
                egress_id=egress_id,
                destination=destination,
                scope=scope,
                data_class=request.data_class,
                reason_code="policy_denied",
                policy_decision_id=decision.decision_id,
                policy_version=decision.policy_version,
                policy_hash=decision.policy_hash,
                consent_id=str(getattr(consent, "consent_id", "")) or None,
                resolved_addresses=addresses,
            )
            raise EgressDenied("policy_denied")
        host_header = (
            destination.host
            if destination.port in {80, 443}
            else f"{destination.host}:{destination.port}"
        )
        grant = EgressGrant(
            egress_id=egress_id,
            destination=destination,
            pinned_address=pinned,
            host_header=host_header,
            sni_hostname=destination.host,
            data_class=request.data_class,
            scope=scope,
            policy_decision_id=decision.decision_id,
            consent_id=str(getattr(consent, "consent_id", "")),
        )
        self._ledger.record_authorized(grant)
        return grant

    def record_outcome(
        self,
        grant: EgressGrant,
        *,
        status_code: int | None,
        response_bytes: int | None,
        duration_ms: int,
        reason_code: str,
    ) -> None:
        self._ledger.record_outcome(
            grant,
            status_code=status_code,
            response_bytes=response_bytes,
            duration_ms=duration_ms,
            reason_code=reason_code,
        )


@dataclass(frozen=True)
class EgressCall:
    authorizer: EgressAuthorizer
    scope: str
    data_class: str
    purpose: str


_CURRENT_CALL: contextvars.ContextVar[EgressCall | None] = contextvars.ContextVar(
    "eis_egress_call", default=None
)


@contextlib.contextmanager
def egress_call(
    authorizer: EgressAuthorizer, *, scope: str, data_class: str, purpose: str
) -> Iterator[None]:
    token = _CURRENT_CALL.set(
        EgressCall(authorizer=authorizer, scope=scope, data_class=data_class, purpose=purpose)
    )
    try:
        yield
    finally:
        _CURRENT_CALL.reset(token)


def pinned_url(grant: EgressGrant, url: str) -> str:
    """Rewrite a URL to the authorized address, preserving path and query."""
    parsed = urlsplit(url)
    host = f"[{grant.pinned_address}]" if ":" in grant.pinned_address else grant.pinned_address
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return parsed._replace(netloc=netloc).geturl()


def pin_request(request: httpx.Request, grant: EgressGrant) -> httpx.Request:
    """Point one request at the authorized address while preserving Host/SNI."""
    url = request.url
    pinned_url = httpx.URL(
        scheme=url.scheme,
        host=grant.pinned_address,
        port=url.port,
        path=url.path,
        query=url.query,
    )
    headers = request.headers.copy()
    headers["host"] = grant.host_header
    extensions = dict(request.extensions)
    if url.scheme == "https":
        extensions["sni_hostname"] = grant.sni_hostname
    return httpx.Request(
        request.method,
        pinned_url,
        headers=headers,
        content=request.stream,
        extensions=extensions,
    )


class EgressTransport(httpx.AsyncBaseTransport):
    """Async transport that authorizes, pins, caps and ledgers every request."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport | None = None,
        *,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._max_response_bytes = max_response_bytes

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = _CURRENT_CALL.get()
        if call is None:
            raise EgressDenied("egress_not_authorized")
        grant = call.authorizer.authorize(
            EgressRequest(
                url=str(request.url),
                scope=call.scope,
                data_class=call.data_class,
                purpose=call.purpose,
            )
        )
        started = time.monotonic()
        pinned = pin_request(request, grant)
        try:
            response = await self._inner.handle_async_request(pinned)
        except Exception:
            call.authorizer.record_outcome(
                grant,
                status_code=None,
                response_bytes=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                reason_code="transport_error",
            )
            raise
        content = bytearray()
        async for chunk in response.aiter_bytes():
            content.extend(chunk)
            if len(content) > self._max_response_bytes:
                call.authorizer.record_outcome(
                    grant,
                    status_code=response.status_code,
                    response_bytes=len(content),
                    duration_ms=int((time.monotonic() - started) * 1000),
                    reason_code="response_too_large",
                )
                raise EgressDenied("response_too_large")
        call.authorizer.record_outcome(
            grant,
            status_code=response.status_code,
            response_bytes=len(content),
            duration_ms=int((time.monotonic() - started) * 1000),
            reason_code="completed",
        )
        return httpx.Response(
            status_code=response.status_code,
            headers=response.headers,
            content=bytes(content),
            request=pinned,
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()
