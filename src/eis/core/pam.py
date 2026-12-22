# SPDX-License-Identifier: Apache-2.0

"""Optional PAM (Project/Personal Archive Memory) retrieval adapter.

EIS defines the contract (EIS_MEMORY_ARCHITECTURE.md section 7); PAM is an
independent service and no compatibility with any unspecified third-party
service is claimed. `NullPAMAdapter` is the default and returns no
candidates, leaving local FTS/RRF retrieval unchanged. `HttpPAMAdapter`
speaks only that contract: GET /v1/health, GET /v1/capabilities,
POST /v1/search. It is read-only, disabled unless explicitly configured and
consented, bounded (3 s timeout, one connect retry, 256 KiB response cap,
result caps, circuit breaker after 5 consecutive failures for 60 s), and
validates every response against strict schemas. Remote snippets are
discarded at the validation boundary; candidates are untrusted and labelled
by source, and failures degrade to local results with a safe notice code.
Queries are classification C2 by default: C3 is never sent and C2 requires
the injected consent gate to authorize before any transport call.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import urlsplit

import httpx

from eis.core.egress import EgressAuthorizer, EgressDenied, EgressRequest, pinned_url

PAM_API_MAJOR = 1
PAM_TIMEOUT_SECONDS = 3.0
PAM_MAX_RESPONSE_BYTES = 256 * 1024
PAM_MAX_RESULTS = 100
PAM_CIRCUIT_FAILURE_THRESHOLD = 5
PAM_CIRCUIT_OPEN_MS = 60_000
PAM_DATA_CLASS = "C2"

PamOutcomeStatus = Literal["ok", "unavailable", "consent_required"]
PamNotice = Literal[
    "disabled",
    "not_configured",
    "consent_required",
    "invalid_config",
    "service_error",
    "invalid_response",
    "unsupported_version",
    "circuit_open",
    "timeout",
]

_DOCUMENT_ID_RE = re.compile(r"^pam:([A-Za-z0-9:_-]{1,120})$")
_INCIDENT_ID_RE = re.compile(r"^inc_[0-9a-f]{32}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_INDEX_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")

Authorize = Callable[[str], None]


class PamConfigError(RuntimeError):
    """Stable, content-free PAM configuration failure."""

    def __init__(self, code: str = "invalid_pam_config") -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PamConfig:
    base_url: str
    token: str | None = None

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None = None) -> PamConfig | None:
        """Load explicit PAM configuration; None means not configured."""
        env = environ if environ is not None else os.environ
        raw_url = env.get("EIS_PAM_BASE_URL", "").strip()
        if not raw_url:
            return None
        token = env.get("EIS_PAM_TOKEN", "").strip() or None
        return cls(base_url=_validate_base_url(raw_url), token=token)

    def public_status(self) -> dict[str, object]:
        """Safe status surface: never the URL or token."""
        return {"configured": True, "notice": "configured"}


def _validate_base_url(raw_url: str) -> str:
    if len(raw_url) > 512:
        raise PamConfigError()
    parts = urlsplit(raw_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise PamConfigError()
    if parts.username or parts.password or parts.query or parts.fragment:
        raise PamConfigError()
    return raw_url.rstrip("/")


@dataclass(frozen=True)
class PamCandidate:
    document_id: str
    incident_id: str | None
    score: float
    kind: str


@dataclass(frozen=True)
class PamHealth:
    available: bool
    notice: PamNotice | str


@dataclass(frozen=True)
class PamSearchOutcome:
    status: PamOutcomeStatus
    notice: PamNotice | None
    candidates: tuple[PamCandidate, ...] = ()
    index_version: str | None = None


class PamAdapter(Protocol):
    def health(self) -> PamHealth: ...

    def search(
        self,
        query: str,
        *,
        project_ids: tuple[str, ...] = (),
        top_k: int = 20,
        data_class: str = PAM_DATA_CLASS,
    ) -> PamSearchOutcome: ...


class NullPAMAdapter:
    """Default adapter: no candidates, local retrieval unchanged."""

    def health(self) -> PamHealth:
        return PamHealth(available=False, notice="disabled")

    def search(
        self,
        query: str,
        *,
        project_ids: tuple[str, ...] = (),
        top_k: int = 20,
        data_class: str = PAM_DATA_CLASS,
    ) -> PamSearchOutcome:
        del query, project_ids, top_k, data_class
        return PamSearchOutcome(status="unavailable", notice="disabled")


class HttpPAMAdapter:
    """Bounded HTTP adapter for the EIS-defined PAM contract (section 7)."""

    def __init__(
        self,
        config: PamConfig,
        *,
        authorize: Authorize,
        client: httpx.Client | None = None,
        clock_ms: Callable[[], int] | None = None,
        egress: EgressAuthorizer | None = None,
    ) -> None:
        self._config = config
        self._authorize = authorize
        self._egress = egress
        self._client = client or httpx.Client(timeout=PAM_TIMEOUT_SECONDS, follow_redirects=False)
        self._owns_client = client is None
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._consecutive_failures = 0
        self._circuit_open_until_ms = 0
        self._version_supported: bool | None = None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    # -- circuit breaker -------------------------------------------------
    def _circuit_allows(self) -> bool:
        return self._clock_ms() >= self._circuit_open_until_ms

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= PAM_CIRCUIT_FAILURE_THRESHOLD:
            self._circuit_open_until_ms = self._clock_ms() + PAM_CIRCUIT_OPEN_MS

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_open_until_ms = 0

    # -- transport --------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self._config.token:
            headers["Authorization"] = f"Bearer {self._config.token}"
        return headers

    def _request_json(
        self, method: str, path: str, *, json_body: dict[str, object] | None = None
    ) -> tuple[dict[str, object] | None, PamNotice | None]:
        """One bounded request with a single connect retry; content-free notices."""
        url = f"{self._config.base_url}{path}"
        grant = None
        request_url = url
        headers = self._headers()
        if self._egress is not None:
            try:
                grant = self._egress.authorize(
                    EgressRequest(url=url, scope="pam", data_class="C1", purpose="pam_query")
                )
            except EgressDenied:
                self._record_failure()
                return None, "service_error"
            request_url = pinned_url(grant, url)
            headers["Host"] = grant.host_header
        started = time.monotonic()

        def finish(reason: str, *, status: int | None = None, size: int | None = None) -> None:
            if grant is not None:
                self._egress.record_outcome(  # type: ignore[union-attr]
                    grant,
                    status_code=status,
                    response_bytes=size,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    reason_code=reason,
                )

        attempts = 0
        while True:
            attempts += 1
            try:
                with self._client.stream(
                    method, request_url, headers=headers, json=json_body
                ) as response:
                    if response.status_code >= 400:
                        finish("http_error", status=response.status_code, size=0)
                        self._record_failure()
                        return None, "service_error"
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_bytes():
                        total += len(chunk)
                        if total > PAM_MAX_RESPONSE_BYTES:
                            finish("response_too_large", status=response.status_code, size=total)
                            self._record_failure()
                            return None, "invalid_response"
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    finish("completed", status=response.status_code, size=total)
                    break
            except httpx.ConnectTimeout:
                if attempts == 1:
                    continue
                finish("timeout")
                self._record_failure()
                return None, "timeout"
            except httpx.ConnectError:
                if attempts == 1:
                    continue
                finish("transport_error")
                self._record_failure()
                return None, "service_error"
            except httpx.TimeoutException:
                finish("timeout")
                self._record_failure()
                return None, "timeout"
            except httpx.HTTPError:
                finish("transport_error")
                self._record_failure()
                return None, "service_error"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._record_failure()
            return None, "invalid_response"
        if not isinstance(parsed, dict):
            self._record_failure()
            return None, "invalid_response"
        self._record_success()
        return {str(key): value for key, value in parsed.items()}, None

    def _check_version(self, body: dict[str, object]) -> bool:
        version = body.get("api_version")
        if version is None:
            return True
        if isinstance(version, bool) or not isinstance(version, int):
            return False
        return version == PAM_API_MAJOR

    # -- contract ---------------------------------------------------------
    def health(self) -> PamHealth:
        if not self._circuit_allows():
            return PamHealth(available=False, notice="circuit_open")
        body, notice = self._request_json("GET", "/v1/health")
        if body is None:
            return PamHealth(available=False, notice=notice or "service_error")
        if not self._check_version(body):
            self._version_supported = False
            return PamHealth(available=False, notice="unsupported_version")
        self._version_supported = True
        return PamHealth(available=True, notice="ok")

    def capabilities(self) -> PamHealth:
        if not self._circuit_allows():
            return PamHealth(available=False, notice="circuit_open")
        body, notice = self._request_json("GET", "/v1/capabilities")
        if body is None:
            return PamHealth(available=False, notice=notice or "service_error")
        if not self._check_version(body):
            self._version_supported = False
            return PamHealth(available=False, notice="unsupported_version")
        self._version_supported = True
        return PamHealth(available=True, notice="ok")

    def search(
        self,
        query: str,
        *,
        project_ids: tuple[str, ...] = (),
        top_k: int = 20,
        data_class: str = PAM_DATA_CLASS,
    ) -> PamSearchOutcome:
        try:
            self._authorize(data_class)
        except Exception:
            return PamSearchOutcome(status="consent_required", notice="consent_required")
        if data_class == "C3":
            return PamSearchOutcome(status="consent_required", notice="consent_required")
        if self._version_supported is False:
            return PamSearchOutcome(status="unavailable", notice="unsupported_version")
        if not self._circuit_allows():
            return PamSearchOutcome(status="unavailable", notice="circuit_open")
        if isinstance(top_k, bool) or not 1 <= top_k <= PAM_MAX_RESULTS:
            return PamSearchOutcome(status="unavailable", notice="invalid_response")
        payload: dict[str, object] = {
            "filters": {"kinds": ["incident"], "project_ids": list(project_ids)},
            "query": query,
            "top_k": top_k,
        }
        body, notice = self._request_json("POST", "/v1/search", json_body=payload)
        if body is None:
            return PamSearchOutcome(status="unavailable", notice=notice or "service_error")
        parsed = _parse_search_response(body, limit=top_k)
        if parsed is None:
            self._record_failure()
            return PamSearchOutcome(status="unavailable", notice="invalid_response")
        candidates, index_version = parsed
        return PamSearchOutcome(
            status="ok", notice=None, candidates=candidates, index_version=index_version
        )


def _parse_search_response(
    body: dict[str, object], *, limit: int
) -> tuple[tuple[PamCandidate, ...], str] | None:
    if set(body) != {"index_version", "results", "truncated"}:
        return None
    index_version = body.get("index_version")
    if not isinstance(index_version, str) or not _INDEX_VERSION_RE.fullmatch(index_version):
        return None
    if not isinstance(body.get("truncated"), bool):
        return None
    raw_results = body.get("results")
    if not isinstance(raw_results, list) or len(raw_results) > PAM_MAX_RESULTS:
        return None
    candidates: list[PamCandidate] = []
    for entry in raw_results:
        if not isinstance(entry, dict) or set(entry) != {
            "document_id",
            "score",
            "snippet",
            "metadata",
        }:
            return None
        document_id = entry.get("document_id")
        score = entry.get("score")
        snippet = entry.get("snippet")
        metadata = entry.get("metadata")
        if not isinstance(document_id, str) or not _DOCUMENT_ID_RE.fullmatch(document_id):
            return None
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return None
        if not math.isfinite(float(score)) or not 0.0 <= float(score) <= 1.0:
            return None
        if not isinstance(snippet, str) or len(snippet) > 500:
            return None
        if not isinstance(metadata, dict) or set(metadata) != {"kind"}:
            return None
        kind = metadata.get("kind")
        if kind not in {"incident", "solution", "finding"}:
            return None
        mapped = document_id.removeprefix("pam:")
        candidates.append(
            PamCandidate(
                document_id=document_id,
                incident_id=mapped if _INCIDENT_ID_RE.fullmatch(mapped) else None,
                score=float(score),
                kind=str(kind),
            )
        )
    candidates.sort(key=lambda item: (-item.score, item.document_id))
    return tuple(candidates[:limit]), index_version


def pam_status(
    config: PamConfig | None,
    *,
    consent_state: str,
) -> dict[str, object]:
    """Safe status surface for CLI/API: configured + consent state only."""
    if config is None:
        return {"configured": False, "consent": "not_configured", "notice": "not_configured"}
    return {"configured": True, "consent": consent_state, "notice": "configured"}
