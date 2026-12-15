# SPDX-License-Identifier: Apache-2.0

"""Versioned M3 incident knowledge contracts and signature normalization.

Incident text (title, symptoms, captured errors, root cause, proposed
solution) is classified private local data: it is normalized deterministically,
stored only in the local database, never written to audit payloads, never
printed by default CLI output, and never sent to an external provider in this
slice. Error codes and audit metadata are content-free codes/hashes/counts.

Normalization v1 (``incident-norm-v1``):
1. Unicode NFC composition.
2. CRLF/CR line endings become LF.
3. Trailing spaces/tabs are stripped from each line.
4. Runs of 3+ newlines collapse to 2 (at most one blank line).
5. Leading/trailing blank lines are removed.

Control characters other than LF/TAB, DEL, lone surrogates and oversized or
empty-after-normalization inputs are rejected with content-free error codes.
Signatures (``incident-sig-v1``) hash the normalized title/symptom/error text
and error code, never the root-cause/solution text, so the same failure keeps
its signature when a different fix is proposed. Incident text is untrusted
data and is never executed.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Literal, Protocol

from eis.core.project_roots import ProjectRootRepository
from eis.core.project_scans import ProjectScanError, canonical_json_bytes, validate_project_id

INCIDENT_NORM_VERSION = "incident-norm-v1"
INCIDENT_SIGNATURE_VERSION = "incident-sig-v1"
MAX_TITLE_CHARS = 512
MAX_TEXT_CHARS = 8000
MAX_ERROR_CODE_CHARS = 64

IncidentState = Literal["hypothesised", "verified"]
VerificationMethod = Literal["manual_review", "test_run", "execution"]

_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class IncidentError(RuntimeError):
    """Raised with a stable, content-free error code; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class IncidentDraft:
    project_id: str | None
    title_norm: str
    symptom_norm: str
    error_norm: str | None
    root_cause_norm: str | None
    solution_norm: str | None
    error_code: str | None
    signature_hash: str
    signature_version: str
    norm_version: str
    creator: str


@dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    project_id: str | None
    title_norm: str
    symptom_norm: str
    error_norm: str | None
    root_cause_norm: str | None
    solution_norm: str | None
    error_code: str | None
    signature_hash: str
    signature_version: str
    norm_version: str
    state: IncidentState
    creator: str
    created_at_ms: int
    updated_at_ms: int


@dataclass(frozen=True)
class VerificationDraft:
    incident_id: str
    method: VerificationMethod
    evidence_hash: str | None
    verifier: str


@dataclass(frozen=True)
class VerificationRecord:
    verification_id: str
    incident_id: str
    method: VerificationMethod
    evidence_hash: str | None
    verifier: str
    created_at_ms: int


@dataclass(frozen=True)
class IncidentSearchHit:
    record: IncidentRecord
    rank: float


MAX_SEARCH_CHARS = 512
MAX_SEARCH_TERMS = 16
MAX_SEARCH_TERM_CHARS = 64
SEARCH_TIMEOUT_SECONDS = 5.0
_SEARCH_OPERATOR_WORDS = frozenset({"and", "or", "not", "near"})


def build_fts_query(raw_query: str) -> str:
    """Translate untrusted search text into a safe FTS5 MATCH expression.

    Grammar (incident-search-v1): 1-16 whitespace-separated literal terms of
    letters/digits/`_`/`-` (each ≤64 chars, query ≤512 chars), combined with
    explicit AND of double-quoted phrases. FTS operators, quotes, colons,
    asterisks, parentheses and column filters are rejected, never passed
    through. Matching is unicode61 tokenization (case-insensitive,
    diacritic-insensitive).
    """
    if not isinstance(raw_query, str) or len(raw_query) > MAX_SEARCH_CHARS or not raw_query.strip():
        raise IncidentError("invalid_search_query")
    terms = raw_query.split()
    if len(terms) > MAX_SEARCH_TERMS:
        raise IncidentError("invalid_search_query")
    for term in terms:
        if len(term) > MAX_SEARCH_TERM_CHARS or term.casefold() in _SEARCH_OPERATOR_WORDS:
            raise IncidentError("invalid_search_query")
        if any(not (character.isalnum() or character in "_-") for character in term):
            raise IncidentError("invalid_search_query")
    return " AND ".join(f'"{term}"' for term in terms)


def search_incident_knowledge(
    store: IncidentStoreProtocol,
    query: str,
    *,
    project_id: str | None = None,
    limit: int = 20,
) -> tuple[IncidentSearchHit, ...]:
    """Bounded local search; project scope is a filter, never a path lookup."""
    fts_query = build_fts_query(query)
    scope: str | None = None
    if project_id is not None:
        try:
            scope = validate_project_id(project_id)
        except ProjectScanError:
            raise IncidentError("invalid_project_id") from None
    return store.search_incidents(fts_query, project_id=scope, limit=limit)


class IncidentStoreProtocol(Protocol):
    def add_incident(self, draft: IncidentDraft, *, actor: str = "user") -> IncidentRecord: ...

    def record_verification(
        self, draft: VerificationDraft, *, actor: str = "user"
    ) -> IncidentRecord: ...

    def get_incident(self, incident_id: str) -> IncidentRecord: ...

    def list_incidents(
        self, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[IncidentRecord, ...]: ...

    def list_verifications(self, incident_id: str) -> tuple[VerificationRecord, ...]: ...

    def search_incidents(
        self, fts_query: str, *, project_id: str | None = None, limit: int = 20
    ) -> tuple[IncidentSearchHit, ...]: ...

    def verify_index(self) -> bool: ...


def normalize_incident_text(value: str, *, max_chars: int) -> str:
    """Normalize one incident text field under incident-norm-v1."""
    if not isinstance(value, str) or len(value) > max_chars:
        raise IncidentError("invalid_incident_text")
    for character in value:
        code = ord(character)
        if (code < 32 and character not in {"\n", "\r", "\t"}) or code == 127:
            raise IncidentError("invalid_incident_text")
        if 0xD800 <= code <= 0xDFFF:
            raise IncidentError("invalid_incident_text")
    text = unicodedata.normalize("NFC", value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip(" \t") for line in text.split("\n")]
    collapsed: list[str] = []
    blank_run = 0
    for line in lines:
        if line == "":
            blank_run += 1
            if blank_run > 1:
                continue
        else:
            blank_run = 0
        collapsed.append(line)
    while collapsed and collapsed[0] == "":
        collapsed.pop(0)
    while collapsed and collapsed[-1] == "":
        collapsed.pop()
    result = "\n".join(collapsed)
    if not result or len(result) > max_chars:
        raise IncidentError("invalid_incident_text")
    return result


def validate_error_code(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_ERROR_CODE_CHARS or not _ERROR_CODE_RE.fullmatch(cleaned):
        raise IncidentError("invalid_error_code")
    return cleaned


def compute_signature(
    *,
    title_norm: str,
    symptom_norm: str,
    error_norm: str | None,
    error_code: str | None,
) -> str:
    """Compute the incident-sig-v1 hash over normalized signal fields."""
    document: dict[str, object] = {
        "error_code": error_code or "",
        "error_norm": error_norm or "",
        "symptom_norm": symptom_norm,
        "title_norm": title_norm,
        "v": INCIDENT_SIGNATURE_VERSION,
    }
    try:
        encoded = canonical_json_bytes(document)
    except (TypeError, ValueError):
        raise IncidentError("invalid_incident_text") from None
    return hashlib.sha256(encoded).hexdigest()


def verify_signature(record: IncidentRecord) -> bool:
    """Recompute a stored signature; unknown versions fail closed."""
    if record.signature_version != INCIDENT_SIGNATURE_VERSION:
        raise IncidentError("incident_signature_unsupported")
    if record.norm_version != INCIDENT_NORM_VERSION:
        raise IncidentError("incident_signature_unsupported")
    return (
        compute_signature(
            title_norm=record.title_norm,
            symptom_norm=record.symptom_norm,
            error_norm=record.error_norm,
            error_code=record.error_code,
        )
        == record.signature_hash
    )


def _optional_text(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return normalize_incident_text(value, max_chars=MAX_TEXT_CHARS)


def build_incident_draft(
    *,
    title: str,
    symptoms: str,
    error_text: str | None = None,
    root_cause: str | None = None,
    solution: str | None = None,
    error_code: str | None = None,
    project_id: str | None = None,
    creator: str = "user",
) -> IncidentDraft:
    """Validate/normalize raw incident fields into a storable draft."""
    cleaned_code = validate_error_code(error_code)
    title_norm = normalize_incident_text(title, max_chars=MAX_TITLE_CHARS)
    symptom_norm = normalize_incident_text(symptoms, max_chars=MAX_TEXT_CHARS)
    error_norm = _optional_text(error_text)
    signature = compute_signature(
        title_norm=title_norm,
        symptom_norm=symptom_norm,
        error_norm=error_norm,
        error_code=cleaned_code,
    )
    cleaned_project_id: str | None = None
    if project_id is not None:
        try:
            cleaned_project_id = validate_project_id(project_id)
        except ProjectScanError:
            raise IncidentError("invalid_project_id") from None
    return IncidentDraft(
        project_id=cleaned_project_id,
        title_norm=title_norm,
        symptom_norm=symptom_norm,
        error_norm=error_norm,
        root_cause_norm=_optional_text(root_cause),
        solution_norm=_optional_text(solution),
        error_code=cleaned_code,
        signature_hash=signature,
        signature_version=INCIDENT_SIGNATURE_VERSION,
        norm_version=INCIDENT_NORM_VERSION,
        creator=creator,
    )


def create_incident(
    repository: ProjectRootRepository,
    store: IncidentStoreProtocol,
    *,
    title: str,
    symptoms: str,
    error_text: str | None = None,
    root_cause: str | None = None,
    solution: str | None = None,
    error_code: str | None = None,
    project_id: str | None = None,
    creator: str = "user",
    actor: str = "user",
) -> IncidentRecord:
    """Capture one incident, optionally bound to a registered project ID."""
    draft = build_incident_draft(
        title=title,
        symptoms=symptoms,
        error_text=error_text,
        root_cause=root_cause,
        solution=solution,
        error_code=error_code,
        project_id=project_id,
        creator=creator,
    )
    if draft.project_id is not None and repository.get(draft.project_id) is None:
        raise IncidentError("project_not_found")
    return store.add_incident(draft, actor=actor)


def validate_evidence_hash(value: str | None, method: VerificationMethod) -> str | None:
    """Run/execution verification requires a recorded evidence hash."""
    if method in {"test_run", "execution"} and not value:
        raise IncidentError("verification_evidence_required")
    if value is None:
        return None
    if not _HASH_RE.fullmatch(value):
        raise IncidentError("invalid_evidence_hash")
    return value


def record_incident_verification(
    store: IncidentStoreProtocol,
    incident_id: str,
    *,
    method: VerificationMethod,
    evidence_hash: str | None = None,
    verifier: str = "user",
    actor: str = "user",
) -> IncidentRecord:
    """Record verification evidence; only then may state become verified."""
    if method not in {"manual_review", "test_run", "execution"}:
        raise IncidentError("invalid_verification_method")
    draft = VerificationDraft(
        incident_id=incident_id,
        method=method,
        evidence_hash=validate_evidence_hash(evidence_hash, method),
        verifier=verifier,
    )
    return store.record_verification(draft, actor=actor)
