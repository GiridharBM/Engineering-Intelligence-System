# SPDX-License-Identifier: Apache-2.0

"""Non-executing M4 skill package validation and quarantine.

A package is a ZIP archive containing a root ``SKILL.md`` (strict Agent
Skills-compatible frontmatter subset) and a strict ``eis-manifest.json``.
Every byte is untrusted: archives are inspected entry-by-entry (names,
types, counts, sizes, compression ratios), safe regular entries are copied
into a quarantine directory under the local data directory, and nothing is
ever executed, installed, fetched or imported. Validation stages:

- V1 archive safety (names/types/counts/sizes/bombs, duplicates/collisions)
- V2 SKILL.md encoding/frontmatter subset
- V3 EIS manifest schema
- V4 capability policy (allowlist; reserved/wildcard/unknown rejected)
- V5 cross-consistency (name match, entrypoint presence+containment)
- V6 quarantine extraction containment
- V7 trust classification (invalid / declarative / executable; all quarantined)
- V8 provenance persistence (registry row + atomic content-free audit)
- V9 report binding (deterministic report hash)

Reports and errors are content-free codes and counts only: no package text,
paths outside quarantine, or secrets are echoed. Packages never grant
capabilities (in particular `project.write` is reserved to the approval
gateway) and cannot be activated in this slice.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal, Protocol

from eis.core.project_roots import is_junction
from eis.core.project_scans import canonical_json_bytes

SKILL_PARSER_VERSION = "skill-md-v1"
VALIDATOR_VERSION = "skill-validator-v1"
MANIFEST_VERSION = "eis-skill-manifest-v1"
PROJECTION_TRUST_CLASSES = (
    "quarantined-invalid",
    "quarantined-declarative",
    "quarantined-executable",
)

MAX_PACKAGE_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 200
MAX_ENTRY_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
MAX_SKILL_MD_BYTES = 64 * 1024
MAX_FRONTMATTER_LINES = 64
MAX_CAPABILITIES = 20

TrustClass = Literal["quarantined-invalid", "quarantined-declarative", "quarantined-executable"]

REQUESTABLE_CAPABILITIES = frozenset(
    {
        "approval.request",
        "audit.read",
        "knowledge.read",
        "knowledge.write",
        "project.read",
        "project.verify",
        "security.scan",
        "skill.invoke",
        "tool.invoke",
    }
)
RESERVED_CAPABILITIES = frozenset(
    {
        "approval.grant",
        "net.egress",
        "policy.write",
        "project.write",
        "secret.read",
        "skill.grant_capability",
        "skill.install",
    }
)

_SKILL_ALLOWED_FIELDS = frozenset({"name", "description", "license", "compatibility"})
_SKILL_SECURITY_FIELDS = frozenset({"allowed-tools", "tools", "permissions", "capabilities"})
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,2}$")
_ENTRYPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,255}$")


class SkillPackageError(RuntimeError):
    """Content-free validation failure; packages stay quarantined."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class StageResult:
    stage: str
    status: Literal["pass", "fail"]
    code: str | None


@dataclass(frozen=True)
class ValidationReport:
    package_hash: str
    trust_class: TrustClass
    name: str | None
    version: str | None
    capabilities: tuple[str, ...]
    entrypoint_present: bool
    entry_count: int
    total_bytes: int
    stages: tuple[StageResult, ...]
    report_hash: str


@dataclass(frozen=True)
class PackageValidation:
    package_hash: str
    name: str | None
    version: str | None
    trust_class: TrustClass
    capabilities: tuple[str, ...]
    entrypoint_present: bool
    entrypoint: str | None
    entry_names: tuple[str, ...]
    entry_count: int
    total_bytes: int
    stages: tuple[StageResult, ...]
    report_hash: str


@dataclass(frozen=True)
class SkillPackageDraft:
    package_hash: str
    name: str | None
    version: str | None
    trust_class: TrustClass
    quarantine_relpath: str
    entry_count: int
    total_bytes: int
    capabilities: tuple[str, ...]
    stages: tuple[StageResult, ...]
    report_hash: str


@dataclass(frozen=True)
class SkillPackageRecord:
    package_id: str
    package_hash: str
    name: str | None
    version: str | None
    trust_class: TrustClass
    status: str
    quarantine_relpath: str
    parser_version: str
    validator_version: str
    entry_count: int
    total_bytes: int
    capabilities: tuple[str, ...]
    stages: tuple[StageResult, ...]
    report_hash: str
    created_at_ms: int


class SkillPackageStoreProtocol(Protocol):
    def record_package(
        self, draft: SkillPackageDraft, *, actor: str = "user"
    ) -> SkillPackageRecord: ...

    def get_package(self, package_id: str) -> SkillPackageRecord: ...

    def list_packages(self, *, limit: int = 20) -> tuple[SkillPackageRecord, ...]: ...


@dataclass(frozen=True)
class _ArchiveEntry:
    name: str
    is_dir: bool
    size: int
    compressed_size: int


def _stage(name: str, ok: bool, code: str | None = None) -> StageResult:
    return StageResult(stage=name, status="pass" if ok else "fail", code=None if ok else code)


def _hash_staged_file(path: Path, *, max_bytes: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(64 * 1024):
            total += len(chunk)
            if total > max_bytes:
                raise SkillPackageError("package_too_large")
            digest.update(chunk)
    return digest.hexdigest(), total


def _validate_entry_name(name: str) -> str | None:
    """Return a failure code for unsafe names, else None."""
    if not name or len(name) > 512 or "\x00" in name:
        return "unsafe_archive_entry"
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return "unsafe_archive_entry"
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return "unsafe_archive_entry"
    parts = PurePosixPath(name).parts
    if any(part in {"", ".", ".."} for part in parts):
        return "unsafe_archive_entry"
    return None


def _inspect_archive(data: bytes) -> tuple[list[_ArchiveEntry], str | None, int]:
    """Validate ZIP structure without extracting; returns entries + total."""
    import io

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, EOFError):
        return [], "invalid_archive", 0
    if len(infos) > MAX_ENTRIES:
        return [], "too_many_entries", 0
    entries: list[_ArchiveEntry] = []
    seen: set[str] = set()
    folded: dict[str, str] = {}
    total = 0
    with archive:
        for info in infos:
            # orig_filename preserves raw entry bytes (zipfile converts
            # backslashes to '/' in filename on Windows hosts).
            name = info.orig_filename
            code = _validate_entry_name(name)
            if code:
                return [], code, 0
            if name in seen:
                return [], "duplicate_entry", 0
            if name.casefold() in folded:
                return [], "case_collision", 0
            seen.add(name)
            folded[name.casefold()] = name
            if info.flag_bits & 0x1:
                return [], "encrypted_entry", 0
            mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(mode) if mode else 0
            is_dir = name.endswith("/") or file_type == stat.S_IFDIR
            if file_type == stat.S_IFLNK:
                return [], "symlink_entry", 0
            if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                return [], "special_file_entry", 0
            if info.file_size > MAX_ENTRY_BYTES:
                return [], "entry_too_large", 0
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                return [], "archive_too_large", 0
            if (
                not is_dir
                and info.file_size > 1024 * 1024
                and info.compress_size > 0
                and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO
            ):
                return [], "decompression_bomb", 0
            entries.append(
                _ArchiveEntry(
                    name=name,
                    is_dir=is_dir,
                    size=info.file_size,
                    compressed_size=info.compress_size,
                )
            )
    return entries, None, total


def _read_entry(data: bytes, wanted: str, *, max_bytes: int) -> bytes | None:
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo(wanted)
            with archive.open(info) as handle:
                content = handle.read(max_bytes + 1)
    except (KeyError, zipfile.BadZipFile, OSError, RuntimeError):
        return None
    return content if len(content) <= max_bytes else None


def parse_skill_md(content: bytes) -> tuple[str | None, str | None]:
    """Parse the strict Agent Skills frontmatter subset; returns (name, error)."""
    if len(content) > MAX_SKILL_MD_BYTES:
        return None, "skill_md_too_large"
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid_encoding"
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or lines[0] != "---":
        return None, "invalid_frontmatter"
    end = None
    for index, line in enumerate(lines[1:], start=1):
        if line == "---":
            end = index
            break
        if index > MAX_FRONTMATTER_LINES:
            return None, "invalid_frontmatter"
    if end is None:
        return None, "invalid_frontmatter"
    fields: dict[str, str] = {}
    for line in lines[1:end]:
        if not line or line.startswith(" "):
            return None, "invalid_frontmatter"
        key, separator, value = line.partition(":")
        if not separator or not key.strip() or key != key.strip():
            return None, "invalid_frontmatter"
        if key in fields:
            return None, "duplicate_field"
        if key in _SKILL_SECURITY_FIELDS:
            return None, "security_field_rejected"
        if key not in _SKILL_ALLOWED_FIELDS:
            return None, "unknown_field"
        cleaned = value.strip()
        if len(cleaned) > 1024 or cleaned.startswith(("|", ">", "[", "{", "&", "*")):
            return None, "invalid_frontmatter"
        fields[key] = cleaned
    name = fields.get("name", "")
    description = fields.get("description", "")
    if not _NAME_RE.fullmatch(name) or not description:
        return None, "invalid_frontmatter"
    return name, None


def parse_skill_md_body(content: bytes) -> str | None:
    """Return the trimmed instruction body after valid frontmatter, else None."""
    _name, error = parse_skill_md(content)
    if error is not None:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    end: int | None = None
    for index, line in enumerate(lines[1:], start=1):
        if line == "---":
            end = index
            break
    if end is None:
        return None
    body = "\n".join(lines[end + 1 :]).strip()
    return body or None


def _parse_manifest(
    content: bytes,
) -> tuple[dict[str, object] | None, str | None]:
    try:
        decoded = content.decode("utf-8")
        parsed = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "invalid_manifest"
    if not isinstance(parsed, dict):
        return None, "invalid_manifest"
    allowed = {"manifest_version", "name", "version", "capabilities", "entrypoint"}
    if set(parsed) - allowed or not {"manifest_version", "name", "version", "capabilities"} <= set(
        parsed
    ):
        return None, "invalid_manifest"
    if parsed.get("manifest_version") != MANIFEST_VERSION:
        return None, "unsupported_manifest_version"
    name = parsed.get("name")
    version = parsed.get("version")
    capabilities = parsed.get("capabilities")
    entrypoint = parsed.get("entrypoint")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        return None, "invalid_manifest"
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        return None, "invalid_manifest"
    if not isinstance(capabilities, list) or len(capabilities) > MAX_CAPABILITIES:
        return None, "invalid_manifest"
    if any(not isinstance(item, str) for item in capabilities):
        return None, "invalid_manifest"
    if len(set(capabilities)) != len(capabilities):
        return None, "duplicate_capability"
    if entrypoint is not None and (
        not isinstance(entrypoint, str) or not _ENTRYPOINT_RE.fullmatch(entrypoint)
    ):
        return None, "invalid_entrypoint"
    return parsed, None


def validate_capabilities(capabilities: list[str]) -> str | None:
    """Return the first policy failure code for requested capabilities."""
    for capability in capabilities:
        if "*" in capability or not _CAPABILITY_RE.fullmatch(capability):
            return "wildcard_capability"
        if capability in RESERVED_CAPABILITIES or capability.startswith("net.egress"):
            return "reserved_capability"
        if capability not in REQUESTABLE_CAPABILITIES:
            return "unsupported_capability"
    return None


def _ensure_quarantine_base(base: Path) -> Path:
    if base.exists():
        if base.is_symlink() or is_junction(base) or not base.is_dir():
            raise SkillPackageError("quarantine_unavailable")
        return base.resolve()
    base.mkdir(parents=True)
    return base.resolve()


def _extract_safe_entries(data: bytes, entries: list[_ArchiveEntry], dest: Path) -> bool:
    """Extract only pre-validated regular entries beneath dest."""
    import io

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        return False
    with archive:
        for entry in entries:
            if entry.is_dir:
                continue
            target = dest.joinpath(*PurePosixPath(entry.name).parts)
            if dest.resolve() not in target.resolve().parents:
                return False
            try:
                with archive.open(entry.name) as handle:
                    content = handle.read(entry.size + 1)
            except (KeyError, OSError, RuntimeError):
                return False
            if len(content) != entry.size:
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            if _is_link(target):
                return False
            target.write_bytes(content)
    return True


def _is_link(path: Path) -> bool:
    return path.is_symlink() or is_junction(path)


def _report_hash(
    *,
    package_hash: str,
    trust: str,
    stages: tuple[StageResult, ...],
    name: str | None,
    version: str | None,
    capabilities: tuple[str, ...],
) -> str:
    document: dict[str, object] = {
        "capabilities": list(capabilities),
        "name": name,
        "package_hash": package_hash,
        "parser_version": SKILL_PARSER_VERSION,
        "stages": [
            {"code": stage.code, "stage": stage.stage, "status": stage.status} for stage in stages
        ],
        "trust_class": trust,
        "validator_version": VALIDATOR_VERSION,
        "version": version,
    }
    return hashlib.sha256(canonical_json_bytes(document)).hexdigest()


def _evaluate_package(
    data: bytes,
    package_hash: str,
    entries: list[_ArchiveEntry],
    archive_error: str | None,
    total_bytes: int,
    stage_v6: StageResult,
) -> PackageValidation:
    stage_v1 = _stage("V1-archive", archive_error is None, archive_error)

    skill_name: str | None = None
    skill_error: str | None = None
    entry_names = {entry.name for entry in entries}
    if archive_error is not None:
        skill_error = "archive_invalid"
    elif "SKILL.md" not in entry_names:
        skill_error = "missing_skill_md"
    else:
        content = _read_entry(data, "SKILL.md", max_bytes=MAX_SKILL_MD_BYTES)
        if content is None:
            skill_error = "skill_md_too_large"
        else:
            skill_name, skill_error = parse_skill_md(content)
    stage_v2 = _stage("V2-skill-md", skill_error is None, skill_error)

    manifest: dict[str, object] | None = None
    manifest_error: str | None = None
    capabilities: tuple[str, ...] = ()
    if archive_error is not None:
        manifest_error = "archive_invalid"
    elif "eis-manifest.json" not in entry_names:
        manifest_error = "missing_manifest"
    else:
        content = _read_entry(data, "eis-manifest.json", max_bytes=MAX_SKILL_MD_BYTES)
        if content is None:
            manifest_error = "invalid_manifest"
        else:
            manifest, manifest_error = _parse_manifest(content)
            if manifest is not None:
                raw_caps = manifest["capabilities"]
                capabilities = (
                    tuple(sorted(str(item) for item in raw_caps))
                    if isinstance(raw_caps, list)
                    else ()
                )
    stage_v3 = _stage("V3-manifest", manifest_error is None, manifest_error)

    capability_error = validate_capabilities(list(capabilities)) if manifest else None
    if archive_error is not None:
        capability_error = capability_error or "archive_invalid"
    stage_v4 = _stage("V4-capabilities", capability_error is None, capability_error)

    consistency_error: str | None = None
    entrypoint_present = False
    entrypoint_value: str | None = None
    if manifest is None or skill_name is None:
        consistency_error = "archive_invalid" if archive_error else "incomplete_inputs"
    elif manifest.get("name") != skill_name:
        consistency_error = "name_mismatch"
    else:
        entrypoint = manifest.get("entrypoint")
        if entrypoint is not None:
            entrypoint_present = True
            if isinstance(entrypoint, str):
                entrypoint_value = entrypoint
            if entrypoint not in entry_names:
                consistency_error = "missing_entrypoint"
    stage_v5 = _stage("V5-consistency", consistency_error is None, consistency_error)

    if (
        archive_error is not None
        or skill_error
        or manifest_error
        or capability_error
        or consistency_error
        or stage_v6.status == "fail"
    ):
        trust: TrustClass = "quarantined-invalid"
    elif entrypoint_present:
        trust = "quarantined-executable"
    else:
        trust = "quarantined-declarative"
    manifest_name = manifest.get("name") if manifest else skill_name
    manifest_version_value = manifest.get("version") if manifest else None
    clean_name = manifest_name if isinstance(manifest_name, str) else None
    clean_version = manifest_version_value if isinstance(manifest_version_value, str) else None
    # V8 is evidenced by this row's persistence; it is included in the
    # bound report and only observable if record_package succeeds.
    stages_all = (
        stage_v1,
        stage_v2,
        stage_v3,
        stage_v4,
        stage_v5,
        stage_v6,
        _stage("V7-trust", True),
        _stage("V8-persist", True),
        _stage("V9-report", True),
    )
    report_hash = _report_hash(
        package_hash=package_hash,
        trust=trust,
        stages=stages_all,
        name=clean_name,
        version=clean_version,
        capabilities=capabilities,
    )
    return PackageValidation(
        package_hash=package_hash,
        name=clean_name,
        version=clean_version,
        trust_class=trust,
        capabilities=capabilities,
        entrypoint_present=entrypoint_present,
        entrypoint=entrypoint_value,
        entry_names=tuple(entry.name for entry in entries),
        entry_count=len(entries),
        total_bytes=total_bytes,
        stages=stages_all,
        report_hash=report_hash,
    )


def validate_package_bytes(data: bytes) -> PackageValidation:
    """Validate an in-memory package archive without extracting or persisting it."""
    if len(data) > MAX_PACKAGE_BYTES:
        raise SkillPackageError("package_too_large")
    package_hash = hashlib.sha256(data).hexdigest()
    entries, archive_error, total_bytes = _inspect_archive(data)
    readable = archive_error is None
    if readable:
        for entry in entries:
            if entry.is_dir:
                continue
            content = _read_entry(data, entry.name, max_bytes=MAX_ENTRY_BYTES)
            if content is None or len(content) != entry.size:
                readable = False
                break
    stage_v6 = _stage(
        "V6-quarantine",
        readable or not entries,
        None if readable or not entries else "extraction_failed",
    )
    return _evaluate_package(data, package_hash, entries, archive_error, total_bytes, stage_v6)


def quarantine_and_validate(
    package_path: Path,
    quarantine_base: Path,
    store: SkillPackageStoreProtocol,
    *,
    actor: str = "user",
) -> tuple[SkillPackageRecord, ValidationReport]:
    """Copy a package into quarantine, validate it inertly, record provenance."""
    if not package_path.is_file() or _is_link(package_path):
        raise SkillPackageError("package_unavailable")
    package_hash, _size = _hash_staged_file(package_path, max_bytes=MAX_PACKAGE_BYTES)
    data = package_path.read_bytes()
    if len(data) > MAX_PACKAGE_BYTES:
        raise SkillPackageError("package_too_large")

    base = _ensure_quarantine_base(quarantine_base)
    relpath = f"{package_hash[:16]}-{uuid.uuid4().hex[:8]}"
    dest = base / relpath
    dest.mkdir()
    committed = False
    try:
        (dest / "package.zip").write_bytes(data)
        entries, archive_error, total_bytes = _inspect_archive(data)
        extracted = False
        if entries:
            extracted = _extract_safe_entries(data, entries, dest / "files")
        stage_v6 = _stage(
            "V6-quarantine",
            extracted or not entries,
            None if extracted or not entries else "extraction_failed",
        )
        validation = _evaluate_package(
            data, package_hash, entries, archive_error, total_bytes, stage_v6
        )
        draft = SkillPackageDraft(
            package_hash=package_hash,
            name=validation.name,
            version=validation.version,
            trust_class=validation.trust_class,
            quarantine_relpath=relpath,
            entry_count=validation.entry_count,
            total_bytes=validation.total_bytes,
            capabilities=validation.capabilities,
            stages=validation.stages,
            report_hash=validation.report_hash,
        )
        record = store.record_package(draft, actor=actor)
        committed = True
        if record.quarantine_relpath != relpath:
            shutil.rmtree(dest, ignore_errors=True)
        report = ValidationReport(
            package_hash=package_hash,
            trust_class=validation.trust_class,
            name=draft.name,
            version=draft.version,
            capabilities=validation.capabilities,
            entrypoint_present=validation.entrypoint_present,
            entry_count=validation.entry_count,
            total_bytes=validation.total_bytes,
            stages=validation.stages,
            report_hash=validation.report_hash,
        )
        return record, report
    except BaseException:
        if not committed:
            shutil.rmtree(dest, ignore_errors=True)
        raise


@dataclass(frozen=True)
class ActiveVersionRecord:
    skill_name: str
    package_id: str
    package_hash: str
    version: str
    status: Literal["active", "deactivated", "revoked"]
    created_at_ms: int
    updated_at_ms: int


_PACKAGE_ID_RE = re.compile(r"^pkg_[0-9a-f]{32}$")
_PACKAGE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class SkillActivationStore(Protocol):
    def get_package(self, package_id: str) -> SkillPackageRecord: ...

    def get_package_by_hash(self, package_hash: str) -> SkillPackageRecord: ...

    def set_active_pointer(
        self,
        *,
        skill_name: str,
        package_id: str,
        package_hash: str,
        version: str,
        actor: str = "user",
    ) -> ActiveVersionRecord: ...

    def clear_pointer(
        self, skill_name: str, *, status: Literal["deactivated", "revoked"], actor: str = "user"
    ) -> ActiveVersionRecord: ...

    def get_active_pointer(self, skill_name: str) -> ActiveVersionRecord | None: ...

    def list_pointers(self, *, limit: int = 100) -> tuple[ActiveVersionRecord, ...]: ...


def resolve_package_record(store: SkillActivationStore, identifier: str) -> SkillPackageRecord:
    """Resolve a package by registry ID or hash only; never by path."""
    if _PACKAGE_ID_RE.fullmatch(identifier):
        return store.get_package(identifier)
    if _PACKAGE_HASH_RE.fullmatch(identifier):
        return store.get_package_by_hash(identifier)
    raise SkillPackageError("invalid_identifier")


def activate_skill(
    store: SkillActivationStore,
    identifier: str,
    *,
    actor: str = "user",
) -> ActiveVersionRecord:
    """Point a skill name at one validated declarative package version."""
    package = resolve_package_record(store, identifier)
    if package.trust_class == "quarantined-executable":
        raise SkillPackageError("activation_denied_executable")
    if package.trust_class != "quarantined-declarative" or package.status != "quarantined":
        raise SkillPackageError("activation_denied_invalid")
    if not package.name or not package.version:
        raise SkillPackageError("activation_denied_invalid")
    return store.set_active_pointer(
        skill_name=package.name,
        package_id=package.package_id,
        package_hash=package.package_hash,
        version=package.version,
        actor=actor,
    )


def deactivate_skill(
    store: SkillActivationStore, skill_name: str, *, actor: str = "user"
) -> ActiveVersionRecord:
    """Remove the active pointer by deactivation (effective next lookup)."""
    if not _NAME_RE.fullmatch(skill_name):
        raise SkillPackageError("invalid_identifier")
    return store.clear_pointer(skill_name, status="deactivated", actor=actor)


def revoke_skill(
    store: SkillActivationStore, skill_name: str, *, actor: str = "user"
) -> ActiveVersionRecord:
    """Remove the active pointer by revocation (effective next lookup)."""
    if not _NAME_RE.fullmatch(skill_name):
        raise SkillPackageError("invalid_identifier")
    return store.clear_pointer(skill_name, status="revoked", actor=actor)
