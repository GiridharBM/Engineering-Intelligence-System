# SPDX-License-Identifier: Apache-2.0

"""Bounded, content-aware parsing for a narrow M2 manifest allowlist.

Only files already admitted by the bounded walker and named in the explicit
allowlist below are opened, through `safe_access.read_file`. Parsers use
Python's standard JSON/TOML implementations plus a strict line subset for
`go.mod`/`requirements.txt`. They never execute package managers, build tools,
hooks or project code, and never use the network. Results contain validated
dependency names/versions, fixed field names, relative provenance and a
content hash; raw text, scripts, URLs, absolute paths and credentials are
never returned.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
import tomllib
from dataclasses import dataclass
from typing import Literal, cast

from eis.core.project_roots import ProjectRootRecord, ProjectRootRepository
from eis.core.repo_walker import WalkConfig, WalkError, WalkResult, walk_project
from eis.core.safe_access import SafeAccessError, read_file, verify_root

PARSER_VERSION = "manifest-parse-v1"
MAX_MANIFESTS_TO_PARSE = 100
MAX_MANIFEST_BYTES_PER_FILE = 1_048_576
MAX_MANIFEST_TOTAL_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_TIMEOUT_SECONDS = 10.0
MAX_DEPENDENCIES_PER_FILE = 1_000
MAX_DEPENDENCY_NAME_CHARS = 128
MAX_VERSION_CHARS = 64
MAX_PARSE_DEPTH = 32

ManifestFormat = Literal[
    "npm",
    "npm_lock",
    "python_project",
    "pip_requirements",
    "cargo",
    "cargo_lock",
    "go_mod",
]
DependencyKind = Literal["runtime", "development", "build", "optional", "lock"]
ManifestLimitReason = Literal["manifest_count", "total_bytes", "time", "dependencies"]
ManifestIssueCode = Literal[
    "manifest_too_large",
    "manifest_read_failed",
    "manifest_encoding_invalid",
    "manifest_invalid",
    "manifest_duplicate_key",
    "manifest_too_deep",
    "manifest_unsupported_version",
    "manifest_invalid_dependency",
    "manifest_unsupported",
]

_SUPPORTED_FILENAMES: dict[str, ManifestFormat] = {
    "package.json": "npm",
    "package-lock.json": "npm_lock",
    "pyproject.toml": "python_project",
    "requirements.txt": "pip_requirements",
    "cargo.toml": "cargo",
    "cargo.lock": "cargo_lock",
    "go.mod": "go_mod",
}

_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_CARGO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*[A-Za-z0-9]$|^[A-Za-z0-9]$")
_PEOPLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_VERSION_RE = re.compile(r"^(?:\*|[A-Za-z0-9^~*<>=!][A-Za-z0-9.+^~*<>=!|\- ]*)$")
_GO_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+(?:\.[0-9]+)?$")


@dataclass(frozen=True)
class ManifestParserConfig:
    """Per-invocation bounds enforced before any manifest is parsed."""

    max_files: int = 20
    max_bytes_per_file: int = 262_144
    max_total_bytes: int = 1_048_576
    timeout_seconds: float = 2.0
    max_dependencies_per_file: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.max_files <= MAX_MANIFESTS_TO_PARSE:
            raise ValueError("max_files is outside the supported range")
        if not 1024 <= self.max_bytes_per_file <= MAX_MANIFEST_BYTES_PER_FILE:
            raise ValueError("max_bytes_per_file is outside the supported range")
        if not 1024 <= self.max_total_bytes <= MAX_MANIFEST_TOTAL_BYTES:
            raise ValueError("max_total_bytes is outside the supported range")
        if not math.isfinite(self.timeout_seconds) or not (
            0 < self.timeout_seconds <= MAX_MANIFEST_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds is outside the supported range")
        if not 1 <= self.max_dependencies_per_file <= MAX_DEPENDENCIES_PER_FILE:
            raise ValueError("max_dependencies_per_file is outside the supported range")


@dataclass(frozen=True)
class ManifestDependency:
    name: str
    version: str | None
    kind: DependencyKind


@dataclass(frozen=True)
class ParsedManifest:
    format: ManifestFormat
    parser_version: str
    path: str
    content_sha256: str
    declared_version: str | None
    fields: tuple[str, ...]
    dependencies: tuple[ManifestDependency, ...]
    dependency_count: int
    dependencies_truncated: bool


@dataclass(frozen=True)
class ManifestIssue:
    path: str
    code: ManifestIssueCode


@dataclass(frozen=True)
class ManifestParseResult:
    project_id: str
    parser_version: str
    manifests: tuple[ParsedManifest, ...]
    issues: tuple[ManifestIssue, ...]
    scan_truncated: bool
    scan_limit_reason: str | None
    truncated: bool
    limit_reason: ManifestLimitReason | None
    case_collisions: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class _ParsedData:
    declared_version: str | None
    fields: tuple[str, ...]
    dependencies: tuple[ManifestDependency, ...]
    dependency_count: int


class _ManifestIssue(Exception):
    def __init__(self, code: ManifestIssueCode) -> None:
        super().__init__(code)
        self.code = code


def parse_project_manifests(
    repository: ProjectRootRepository,
    project_id: str,
    *,
    walk_config: WalkConfig | None = None,
    parser_config: ManifestParserConfig | None = None,
) -> ManifestParseResult:
    """Parse allowlisted manifests admitted by one registered project's walk."""
    record = repository.get(project_id)
    if record is None:
        raise WalkError("project_unavailable")
    walk = walk_project(repository, project_id, walk_config)
    return parse_walk_manifests(record, walk, parser_config)


def parse_walk_manifests(
    record: ProjectRootRecord,
    walk: WalkResult,
    parser_config: ManifestParserConfig | None = None,
) -> ManifestParseResult:
    """Parse allowlisted entries from an existing bounded walk result."""
    config = parser_config or ManifestParserConfig()
    _verify(record)

    typed_candidates = [
        (item.path, item.size, format_name)
        for item in walk.files
        if (format_name := _supported_format(item.path)) is not None
    ]
    typed_candidates.sort(key=lambda item: (item[0].casefold(), item[0]))

    limit_reason: ManifestLimitReason | None = None
    truncated = False
    if len(typed_candidates) > config.max_files:
        typed_candidates = typed_candidates[: config.max_files]
        truncated = True
        limit_reason = "manifest_count"

    manifests: list[ParsedManifest] = []
    issues: list[ManifestIssue] = []
    total_bytes = 0
    deadline = time.monotonic() + config.timeout_seconds

    for path, size, manifest_format in typed_candidates:
        if time.monotonic() >= deadline:
            truncated = True
            limit_reason = limit_reason or "time"
            break
        if size > config.max_bytes_per_file:
            issues.append(ManifestIssue(path, "manifest_too_large"))
            continue
        if total_bytes + size > config.max_total_bytes:
            truncated = True
            limit_reason = limit_reason or "total_bytes"
            break
        try:
            data = read_file(record, path, config.max_bytes_per_file)
        except SafeAccessError as exc:
            if exc.code in {"project_unavailable", "project_root_replaced"}:
                raise WalkError(exc.code) from None
            issues.append(ManifestIssue(path, "manifest_read_failed"))
            continue
        total_bytes += len(data)
        if total_bytes > config.max_total_bytes:
            truncated = True
            limit_reason = limit_reason or "total_bytes"
            break
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(ManifestIssue(path, "manifest_encoding_invalid"))
            continue
        try:
            parsed = _parse_manifest(manifest_format, text)
        except _ManifestIssue as exc:
            issues.append(ManifestIssue(path, exc.code))
            continue
        except RecursionError:
            issues.append(ManifestIssue(path, "manifest_too_deep"))
            continue

        dependencies, dependencies_truncated = _bounded_dependencies(
            parsed.dependencies,
            config.max_dependencies_per_file,
        )
        if dependencies_truncated:
            truncated = True
            limit_reason = limit_reason or "dependencies"
        manifests.append(
            ParsedManifest(
                format=manifest_format,
                parser_version=PARSER_VERSION,
                path=path,
                content_sha256=hashlib.sha256(data).hexdigest(),
                declared_version=parsed.declared_version,
                fields=parsed.fields,
                dependencies=dependencies,
                dependency_count=parsed.dependency_count,
                dependencies_truncated=dependencies_truncated,
            )
        )

    _verify(record)
    manifests.sort(key=lambda item: (item.path.casefold(), item.path))
    issues.sort(key=lambda item: (item.path.casefold(), item.path))
    return ManifestParseResult(
        project_id=walk.project_id,
        parser_version=PARSER_VERSION,
        manifests=tuple(manifests),
        issues=tuple(issues),
        scan_truncated=walk.truncated,
        scan_limit_reason=walk.limit_reason,
        truncated=truncated,
        limit_reason=limit_reason,
        case_collisions=walk.case_collisions,
    )


def _verify(record: ProjectRootRecord) -> None:
    try:
        verify_root(record)
    except SafeAccessError as exc:
        raise WalkError(exc.code) from None


def supported_manifest_format(path: str) -> ManifestFormat | None:
    """Return the allowlisted format for a relative path, or None."""
    return _supported_format(path)


def _supported_format(path: str) -> ManifestFormat | None:
    basename = path.rsplit("/", 1)[-1].casefold()
    return _SUPPORTED_FILENAMES.get(basename)


def _parse_manifest(manifest_format: ManifestFormat, text: str) -> _ParsedData:
    try:
        if manifest_format == "npm":
            return _parse_npm(_load_json(text))
        if manifest_format == "npm_lock":
            return _parse_npm_lock(_load_json(text))
        if manifest_format == "python_project":
            return _parse_pyproject(_load_toml(text))
        if manifest_format == "cargo":
            return _parse_cargo(_load_toml(text))
        if manifest_format == "cargo_lock":
            return _parse_cargo_lock(_load_toml(text))
        if manifest_format == "go_mod":
            return _parse_go_mod(text)
        return _parse_requirements(text)
    except RecursionError:
        raise _ManifestIssue("manifest_too_deep") from None


def _load_json(text: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise _ManifestIssue("manifest_duplicate_key")
            result[key] = value
        return result

    try:
        value = json.loads(text, object_pairs_hook=reject_duplicates)
    except _ManifestIssue:
        raise
    except RecursionError:
        raise _ManifestIssue("manifest_too_deep") from None
    except json.JSONDecodeError:
        raise _ManifestIssue("manifest_invalid") from None
    if not isinstance(value, dict):
        raise _ManifestIssue("manifest_invalid")
    result = cast(dict[str, object], value)
    _check_depth(result)
    return result


def _load_toml(text: str) -> dict[str, object]:
    try:
        value = tomllib.loads(text)
    except RecursionError:
        raise _ManifestIssue("manifest_too_deep") from None
    except tomllib.TOMLDecodeError as exc:
        message = str(exc).casefold()
        code: ManifestIssueCode = (
            "manifest_duplicate_key"
            if any(word in message for word in ("duplicate", "twice", "redefine", "overwrite"))
            else "manifest_invalid"
        )
        raise _ManifestIssue(code) from None
    _check_depth(value)
    return value


def _check_depth(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_PARSE_DEPTH:
            raise _ManifestIssue("manifest_too_deep")
        if isinstance(current, dict):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)


def _parse_npm(data: dict[str, object]) -> _ParsedData:
    dependencies: list[ManifestDependency] = []
    fields: list[str] = []
    sections = (
        ("dependencies", "runtime"),
        ("devDependencies", "development"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "runtime"),
    )
    for field, kind in sections:
        if field not in data:
            continue
        fields.append(field)
        values = _mapping(data[field])
        for raw_name, raw_version in values.items():
            name = _npm_name(raw_name)
            if not isinstance(raw_version, str):
                raise _ManifestIssue("manifest_invalid_dependency")
            dependencies.append(
                ManifestDependency(
                    name=name,
                    version=_version(raw_version),
                    kind=cast(DependencyKind, kind),
                )
            )
    declared = _declared_version(data.get("version")) if "version" in data else None
    if "version" in data:
        fields.append("version")
    return _ParsedData(declared, tuple(sorted(fields)), tuple(dependencies), len(dependencies))


def _parse_npm_lock(data: dict[str, object]) -> _ParsedData:
    raw_version = data.get("lockfileVersion", 1)
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise _ManifestIssue("manifest_invalid")
    if not 1 <= raw_version <= 3:
        raise _ManifestIssue("manifest_unsupported_version")
    fields = ["lockfileVersion"] if "lockfileVersion" in data else []
    dependencies: list[ManifestDependency] = []
    packages = data.get("packages")
    if packages is not None:
        fields.append("packages")
        package_map = _mapping(packages)
        for key in sorted(package_map):
            if key == "":
                continue
            entry = _mapping(package_map[key])
            name = _npm_lock_name(key)
            raw_dep_version = entry.get("version")
            version = _lock_version(raw_dep_version)
            dependencies.append(ManifestDependency(name, version, "lock"))
    elif "dependencies" in data:
        fields.append("dependencies")
        dependencies_map = _mapping(data["dependencies"])
        for raw_name in sorted(dependencies_map):
            entry = _mapping(dependencies_map[raw_name])
            raw_dep_version = entry.get("version")
            version = _lock_version(raw_dep_version)
            dependencies.append(ManifestDependency(_npm_name(raw_name), version, "lock"))
    if "version" in data:
        _declared_version(data.get("version"))
        fields.append("version")
    return _ParsedData(
        str(raw_version), tuple(sorted(fields)), tuple(dependencies), len(dependencies)
    )


def _parse_pyproject(data: dict[str, object]) -> _ParsedData:
    fields: list[str] = []
    dependencies: list[ManifestDependency] = []
    declared: str | None = None
    project = data.get("project")
    if project is not None:
        fields.append("project")
        project_map = _mapping(project)
        if "version" in project_map:
            declared = _declared_version(project_map["version"])
        dependencies.extend(_python_dependencies(project_map.get("dependencies"), "runtime"))
        optional = project_map.get("optional-dependencies")
        if optional is not None:
            optional_map = _mapping(optional)
            for key in sorted(optional_map):
                dependencies.extend(_python_dependencies(optional_map[key], "optional"))
    build = data.get("build-system")
    if build is not None:
        fields.append("build-system")
        build_map = _mapping(build)
        dependencies.extend(_python_dependencies(build_map.get("requires"), "build"))
    return _ParsedData(declared, tuple(sorted(fields)), tuple(dependencies), len(dependencies))


def _parse_cargo(data: dict[str, object]) -> _ParsedData:
    fields: list[str] = []
    dependencies: list[ManifestDependency] = []
    declared: str | None = None
    package = data.get("package")
    if package is not None:
        fields.append("package")
        package_map = _mapping(package)
        if "version" in package_map:
            declared = _declared_version(package_map["version"])
        dependencies.extend(_cargo_dependencies(package_map, "runtime"))
    dependencies.extend(_cargo_dependencies(data, "runtime"))
    if any(key in data for key in ("dependencies", "dev-dependencies", "build-dependencies")):
        fields.append("dependencies")
    workspace = data.get("workspace")
    if workspace is not None:
        fields.append("workspace")
        workspace_map = _mapping(workspace)
        dependencies.extend(_cargo_dependencies(workspace_map, "runtime"))
    return _ParsedData(declared, tuple(sorted(set(fields))), tuple(dependencies), len(dependencies))


def _parse_cargo_lock(data: dict[str, object]) -> _ParsedData:
    raw_version = data.get("version", 1)
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise _ManifestIssue("manifest_invalid")
    if not 1 <= raw_version <= 4:
        raise _ManifestIssue("manifest_unsupported_version")
    raw_packages = data.get("package", [])
    if not isinstance(raw_packages, list):
        raise _ManifestIssue("manifest_invalid")
    dependencies: list[ManifestDependency] = []
    for raw_package in raw_packages:
        package = _mapping(raw_package)
        raw_name = package.get("name")
        raw_dep_version = package.get("version")
        if not isinstance(raw_name, str) or not isinstance(raw_dep_version, str):
            raise _ManifestIssue("manifest_invalid_dependency")
        dependencies.append(
            ManifestDependency(_cargo_name(raw_name), _version(raw_dep_version), "lock")
        )
    fields = tuple(sorted({"package", "version"} & set(data)))
    return _ParsedData(str(raw_version), fields, tuple(dependencies), len(dependencies))


def _parse_go_mod(text: str) -> _ParsedData:
    declared: str | None = None
    dependency_count = 0
    fields: set[str] = set()
    block: str | None = None
    seen_module = False
    seen_go = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if block is not None:
            if tokens == [")"]:
                block = None
                continue
            if block == "require":
                if len(tokens) != 2:
                    raise _ManifestIssue("manifest_invalid")
                _go_version(tokens[1])
                dependency_count += 1
            continue
        directive = tokens[0]
        if directive == "module":
            if len(tokens) != 2 or seen_module:
                raise _ManifestIssue("manifest_invalid")
            seen_module = True
            fields.add("module")
        elif directive == "go":
            if len(tokens) != 2 or seen_go:
                raise _ManifestIssue("manifest_invalid")
            seen_go = True
            fields.add("go")
            declared = _go_version(tokens[1])
        elif directive == "require":
            fields.add("require")
            if len(tokens) == 2 and tokens[1] == "(":
                block = "require"
            elif len(tokens) == 3:
                _go_version(tokens[2])
                dependency_count += 1
            else:
                raise _ManifestIssue("manifest_invalid")
        elif directive in {"replace", "exclude", "retract", "toolchain"}:
            fields.add(directive)
            if len(tokens) == 2 and tokens[1] == "(":
                block = directive
            elif directive == "toolchain" and len(tokens) != 2:
                raise _ManifestIssue("manifest_invalid")
        else:
            raise _ManifestIssue("manifest_invalid")
    if block is not None or not seen_module:
        raise _ManifestIssue("manifest_invalid")
    return _ParsedData(declared, tuple(sorted(fields)), (), dependency_count)


def _parse_requirements(text: str) -> _ParsedData:
    dependencies: list[ManifestDependency] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            raise _ManifestIssue("manifest_unsupported")
        requirement = line.split(";", 1)[0].strip()
        if "@" in requirement or "://" in requirement:
            raise _ManifestIssue("manifest_invalid_dependency")
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
        remainder = requirement[match.end() :] if match else ""
        if match is None or (remainder and remainder[0] not in " \t[<>=!~"):
            raise _ManifestIssue("manifest_invalid_dependency")
        dependencies.append(ManifestDependency(_python_name(match.group(1)), None, "runtime"))
    fields = ("requirements",) if dependencies else ()
    return _ParsedData(None, fields, tuple(dependencies), len(dependencies))


def _lock_version(value: object) -> str | None:
    if value is None:
        return None
    return _version(value)


def _cargo_dependencies(
    data: dict[str, object], _default_kind: DependencyKind
) -> list[ManifestDependency]:
    dependencies: list[ManifestDependency] = []
    sections = (
        ("dependencies", "runtime"),
        ("dev-dependencies", "development"),
        ("build-dependencies", "build"),
    )
    for field, kind in sections:
        if field not in data:
            continue
        values = _mapping(data[field])
        for raw_name in sorted(values):
            raw_value = values[raw_name]
            version: str | None = None
            if isinstance(raw_value, str):
                version = _version(raw_value)
            elif isinstance(raw_value, dict):
                if "version" in raw_value:
                    raw_version = raw_value["version"]
                    if not isinstance(raw_version, str):
                        raise _ManifestIssue("manifest_invalid_dependency")
                    version = _version(raw_version)
            else:
                raise _ManifestIssue("manifest_invalid_dependency")
            dependencies.append(
                ManifestDependency(
                    _cargo_name(raw_name),
                    version,
                    cast(DependencyKind, kind),
                )
            )
    return dependencies


def _python_dependencies(value: object, kind: DependencyKind) -> list[ManifestDependency]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise _ManifestIssue("manifest_invalid")
    dependencies: list[ManifestDependency] = []
    for item in value:
        if not isinstance(item, str):
            raise _ManifestIssue("manifest_invalid_dependency")
        requirement = item.strip()
        if (
            not requirement
            or requirement.startswith("-")
            or "@" in requirement
            or "://" in requirement
        ):
            raise _ManifestIssue("manifest_invalid_dependency")
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
        if match is None:
            raise _ManifestIssue("manifest_invalid_dependency")
        remainder = requirement[match.end() :]
        if remainder and remainder[0] not in " \t[<>=!~":
            raise _ManifestIssue("manifest_invalid_dependency")
        dependencies.append(ManifestDependency(_python_name(match.group(1)), None, kind))
    return dependencies


def _bounded_dependencies(
    values: tuple[ManifestDependency, ...],
    limit: int,
) -> tuple[tuple[ManifestDependency, ...], bool]:
    unique: dict[tuple[str, str | None, DependencyKind], ManifestDependency] = {}
    for dependency in values:
        unique.setdefault((dependency.name, dependency.version, dependency.kind), dependency)
    ordered = tuple(
        sorted(
            unique.values(),
            key=lambda item: (item.kind, item.name.casefold(), item.name, item.version or ""),
        )
    )
    return ordered[:limit], len(ordered) > limit


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _ManifestIssue("manifest_invalid")
    result = cast(dict[str, object], value)
    if any(not isinstance(key, str) for key in result):
        raise _ManifestIssue("manifest_invalid")
    return result


def _npm_name(value: str) -> str:
    if len(value) > MAX_DEPENDENCY_NAME_CHARS or not _NPM_NAME_RE.fullmatch(value):
        raise _ManifestIssue("manifest_invalid_dependency")
    return value


def _npm_lock_name(key: str) -> str:
    tail = key.rsplit("node_modules/", 1)[-1]
    parts = [part for part in tail.split("/") if part]
    if not parts:
        raise _ManifestIssue("manifest_invalid_dependency")
    name = (
        "/".join(parts[-2:])
        if parts[-1] and parts[0].startswith("@") and len(parts) >= 2
        else parts[-1]
    )
    return _npm_name(name)


def _cargo_name(value: str) -> str:
    if len(value) > MAX_DEPENDENCY_NAME_CHARS or not _CARGO_NAME_RE.fullmatch(value):
        raise _ManifestIssue("manifest_invalid_dependency")
    return value


def _python_name(value: str) -> str:
    if len(value) > MAX_DEPENDENCY_NAME_CHARS or not _PEOPLE_NAME_RE.fullmatch(value):
        raise _ManifestIssue("manifest_invalid_dependency")
    return re.sub(r"[-_.]+", "-", value).lower()


def _version(value: object) -> str:
    if not isinstance(value, str):
        raise _ManifestIssue("manifest_invalid_dependency")
    text = value.strip()
    if (
        len(text) > MAX_VERSION_CHARS
        or "://" in text
        or "@" in text
        or ":" in text
        or not _VERSION_RE.fullmatch(text)
    ):
        raise _ManifestIssue("manifest_invalid_dependency")
    return text


def _declared_version(value: object) -> str:
    try:
        return _version(value)
    except _ManifestIssue:
        raise _ManifestIssue("manifest_invalid") from None


def _go_version(value: str) -> str:
    text = value.removeprefix("v")
    if not _GO_VERSION_RE.fullmatch(text):
        raise _ManifestIssue("manifest_invalid")
    major_text, minor_text = text.split(".", 1)[:2]
    try:
        major = int(major_text)
        minor = int(minor_text.split(".", 1)[0])
    except ValueError:
        raise _ManifestIssue("manifest_invalid") from None
    if major != 1 or minor > 99:
        raise _ManifestIssue("manifest_unsupported_version")
    return text
