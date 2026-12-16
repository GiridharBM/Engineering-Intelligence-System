# SPDX-License-Identifier: Apache-2.0

"""Trusted, declarative built-in skills shipped as package resources.

Built-ins contain instructions only. Their two-file package archives are
assembled deterministically in memory, validated through the existing skill
package rules, and required to match a pinned SHA-256 package hash. Any
resource edit or invalid package fails closed before a task can use it.
"""

from __future__ import annotations

import hashlib
import io
import re
import stat
import zipfile
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path

from eis.core.skill_packages import (
    PackageValidation,
    SkillPackageError,
    parse_skill_md_body,
    validate_package_bytes,
)

BUILTIN_VERSION = "1.0.0"
MAX_BUILTIN_INSTRUCTIONS_CHARS = 6_000

_ENTRY_NAMES = ("SKILL.md", "eis-manifest.json")


class BuiltinSkillError(RuntimeError):
    """Content-free built-in skill loading or integrity failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class BuiltinSkillSpec:
    name: str
    version: str
    package_hash: str

    @property
    def skill_id(self) -> str:
        return f"builtin:{self.name}"


@dataclass(frozen=True)
class BuiltinSkill:
    skill_id: str
    name: str
    version: str
    package_hash: str
    description: str
    instructions: str
    capabilities: tuple[str, ...]
    report_hash: str


# Pinned SHA-256 hashes of the deterministic package archives.
BUILTIN_SKILL_SPECS: tuple[BuiltinSkillSpec, ...] = (
    BuiltinSkillSpec(
        name="root-cause-analysis",
        version=BUILTIN_VERSION,
        package_hash="5918daa13d0865477f06cd6328e615ad3c5663033275f71a2d99c44ce822de9f",
    ),
    BuiltinSkillSpec(
        name="architecture-review",
        version=BUILTIN_VERSION,
        package_hash="3ca28ce1f72250c1a7de52b83101a2440c0faf1aa828ec0540a3ae64f141d5a2",
    ),
    BuiltinSkillSpec(
        name="security-audit",
        version=BUILTIN_VERSION,
        package_hash="c2b4224838ed8b425be73f4a30d43366bd6ced40de86919bf1ed659db66e685d",
    ),
    BuiltinSkillSpec(
        name="test-strategy-generation",
        version=BUILTIN_VERSION,
        package_hash="a07f5d9edc6e21484415320f90bef4e994e6510a07daf111a58f5de34db20e0b",
    ),
    BuiltinSkillSpec(
        name="production-readiness-assessment",
        version=BUILTIN_VERSION,
        package_hash="e79e5bed38c306caa7bd824d771d192c4a6f660f605b4264863a82108a9e2e30",
    ),
)


def _resource_root() -> Traversable:
    packaged = files("eis").joinpath("_resources", "builtins")
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[3] / "skills" / "builtins"


def _read_builtin_files(root: Traversable, name: str) -> tuple[bytes, bytes]:
    try:
        directory = root.joinpath(name)
        names = {entry.name for entry in directory.iterdir()}
        if names != set(_ENTRY_NAMES):
            raise BuiltinSkillError("builtin_integrity_failed")
        skill_md = directory.joinpath("SKILL.md")
        manifest = directory.joinpath("eis-manifest.json")
        if not skill_md.is_file() or not manifest.is_file():
            raise BuiltinSkillError("builtin_integrity_failed")
        return skill_md.read_bytes(), manifest.read_bytes()
    except BuiltinSkillError:
        raise
    except (OSError, ValueError):
        raise BuiltinSkillError("builtin_integrity_failed") from None


def _build_package_archive(skill_md: bytes, manifest: bytes) -> bytes:
    """Build a deterministic two-file ZIP archive containing only regular files."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, content in zip(_ENTRY_NAMES, (skill_md, manifest), strict=True):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def _frontmatter_description(skill_md: bytes) -> str:
    text = skill_md.decode("utf-8")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line in lines[1:]:
        if line == "---":
            break
        key, separator, value = line.partition(":")
        if separator and key == "description":
            return value.strip()
    return ""


def _load_spec(root: Traversable, spec: BuiltinSkillSpec) -> BuiltinSkill:
    skill_md, manifest = _read_builtin_files(root, spec.name)
    archive = _build_package_archive(skill_md, manifest)
    package_hash = hashlib.sha256(archive).hexdigest()
    if package_hash != spec.package_hash:
        raise BuiltinSkillError("builtin_integrity_failed")
    try:
        validation = validate_package_bytes(archive)
    except SkillPackageError:
        raise BuiltinSkillError("builtin_integrity_failed") from None
    if not _valid_builtin_validation(validation, spec):
        raise BuiltinSkillError("builtin_integrity_failed")
    instructions = parse_skill_md_body(skill_md)
    if instructions is None:
        raise BuiltinSkillError("builtin_integrity_failed")
    if len(instructions) > MAX_BUILTIN_INSTRUCTIONS_CHARS or any(
        (ord(char) < 32 and char not in "\n\t") or ord(char) == 127 for char in instructions
    ):
        raise BuiltinSkillError("builtin_integrity_failed")
    return BuiltinSkill(
        skill_id=spec.skill_id,
        name=spec.name,
        version=spec.version,
        package_hash=spec.package_hash,
        description=_frontmatter_description(skill_md),
        instructions=instructions,
        capabilities=validation.capabilities,
        report_hash=validation.report_hash,
    )


def _valid_builtin_validation(validation: PackageValidation, spec: BuiltinSkillSpec) -> bool:
    return (
        validation.trust_class == "quarantined-declarative"
        and validation.name == spec.name
        and validation.version == spec.version
        and validation.capabilities == ()
        and validation.entrypoint_present is False
        and validation.entrypoint is None
        and validation.entry_names == _ENTRY_NAMES
        and all(stage.status == "pass" for stage in validation.stages)
    )


def load_builtin_skill(selector: str, *, root: Traversable | None = None) -> BuiltinSkill:
    """Resolve and verify one built-in by exact name or builtin skill ID."""
    if not isinstance(selector, str):
        raise BuiltinSkillError("unknown_builtin_skill")
    if not re.fullmatch(r"[a-z0-9][a-z0-9:-]{0,127}", selector):
        raise BuiltinSkillError("unknown_builtin_skill")
    spec = next(
        (item for item in BUILTIN_SKILL_SPECS if selector in {item.name, item.skill_id}),
        None,
    )
    if spec is None:
        raise BuiltinSkillError("unknown_builtin_skill")
    return _load_spec(root if root is not None else _resource_root(), spec)


def load_builtin_catalog(*, root: Traversable | None = None) -> tuple[BuiltinSkill, ...]:
    """Load and verify every pinned built-in skill."""
    active_root = root if root is not None else _resource_root()
    return tuple(_load_spec(active_root, spec) for spec in BUILTIN_SKILL_SPECS)


def builtin_skill_for_name(name: str, *, root: Traversable | None = None) -> BuiltinSkill:
    """Resolve a built-in by its exact skill name only."""
    spec = next((item for item in BUILTIN_SKILL_SPECS if item.name == name), None)
    if spec is None:
        raise BuiltinSkillError("unknown_builtin_skill")
    return _load_spec(root if root is not None else _resource_root(), spec)
