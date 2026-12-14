# SPDX-License-Identifier: Apache-2.0

"""Evidence-based language, framework and build-system heuristics for M2.

Detection consumes only the metadata returned by `repo_walker`: relative
POSIX paths and sizes from an explicitly registered root. It never reads file
contents, parses manifest contents, invokes a package manager, uses directory
names as proof or consults Git metadata. A recognized filename is evidence of
a heuristic match, not proof of runtime/build truth.

Case-fold collisions from the walker are propagated unchanged; colliding
paths are never merged. All output ordering and caps are deterministic.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Literal

from eis.core.project_roots import ProjectRootRepository
from eis.core.repo_walker import WalkConfig, WalkResult, walk_project

DETECTOR_VERSION = "repo-detect-v1"
MAX_DETECTIONS = 1_000
MAX_EVIDENCE_PER_DETECTION = 1_000
MAX_EVIDENCE_TOTAL = 10_000
MAX_EVIDENCE_PATH_CHARS = 512

DetectionKind = Literal["language", "framework", "build_system"]
Confidence = Literal["low", "medium", "high"]
DetectionLimitReason = Literal["detection_count", "evidence_paths"]

_CONFIDENCE_RANK: dict[Confidence, int] = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class DetectionConfig:
    """Deterministic caps for detections and returned evidence paths."""

    max_detections: int = 100
    max_evidence_per_detection: int = 50
    max_evidence_total: int = 1_000

    def __post_init__(self) -> None:
        if not 1 <= self.max_detections <= MAX_DETECTIONS:
            raise ValueError("max_detections is outside the supported range")
        if not 1 <= self.max_evidence_per_detection <= MAX_EVIDENCE_PER_DETECTION:
            raise ValueError("max_evidence_per_detection is outside the supported range")
        if not 1 <= self.max_evidence_total <= MAX_EVIDENCE_TOTAL:
            raise ValueError("max_evidence_total is outside the supported range")


@dataclass(frozen=True)
class Detection:
    """One heuristic detection with bounded, relative evidence paths."""

    kind: DetectionKind
    name: str
    rule_id: str
    confidence: Confidence
    evidence_paths: tuple[str, ...]
    evidence_count: int
    truncated: bool


@dataclass(frozen=True)
class DetectionResult:
    """Bounded detector output for one registered project scan."""

    project_id: str
    detector_version: str
    detections: tuple[Detection, ...]
    scan_truncated: bool
    scan_limit_reason: str | None
    truncated: bool
    limit_reason: DetectionLimitReason | None
    unknown_files: int
    invalid_files: int
    case_collisions: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class _FilenameRule:
    kind: DetectionKind
    name: str
    rule_id: str
    confidence: Confidence
    filenames: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()

    def matches(self, basename: str) -> bool:
        folded = basename.casefold()
        return folded in self.filenames or any(
            fnmatch.fnmatchcase(folded, pattern.casefold()) for pattern in self.patterns
        )


# Extension rules are intentionally curated. `.h` is ambiguous and remains a
# low-confidence C/C++ signal rather than a claim about either language.
_EXTENSION_LANGUAGES: dict[str, tuple[str, Confidence]] = {
    ".py": ("Python", "medium"),
    ".pyi": ("Python", "medium"),
    ".js": ("JavaScript", "medium"),
    ".mjs": ("JavaScript", "medium"),
    ".cjs": ("JavaScript", "medium"),
    ".jsx": ("JavaScript", "medium"),
    ".ts": ("TypeScript", "medium"),
    ".tsx": ("TypeScript", "medium"),
    ".go": ("Go", "medium"),
    ".rs": ("Rust", "medium"),
    ".java": ("Java", "medium"),
    ".c": ("C", "medium"),
    ".h": ("C/C++", "low"),
    ".cpp": ("C++", "medium"),
    ".cc": ("C++", "medium"),
    ".cxx": ("C++", "medium"),
    ".c++": ("C++", "medium"),
    ".hpp": ("C++", "medium"),
    ".hh": ("C++", "medium"),
    ".hxx": ("C++", "medium"),
    ".cs": ("C#", "medium"),
    ".rb": ("Ruby", "medium"),
    ".php": ("PHP", "medium"),
    ".swift": ("Swift", "medium"),
    ".kt": ("Kotlin", "medium"),
    ".kts": ("Kotlin", "medium"),
    ".scala": ("Scala", "medium"),
    ".sc": ("Scala", "medium"),
    ".lua": ("Lua", "medium"),
    ".sh": ("Shell", "medium"),
    ".bash": ("Shell", "medium"),
    ".zsh": ("Shell", "medium"),
    ".ps1": ("PowerShell", "medium"),
    ".sql": ("SQL", "medium"),
    ".html": ("HTML", "medium"),
    ".htm": ("HTML", "medium"),
    ".css": ("CSS", "medium"),
    ".scss": ("SCSS", "medium"),
    ".r": ("R", "medium"),
    ".jl": ("Julia", "medium"),
    ".ex": ("Elixir", "medium"),
    ".exs": ("Elixir", "medium"),
    ".erl": ("Erlang", "medium"),
    ".hrl": ("Erlang", "medium"),
    ".hs": ("Haskell", "medium"),
    ".ml": ("OCaml", "medium"),
    ".mli": ("OCaml", "medium"),
    ".fs": ("F#", "medium"),
    ".fsx": ("F#", "medium"),
    ".dart": ("Dart", "medium"),
    ".zig": ("Zig", "medium"),
    ".nim": ("Nim", "medium"),
    ".cr": ("Crystal", "medium"),
    ".d": ("D", "medium"),
    ".pl": ("Perl", "medium"),
    ".pm": ("Perl", "medium"),
}


def _language_rule(
    name: str,
    rule_id: str,
    *,
    confidence: Confidence = "medium",
    filenames: tuple[str, ...] = (),
    patterns: tuple[str, ...] = (),
) -> _FilenameRule:
    return _FilenameRule(
        kind="language",
        name=name,
        rule_id=rule_id,
        confidence=confidence,
        filenames=filenames,
        patterns=patterns,
    )


_LANGUAGE_FILENAME_RULES: tuple[_FilenameRule, ...] = (
    _language_rule(
        "Python",
        "filename:pyproject.toml",
        filenames=("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "pipfile"),
    ),
    _language_rule("JavaScript", "filename:package.json", filenames=("package.json",)),
    _language_rule("TypeScript", "filename:tsconfig.json", filenames=("tsconfig.json",)),
    _language_rule("Go", "filename:go.mod", filenames=("go.mod", "go.work")),
    _language_rule("Rust", "filename:cargo.toml", filenames=("cargo.toml",)),
    _language_rule("Java", "filename:pom.xml", filenames=("pom.xml",)),
    _language_rule(
        "Kotlin",
        "filename:build.gradle.kts",
        filenames=("build.gradle.kts", "settings.gradle.kts"),
    ),
    _language_rule("Scala", "filename:build.sbt", filenames=("build.sbt",)),
    _language_rule(
        "PHP",
        "filename:composer.json",
        filenames=("composer.json",),
    ),
    _language_rule(
        "Ruby",
        "filename:gemfile",
        filenames=("gemfile",),
        patterns=("*.gemspec",),
    ),
    _language_rule("Elixir", "filename:mix.exs", filenames=("mix.exs",)),
    _language_rule("Dart", "filename:pubspec.yaml", filenames=("pubspec.yaml",)),
    _language_rule("Swift", "filename:package.swift", filenames=("package.swift",)),
    _language_rule(
        "Crystal",
        "filename:shard.yml",
        filenames=("shard.yml", "shard.yaml"),
    ),
    _language_rule("Julia", "filename:project.toml", filenames=("project.toml",)),
    _language_rule("Zig", "filename:build.zig", filenames=("build.zig",)),
    _language_rule(
        "Nim",
        "filename:nimble-manifest",
        patterns=("*.nimble",),
    ),
    _language_rule("Haskell", "filename:cabal-manifest", patterns=("*.cabal",)),
    _language_rule(
        "OCaml",
        "filename:ocaml-manifest",
        filenames=("dune-project",),
        patterns=("*.opam",),
    ),
    _language_rule(
        "Clojure",
        "filename:clojure-manifest",
        filenames=("project.clj", "deps.edn"),
    ),
    _language_rule("Erlang", "filename:rebar.config", filenames=("rebar.config",)),
)


def _manifest_rule(
    kind: DetectionKind,
    name: str,
    rule_id: str,
    confidence: Confidence,
    *,
    filenames: tuple[str, ...] = (),
    patterns: tuple[str, ...] = (),
) -> _FilenameRule:
    return _FilenameRule(
        kind=kind,
        name=name,
        rule_id=rule_id,
        confidence=confidence,
        filenames=filenames,
        patterns=patterns,
    )


_MANIFEST_RULES: tuple[_FilenameRule, ...] = (
    # Build systems and package/build configuration.
    _manifest_rule(
        "build_system",
        "Docker",
        "manifest:dockerfile",
        "medium",
        filenames=(
            "dockerfile",
            "containerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        ),
        patterns=("dockerfile.*", "containerfile.*"),
    ),
    _manifest_rule(
        "build_system",
        "GNU Make",
        "manifest:makefile",
        "high",
        filenames=("makefile", "gnumakefile"),
        patterns=("makefile.*",),
    ),
    _manifest_rule(
        "build_system",
        "CMake",
        "manifest:cmakelists.txt",
        "high",
        filenames=("cmakelists.txt",),
    ),
    _manifest_rule(
        "build_system",
        "Meson",
        "manifest:meson.build",
        "high",
        filenames=("meson.build", "meson_options.txt"),
    ),
    _manifest_rule(
        "build_system",
        "Bazel",
        "manifest:bazel-workspace",
        "medium",
        filenames=("build", "build.bazel", "workspace", "workspace.bazel"),
    ),
    _manifest_rule(
        "build_system",
        "SCons",
        "manifest:scons",
        "medium",
        filenames=("sconstruct", "sconscript"),
    ),
    _manifest_rule(
        "build_system",
        "just",
        "manifest:justfile",
        "medium",
        filenames=("justfile",),
        patterns=("justfile.*",),
    ),
    _manifest_rule(
        "build_system",
        "Task",
        "manifest:taskfile",
        "medium",
        filenames=("taskfile.yml", "taskfile.yaml"),
        patterns=("taskfile.*.yml", "taskfile.*.yaml"),
    ),
    _manifest_rule(
        "build_system",
        "Maven",
        "manifest:pom.xml",
        "high",
        filenames=("pom.xml",),
    ),
    _manifest_rule(
        "build_system",
        "Gradle",
        "manifest:gradle",
        "high",
        filenames=("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
    ),
    _manifest_rule(
        "build_system",
        "sbt",
        "manifest:build.sbt",
        "high",
        filenames=("build.sbt",),
    ),
    _manifest_rule(
        "build_system",
        "Python packaging",
        "manifest:pyproject.toml",
        "medium",
        filenames=("pyproject.toml",),
    ),
    _manifest_rule(
        "build_system",
        "setuptools",
        "manifest:setuptools",
        "medium",
        filenames=("setup.py", "setup.cfg"),
    ),
    _manifest_rule(
        "build_system",
        "pip",
        "manifest:requirements.txt",
        "medium",
        filenames=("requirements.txt",),
    ),
    _manifest_rule(
        "build_system",
        "Poetry",
        "manifest:poetry.lock",
        "high",
        filenames=("poetry.lock",),
    ),
    _manifest_rule(
        "build_system",
        "Pipenv",
        "manifest:pipenv",
        "medium",
        filenames=("pipfile", "pipfile.lock"),
    ),
    _manifest_rule(
        "build_system",
        "Conda",
        "manifest:environment.yml",
        "medium",
        filenames=("environment.yml", "environment.yaml"),
    ),
    _manifest_rule(
        "build_system",
        "npm",
        "manifest:package-lock.json",
        "high",
        filenames=("package-lock.json",),
    ),
    _manifest_rule(
        "build_system",
        "Yarn",
        "manifest:yarn.lock",
        "high",
        filenames=("yarn.lock",),
    ),
    _manifest_rule(
        "build_system",
        "pnpm",
        "manifest:pnpm-lock.yaml",
        "high",
        filenames=("pnpm-lock.yaml", "pnpm-workspace.yaml"),
    ),
    _manifest_rule(
        "build_system",
        "Bun",
        "manifest:bun-lock",
        "high",
        filenames=("bun.lockb", "bun.lock"),
    ),
    _manifest_rule(
        "build_system",
        "Deno",
        "manifest:deno-config",
        "medium",
        filenames=("deno.json", "deno.jsonc"),
    ),
    _manifest_rule(
        "build_system",
        "Cargo",
        "manifest:cargo",
        "high",
        filenames=("cargo.toml", "cargo.lock"),
    ),
    _manifest_rule(
        "build_system",
        "Go modules",
        "manifest:go-modules",
        "high",
        filenames=("go.mod", "go.work"),
    ),
    _manifest_rule(
        "build_system",
        "Composer",
        "manifest:composer",
        "high",
        filenames=("composer.json", "composer.lock"),
    ),
    _manifest_rule(
        "build_system",
        "Bundler",
        "manifest:bundle",
        "high",
        filenames=("gemfile", "gemfile.lock"),
    ),
    _manifest_rule(
        "build_system",
        "RubyGems",
        "manifest:gemspec",
        "medium",
        patterns=("*.gemspec",),
    ),
    _manifest_rule(
        "build_system",
        "Mix",
        "manifest:mix",
        "high",
        filenames=("mix.exs", "mix.lock"),
    ),
    _manifest_rule(
        "build_system",
        "Dart Pub",
        "manifest:pubspec",
        "medium",
        filenames=("pubspec.yaml", "pubspec.lock"),
    ),
    _manifest_rule(
        "build_system",
        "SwiftPM",
        "manifest:package.swift",
        "high",
        filenames=("package.swift",),
    ),
    _manifest_rule(
        "build_system",
        ".NET",
        "manifest:dotnet-project",
        "medium",
        filenames=("global.json", "packages.config"),
        patterns=("*.sln", "*.csproj", "*.fsproj", "*.vbproj"),
    ),
    _manifest_rule(
        "build_system",
        "Cabal",
        "manifest:cabal",
        "medium",
        patterns=("*.cabal",),
    ),
    _manifest_rule(
        "build_system",
        "Stack",
        "manifest:stack.yaml",
        "medium",
        filenames=("stack.yaml",),
    ),
    _manifest_rule(
        "build_system",
        "Dune",
        "manifest:dune-project",
        "medium",
        filenames=("dune-project",),
        patterns=("*.opam",),
    ),
    _manifest_rule(
        "build_system",
        "Shards",
        "manifest:shard.yml",
        "medium",
        filenames=("shard.yml", "shard.yaml"),
    ),
    _manifest_rule(
        "build_system",
        "Julia Pkg",
        "manifest:julia-project",
        "medium",
        filenames=("project.toml", "manifest.toml"),
    ),
    _manifest_rule(
        "build_system",
        "Zig build",
        "manifest:build.zig",
        "high",
        filenames=("build.zig",),
    ),
    _manifest_rule(
        "build_system",
        "Nimble",
        "manifest:nimble",
        "medium",
        patterns=("*.nimble",),
    ),
    _manifest_rule(
        "build_system",
        "Leiningen",
        "manifest:project.clj",
        "medium",
        filenames=("project.clj",),
    ),
    _manifest_rule(
        "build_system",
        "tools.deps",
        "manifest:deps.edn",
        "medium",
        filenames=("deps.edn",),
    ),
    _manifest_rule(
        "build_system",
        "rebar3",
        "manifest:rebar.config",
        "medium",
        filenames=("rebar.config",),
    ),
    _manifest_rule(
        "build_system",
        "Vite",
        "config:vite.config",
        "high",
        patterns=("vite.config.*",),
    ),
    _manifest_rule(
        "build_system",
        "webpack",
        "config:webpack.config",
        "medium",
        patterns=("webpack.config.*",),
    ),
    _manifest_rule(
        "build_system",
        "Rollup",
        "config:rollup.config",
        "medium",
        patterns=("rollup.config.*",),
    ),
    _manifest_rule(
        "build_system",
        "Parcel",
        "config:parcel",
        "medium",
        filenames=(".parcelrc",),
    ),
    _manifest_rule(
        "build_system",
        "Turborepo",
        "config:turbo.json",
        "medium",
        filenames=("turbo.json",),
    ),
    _manifest_rule(
        "build_system",
        "Nx",
        "config:nx.json",
        "medium",
        filenames=("nx.json",),
    ),
    _manifest_rule(
        "build_system",
        "Lerna",
        "config:lerna.json",
        "medium",
        filenames=("lerna.json",),
    ),
    # Frameworks with specific recognized config/manifest filenames.
    _manifest_rule(
        "framework",
        "Next.js",
        "config:next.config",
        "high",
        patterns=("next.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Nuxt",
        "config:nuxt.config",
        "high",
        patterns=("nuxt.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Angular",
        "config:angular.json",
        "high",
        filenames=("angular.json",),
    ),
    _manifest_rule(
        "framework",
        "Vue",
        "config:vue.config",
        "medium",
        patterns=("vue.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Svelte",
        "config:svelte.config",
        "medium",
        patterns=("svelte.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Astro",
        "config:astro.config",
        "medium",
        patterns=("astro.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Remix",
        "config:remix.config",
        "medium",
        patterns=("remix.config.*",),
    ),
    _manifest_rule(
        "framework",
        "Gatsby",
        "config:gatsby-config",
        "medium",
        patterns=("gatsby-config.*",),
    ),
    _manifest_rule(
        "framework",
        "Serverless Framework",
        "config:serverless",
        "medium",
        filenames=("serverless.yml", "serverless.yaml"),
    ),
    _manifest_rule(
        "framework",
        "Firebase",
        "config:firebase.json",
        "medium",
        filenames=("firebase.json",),
    ),
    _manifest_rule(
        "framework",
        "Symfony",
        "manifest:symfony.lock",
        "medium",
        filenames=("symfony.lock",),
    ),
    _manifest_rule(
        "framework",
        "WordPress",
        "config:wp-config.php",
        "medium",
        filenames=("wp-config.php",),
    ),
    _manifest_rule(
        "framework",
        "Rack",
        "config:config.ru",
        "medium",
        filenames=("config.ru",),
    ),
)


@dataclass
class _Candidate:
    kind: DetectionKind
    name: str
    paths: set[str]
    rules: set[tuple[str, Confidence]]


def detect_project(
    repository: ProjectRootRepository,
    project_id: str,
    *,
    walk_config: WalkConfig | None = None,
    detection_config: DetectionConfig | None = None,
) -> DetectionResult:
    """Detect from one registered project's metadata-only walk."""
    return detect_from_walk_result(
        walk_project(repository, project_id, walk_config),
        detection_config,
    )


def detect_from_walk_result(
    walk_result: WalkResult,
    detection_config: DetectionConfig | None = None,
) -> DetectionResult:
    """Apply deterministic filename/extension rules to a walk result."""
    selected = detection_config or DetectionConfig()
    candidates: dict[tuple[DetectionKind, str], _Candidate] = {}
    matched_paths: set[str] = set()
    invalid_files = 0

    for item in walk_result.files:
        path = item.path
        if not _safe_relative_path(path):
            invalid_files += 1
            continue
        basename = path.rsplit("/", 1)[-1]
        found = False
        extension = _extension(basename)
        if extension in _EXTENSION_LANGUAGES:
            name, confidence = _EXTENSION_LANGUAGES[extension]
            _add_candidate(
                candidates,
                kind="language",
                name=name,
                rule_id=f"ext:{extension}",
                confidence=confidence,
                path=path,
            )
            found = True
        for rule in (*_LANGUAGE_FILENAME_RULES, *_MANIFEST_RULES):
            if rule.matches(basename):
                _add_candidate(
                    candidates,
                    kind=rule.kind,
                    name=rule.name,
                    rule_id=rule.rule_id,
                    confidence=rule.confidence,
                    path=path,
                )
                found = True
        if found:
            matched_paths.add(path)

    ordered = [
        _candidate_detection(candidate)
        for candidate in sorted(
            candidates.values(),
            key=lambda item: (item.kind, item.name.casefold(), item.name),
        )
    ]
    unknown_files = sum(
        1
        for item in walk_result.files
        if _safe_relative_path(item.path) and item.path not in matched_paths
    )

    limit_reason: DetectionLimitReason | None = None
    truncated = False
    if len(ordered) > selected.max_detections:
        ordered = ordered[: selected.max_detections]
        truncated = True
        limit_reason = "detection_count"

    detections: list[Detection] = []
    remaining_evidence = selected.max_evidence_total
    for detection in ordered:
        returned = detection.evidence_paths[: selected.max_evidence_per_detection]
        if len(detection.evidence_paths) > len(returned):
            truncated = True
            limit_reason = limit_reason or "evidence_paths"
        if len(returned) > remaining_evidence:
            returned = returned[:remaining_evidence]
            truncated = True
            limit_reason = limit_reason or "evidence_paths"
        if returned:
            detections.append(
                Detection(
                    kind=detection.kind,
                    name=detection.name,
                    rule_id=detection.rule_id,
                    confidence=detection.confidence,
                    evidence_paths=returned,
                    evidence_count=detection.evidence_count,
                    truncated=len(returned) < detection.evidence_count,
                )
            )
            remaining_evidence -= len(returned)
        elif detection.evidence_count:
            truncated = True
            limit_reason = limit_reason or "evidence_paths"

    return DetectionResult(
        project_id=walk_result.project_id,
        detector_version=DETECTOR_VERSION,
        detections=tuple(detections),
        scan_truncated=walk_result.truncated,
        scan_limit_reason=walk_result.limit_reason,
        truncated=truncated,
        limit_reason=limit_reason,
        unknown_files=unknown_files,
        invalid_files=invalid_files,
        case_collisions=walk_result.case_collisions,
    )


def _add_candidate(
    candidates: dict[tuple[DetectionKind, str], _Candidate],
    *,
    kind: DetectionKind,
    name: str,
    rule_id: str,
    confidence: Confidence,
    path: str,
) -> None:
    key = (kind, name)
    candidate = candidates.get(key)
    if candidate is None:
        candidate = _Candidate(kind=kind, name=name, paths=set(), rules=set())
        candidates[key] = candidate
    candidate.paths.add(path)
    candidate.rules.add((rule_id, confidence))


def _candidate_detection(candidate: _Candidate) -> Detection:
    evidence = tuple(sorted(candidate.paths, key=lambda path: (path.casefold(), path)))
    chosen_rule, chosen_confidence = sorted(
        candidate.rules,
        key=lambda item: (-_CONFIDENCE_RANK[item[1]], item[0]),
    )[0]
    confidence = chosen_confidence
    if candidate.kind == "language" and len(evidence) >= 3:
        confidence = "high"
    return Detection(
        kind=candidate.kind,
        name=candidate.name,
        rule_id=chosen_rule,
        confidence=confidence,
        evidence_paths=evidence,
        evidence_count=len(evidence),
        truncated=False,
    )


def _extension(basename: str) -> str:
    index = basename.rfind(".")
    if index <= 0:
        return ""
    return basename[index:].casefold()


def _safe_relative_path(path: str) -> bool:
    if (
        not path
        or len(path) > MAX_EVIDENCE_PATH_CHARS
        or "\\" in path
        or "\x00" in path
        or path.startswith("/")
        or "://" in path
        or (len(path) > 1 and path[1] == ":")
        or any(character in path for character in "\r\n")
    ):
        return False
    return all(part not in {"", ".", ".."} for part in path.split("/"))
