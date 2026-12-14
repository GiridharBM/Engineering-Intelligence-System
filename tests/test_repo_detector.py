# SPDX-License-Identifier: Apache-2.0

"""Metadata-only language/framework/build detector tests for M2."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core import safe_access
from eis.core.repo_detector import (
    DETECTOR_VERSION,
    DetectionConfig,
    detect_from_walk_result,
    detect_project,
)
from eis.core.repo_walker import WalkConfig, WalkError, WalkFile, WalkResult
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore

ROOT_ID = "demo"
runner = CliRunner()
CONTENT_SENTINEL = "source-content-sentinel-must-not-leak"
FILENAME_SENTINEL = "secret-filename-sentinel"


def _store(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return database, ProjectRootStore(database)


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, Path]:
    root = tmp_path / "project"
    root.mkdir()
    database, store = _store(tmp_path)
    store.register(ROOT_ID, root, actor="test")
    return database, store, root


def _names(result: object) -> set[tuple[str, str]]:
    return {(item.kind, item.name) for item in result.detections}  # type: ignore[attr-defined]


def _walk(
    paths: tuple[str, ...],
    *,
    truncated: bool = False,
    case_collisions: tuple[tuple[str, ...], ...] = (),
) -> WalkResult:
    return WalkResult(
        project_id=ROOT_ID,
        files=tuple(WalkFile(path=path, size=1) for path in paths),
        directories=1,
        total_bytes=len(paths),
        excluded=0,
        truncated=truncated,
        limit_reason="file_count" if truncated else None,
        case_collisions=case_collisions,
    )


def test_single_language_detection_uses_only_relative_evidence(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    for name in ("zeta.py", "alpha.py", "main.py"):
        (root / name).write_text(CONTENT_SENTINEL, encoding="utf-8")

    result = detect_project(store, ROOT_ID)

    assert result.detector_version == DETECTOR_VERSION
    assert len(result.detections) == 1
    detection = result.detections[0]
    assert detection.kind == "language"
    assert detection.name == "Python"
    assert detection.rule_id == "ext:.py"
    assert detection.confidence == "high"
    assert detection.evidence_paths == ("alpha.py", "main.py", "zeta.py")
    assert detection.evidence_count == 3
    assert result.unknown_files == 0
    assert str(root) not in repr(result)
    assert CONTENT_SENTINEL not in repr(result)


def test_mixed_language_and_manifest_detections(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "app.py").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "index.js").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "main.go").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "package.json").write_text('{"token":"' + CONTENT_SENTINEL + '"}', encoding="utf-8")
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    (root / "next.config.js").write_text("module.exports={}", encoding="utf-8")
    (root / "Cargo.toml").write_text('name="sentinel-content"', encoding="utf-8")

    result = detect_project(store, ROOT_ID)

    assert ("language", "Python") in _names(result)
    assert ("language", "JavaScript") in _names(result)
    assert ("language", "Go") in _names(result)
    assert ("language", "Rust") in _names(result)
    assert ("framework", "Next.js") in _names(result)
    assert ("build_system", "npm") in _names(result)
    assert ("build_system", "Cargo") in _names(result)
    assert CONTENT_SENTINEL not in repr(result)
    assert str(root) not in repr(result)


def test_conflicting_manifests_are_all_reported_without_a_winner(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "package.json").write_text("{}", encoding="utf-8")
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    (root / "yarn.lock").write_text("", encoding="utf-8")
    (root / "pom.xml").write_text("<project />", encoding="utf-8")
    (root / "build.gradle").write_text("", encoding="utf-8")

    result = detect_project(store, ROOT_ID)

    assert ("framework", "Next.js") not in _names(result)
    assert ("build_system", "npm") in _names(result)
    assert ("build_system", "Yarn") in _names(result)
    assert ("language", "Java") in _names(result)
    assert ("build_system", "Maven") in _names(result)
    assert ("build_system", "Gradle") in _names(result)


def test_monorepo_evidence_is_scoped_to_relative_paths(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "apps" / "web").mkdir(parents=True)
    (root / "services" / "api").mkdir(parents=True)
    (root / "apps" / "web" / "package.json").write_text("{}", encoding="utf-8")
    (root / "apps" / "web" / "index.ts").write_text("export {};", encoding="utf-8")
    (root / "services" / "api" / "pyproject.toml").write_text("", encoding="utf-8")
    (root / "services" / "api" / "main.py").write_text("pass", encoding="utf-8")

    result = detect_project(store, ROOT_ID)

    by_name = {(item.kind, item.name): item for item in result.detections}
    assert by_name[("language", "TypeScript")].evidence_paths == ("apps/web/index.ts",)
    assert by_name[("language", "Python")].evidence_paths == (
        "services/api/main.py",
        "services/api/pyproject.toml",
    )
    assert by_name[("build_system", "Python packaging")].evidence_paths == (
        "services/api/pyproject.toml",
    )


def test_excluded_and_unknown_files_do_not_detect(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "kept.txt").write_text("plain", encoding="utf-8")
    (root / "ignored.py").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "data.xyz").write_text("?", encoding="utf-8")
    (root / "python-service").mkdir()
    (root / "python-service" / "notes.txt").write_text("not python", encoding="utf-8")
    (root / "react-app").mkdir()
    (root / "react-app" / "notes.txt").write_text("not react", encoding="utf-8")

    result = detect_project(
        store,
        ROOT_ID,
        walk_config=WalkConfig(exclude_patterns=("ignored.py",)),
    )

    assert result.detections == ()
    assert result.unknown_files == 4
    assert CONTENT_SENTINEL not in repr(result)
    assert str(root) not in repr(result)


def test_case_collisions_are_preserved_not_merged(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "Alpha.py").write_text("upper", encoding="utf-8")
    try:
        (root / "alpha.py").write_text("lower", encoding="utf-8")
    except FileExistsError:
        pytest.skip("case-sensitive filesystem required")
    if len(set(os.listdir(root))) < 2:
        pytest.skip("case-sensitive filesystem required")

    result = detect_project(store, ROOT_ID)

    assert result.case_collisions == (("Alpha.py", "alpha.py"),)
    python = next(item for item in result.detections if item.name == "Python")
    assert python.evidence_paths == ("Alpha.py", "alpha.py")
    assert python.evidence_count == 2
    assert str(root) not in repr(result)


def test_directory_case_collisions_propagate_to_detection_result() -> None:
    walk = _walk(
        ("Src/a.py", "src/b.py"),
        case_collisions=(("Src", "src"),),
    )

    result = detect_from_walk_result(walk)

    assert result.case_collisions == (("Src", "src"),)
    python = result.detections[0]
    assert python.evidence_paths == ("Src/a.py", "src/b.py")


def test_deterministic_ordering_from_unsorted_walk() -> None:
    walk = _walk(("zeta.py", "a.js", "m.py", "b.go", "a.py"))

    first = detect_from_walk_result(walk)
    second = detect_from_walk_result(walk)

    assert first == second
    assert [(item.kind, item.name) for item in first.detections] == [
        ("language", "Go"),
        ("language", "JavaScript"),
        ("language", "Python"),
    ]
    python = first.detections[-1]
    assert python.evidence_paths == ("a.py", "m.py", "zeta.py")
    assert python.confidence == "high"


def test_detection_and_evidence_caps_are_explicit() -> None:
    walk = _walk(("a.py", "b.py", "c.py", "d.go", "e.js"))

    capped = detect_from_walk_result(
        walk,
        DetectionConfig(
            max_detections=1,
            max_evidence_per_detection=2,
            max_evidence_total=10,
        ),
    )
    assert len(capped.detections) == 1
    assert capped.truncated is True
    assert capped.limit_reason == "detection_count"
    assert capped.detections[0].evidence_count == 1

    evidence_capped = detect_from_walk_result(
        walk,
        DetectionConfig(
            max_detections=10,
            max_evidence_per_detection=1,
            max_evidence_total=2,
        ),
    )
    assert evidence_capped.truncated is True
    assert evidence_capped.limit_reason == "evidence_paths"
    assert [item.name for item in evidence_capped.detections] == ["Go", "JavaScript"]
    assert sum(len(item.evidence_paths) for item in evidence_capped.detections) == 2
    assert evidence_capped.detections[0].truncated is False
    python = detect_from_walk_result(
        walk,
        DetectionConfig(
            max_detections=10,
            max_evidence_per_detection=1,
            max_evidence_total=10,
        ),
    )
    python_detection = next(item for item in python.detections if item.name == "Python")
    assert python_detection.evidence_paths == ("a.py",)
    assert python_detection.evidence_count == 3
    assert python_detection.truncated is True


def test_scan_truncation_propagates_without_claiming_complete_scan() -> None:
    walk = _walk(("a.py",), truncated=True)

    result = detect_from_walk_result(walk)

    assert result.scan_truncated is True
    assert result.scan_limit_reason == "file_count"
    assert result.detections[0].evidence_paths == ("a.py",)


def test_invalid_paths_are_not_used_as_evidence() -> None:
    walk = _walk(("/abs.py", "../escape.py", "ok.py", "back\\slash.py"))

    result = detect_from_walk_result(walk)

    assert result.invalid_files == 3
    assert result.detections[0].evidence_paths == ("ok.py",)
    assert "/abs.py" not in repr(result)


def test_registered_root_enforcement_and_replacement(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "app.py").write_text("content", encoding="utf-8")

    assert detect_project(store, ROOT_ID).detections
    with pytest.raises(WalkError) as unknown:
        detect_project(store, "missing")
    assert unknown.value.code == "project_unavailable"

    moved = tmp_path / "moved"
    root.rename(moved)
    with pytest.raises(WalkError) as unavailable:
        detect_project(store, ROOT_ID)
    assert unavailable.value.code == "project_unavailable"

    moved.rename(root)
    replacement = tmp_path / "replacement"
    root.rename(replacement)
    root.mkdir()
    with pytest.raises(WalkError) as replaced:
        detect_project(store, ROOT_ID)
    assert replaced.value.code == "project_root_replaced"


def test_detection_never_reads_source_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "app.py").write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "package.json").write_text('{"secret":"' + CONTENT_SENTINEL + '"}', encoding="utf-8")

    def forbidden_read(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("detector must not read file contents")

    monkeypatch.setattr(safe_access, "read_file", forbidden_read)
    result = detect_project(store, ROOT_ID)

    assert _names(result)
    assert CONTENT_SENTINEL not in repr(result)
    assert str(root) not in repr(result)


def test_cli_detect_is_private_and_summary_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    (root / (FILENAME_SENTINEL + ".py")).write_text(CONTENT_SENTINEL, encoding="utf-8")
    (root / "package.json").write_text('{"x":"' + CONTENT_SENTINEL + '"}', encoding="utf-8")
    ProjectRootStore(default_database(load_settings(require_provider=False))).register(
        ROOT_ID, root, actor="test"
    )

    result = runner.invoke(app, ["project", "detect", ROOT_ID])

    assert result.exit_code == 0, result.output
    assert "detector=repo-detect-v1" in result.output
    assert "kind=language name=Python" in result.output
    assert "evidence=1" in result.output
    assert FILENAME_SENTINEL not in result.output
    assert CONTENT_SENTINEL not in result.output
    assert str(root) not in result.output
