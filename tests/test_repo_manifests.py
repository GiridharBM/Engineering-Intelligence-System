# SPDX-License-Identifier: Apache-2.0

"""Bounded manifest/lockfile parser tests for M2."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core import repo_manifests, safe_access
from eis.core.repo_manifests import ManifestParserConfig, parse_project_manifests
from eis.core.repo_walker import WalkConfig
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore

ROOT_ID = "demo"
runner = CliRunner()
SENTINEL = "sentinel-secret-value"


def _store(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return database, ProjectRootStore(database)


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, Path]:
    root = tmp_path / "project"
    root.mkdir()
    database, store = _store(tmp_path)
    store.register(ROOT_ID, root, actor="test")
    return database, store, root


def _write(root: Path, relative: str, content: str | bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _only(result: object) -> Any:
    assert len(result.manifests) == 1  # type: ignore[attr-defined]
    return result.manifests[0]  # type: ignore[attr-defined]


def _record_reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    original = safe_access.read_file

    def recording(record: object, path: str, max_bytes: int) -> bytes:
        calls.append(path)
        return original(record, path, max_bytes)  # type: ignore[arg-type]

    monkeypatch.setattr(repo_manifests, "read_file", recording)
    return calls


def test_valid_monorepo_manifests_are_bounded_and_scoped(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    _write(
        root,
        "web/package.json",
        json.dumps(
            {
                "name": "web",
                "version": "1.2.3",
                "scripts": {"build": SENTINEL},
                "repository": f"https://user:{SENTINEL}@example.invalid/repo.git",
                "dependencies": {"react": "^18.2.0"},
                "devDependencies": {"typescript": "~5.0.0"},
            }
        ),
    )
    _write(
        root,
        "web/package-lock.json",
        json.dumps(
            {
                "name": "web",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web"},
                    "node_modules/react": {"version": "18.2.0"},
                },
            }
        ),
    )
    _write(
        root,
        "py/pyproject.toml",
        '[project]\nname="api"\nversion="0.4.0"\ndescription="'
        + SENTINEL
        + '"\ndependencies=["requests>=2", "Django"]\n\n'
        '[build-system]\nrequires=["setuptools>=68"]\n',
    )
    _write(root, "py/requirements.txt", "flask>=3\n# comment\nnumpy ; python_version>'3.11'\n")
    _write(
        root,
        "rust/Cargo.toml",
        '[package]\nname="core"\nversion="0.1.0"\n\n'
        '[dependencies]\nserde="1.0"\ntokio={version="1", features=["full"]}\n\n'
        '[dev-dependencies]\nassert_cmd="2"\n',
    )
    _write(
        root,
        "rust/Cargo.lock",
        'version=3\n\n[[package]]\nname="serde"\nversion="1.0.0"\n\n'
        '[[package]]\nname="tokio"\nversion="1.0.0"\n',
    )
    _write(
        root,
        "go/go.mod",
        f"module example.invalid/{SENTINEL}\n\ngo 1.22\n\nrequire (\n"
        "github.com/example/one v1.0.0\n"
        "github.com/example/two v1.2.3\n)\n",
    )

    result = parse_project_manifests(store, ROOT_ID)

    assert result.issues == ()
    assert result.truncated is False
    assert [item.path for item in result.manifests] == [
        "go/go.mod",
        "py/pyproject.toml",
        "py/requirements.txt",
        "rust/Cargo.lock",
        "rust/Cargo.toml",
        "web/package-lock.json",
        "web/package.json",
    ]
    by_path = {item.path: item for item in result.manifests}
    assert by_path["web/package.json"].fields == (
        "dependencies",
        "devDependencies",
        "version",
    )
    assert by_path["web/package.json"].declared_version == "1.2.3"
    assert {
        (dep.name, dep.version, dep.kind) for dep in by_path["web/package.json"].dependencies
    } == {
        ("react", "^18.2.0", "runtime"),
        ("typescript", "~5.0.0", "development"),
    }
    assert by_path["web/package-lock.json"].dependency_count == 1
    assert by_path["py/pyproject.toml"].declared_version == "0.4.0"
    assert {dep.name for dep in by_path["py/pyproject.toml"].dependencies} == {
        "django",
        "requests",
        "setuptools",
    }
    assert {dep.name for dep in by_path["py/requirements.txt"].dependencies} == {
        "flask",
        "numpy",
    }
    assert by_path["rust/Cargo.toml"].declared_version == "0.1.0"
    assert {dep.name for dep in by_path["rust/Cargo.toml"].dependencies} == {
        "assert_cmd",
        "serde",
        "tokio",
    }
    assert by_path["rust/Cargo.lock"].dependency_count == 2
    assert by_path["go/go.mod"].dependency_count == 2
    assert by_path["go/go.mod"].declared_version == "1.22"
    assert by_path["go/go.mod"].dependencies == ()
    assert all(len(item.content_sha256) == 64 for item in result.manifests)
    assert SENTINEL not in repr(result)
    assert str(root) not in repr(result)


@pytest.mark.parametrize(
    ("relative", "content", "code"),
    [
        ("package.json", '{"name":}', "manifest_invalid"),
        ("package.json", '{"name":"x","name":"y"}', "manifest_duplicate_key"),
        ("package.json", b"\xff\xfe", "manifest_encoding_invalid"),
        (
            "package-lock.json",
            '{"lockfileVersion":99,"packages":{}}',
            "manifest_unsupported_version",
        ),
        ("Cargo.lock", "version=99\n", "manifest_unsupported_version"),
        ("go.mod", "module example.com/x\n\ngo 2.0\n", "manifest_unsupported_version"),
        ("pyproject.toml", '[project]\nname="a"\nname="b"\n', "manifest_duplicate_key"),
        (
            "requirements.txt",
            "--index-url https://example.invalid/simple\n",
            "manifest_unsupported",
        ),
    ],
)
def test_malformed_manifests_fail_closed_without_echoing_content(
    tmp_path: Path, relative: str, content: str | bytes, code: str
) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, relative, content)

    result = parse_project_manifests(store, ROOT_ID)

    assert result.manifests == ()
    assert [(issue.path, issue.code) for issue in result.issues] == [(relative, code)]
    assert SENTINEL not in repr(result)
    assert str(root) not in repr(result)


def test_deeply_nested_and_invalid_dependency_inputs_are_rejected(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    nested = "[" * 40 + "]" * 40
    _write(root, "package.json", '{"data":' + nested + "}")
    _write(
        root,
        "other/package.json",
        '{"dependencies":{"react":"https://user:' + SENTINEL + '@example.invalid/x.tgz"}}',
    )

    result = parse_project_manifests(store, ROOT_ID)

    assert result.manifests == ()
    assert {(issue.path, issue.code) for issue in result.issues} == {
        ("package.json", "manifest_too_deep"),
        ("other/package.json", "manifest_invalid_dependency"),
    }
    assert SENTINEL not in repr(result)


def test_oversized_dependency_cap_and_invalid_paths(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "package.json", '{"dependencies":{"a":"1","b":"2","c":"3"}}')
    _write(root, "big/package.json", "x" * 2048)

    result = parse_project_manifests(
        store,
        ROOT_ID,
        parser_config=ManifestParserConfig(
            max_bytes_per_file=1024,
            max_total_bytes=4096,
            max_dependencies_per_file=2,
        ),
    )

    by_path = {item.path: item for item in result.manifests}
    assert by_path["package.json"].dependency_count == 3
    assert len(by_path["package.json"].dependencies) == 2
    assert by_path["package.json"].dependencies_truncated is True
    assert result.truncated is True
    assert result.limit_reason == "dependencies"
    assert ("big/package.json", "manifest_too_large") in {
        (issue.path, issue.code) for issue in result.issues
    }


def test_count_total_and_time_caps_are_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "a/package.json", '{"dependencies":{}}')
    _write(root, "b/package.json", '{"dependencies":{}}')

    counted = parse_project_manifests(
        store, ROOT_ID, parser_config=ManifestParserConfig(max_files=1)
    )
    assert len(counted.manifests) == 1
    assert counted.limit_reason == "manifest_count"

    _write(root, "a/package.json", " " * 990 + '{"dependencies":{}}')
    total = parse_project_manifests(
        store,
        ROOT_ID,
        parser_config=ManifestParserConfig(max_bytes_per_file=1024, max_total_bytes=1024),
    )
    assert total.limit_reason == "total_bytes"

    values = iter([100.0, 102.0])
    monkeypatch.setattr(repo_manifests.time, "monotonic", lambda: next(values))
    timed = parse_project_manifests(
        store, ROOT_ID, parser_config=ManifestParserConfig(timeout_seconds=1.0)
    )
    assert timed.manifests == ()
    assert timed.limit_reason == "time"


def test_only_allowlisted_admitted_files_are_opened_and_no_subprocess_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "package.json", '{"dependencies":{"react":"1"}}')
    _write(root, "random.json", '{"dependencies":{"evil":"1"}}')
    _write(root, "notes.txt", SENTINEL)
    _write(root, "ignored/package.json", '{"dependencies":{"evil":"1"}}')
    reads = _record_reads(monkeypatch)

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("manifest parser must not run subprocesses")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    result = parse_project_manifests(
        store,
        ROOT_ID,
        walk_config=WalkConfig(exclude_patterns=("ignored",)),
    )

    assert [item.path for item in result.manifests] == ["package.json"]
    assert reads == ["package.json"]
    assert SENTINEL not in repr(result)


def test_symlink_manifest_is_not_admitted(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text('{"dependencies":{"react":"1"}}', encoding="utf-8")
    try:
        (root / "package.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")

    result = parse_project_manifests(store, ROOT_ID)

    assert result.manifests == ()
    assert result.issues == ()


def test_case_colliding_manifests_are_both_parsed_not_merged(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    (root / "Package.json").write_text('{"dependencies":{"react":"1"}}', encoding="utf-8")
    try:
        (root / "package.json").write_text('{"dependencies":{"vue":"2"}}', encoding="utf-8")
    except FileExistsError:
        pytest.skip("case-sensitive filesystem required")
    if len(set(os.listdir(root))) < 2:
        pytest.skip("case-sensitive filesystem required")

    result = parse_project_manifests(store, ROOT_ID)

    assert result.case_collisions == (("Package.json", "package.json"),)
    assert [item.path for item in result.manifests] == ["Package.json", "package.json"]
    assert {item.dependencies[0].name for item in result.manifests} == {"react", "vue"}


def test_walker_truncation_is_propagated(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "a/package.json", '{"dependencies":{"a":"1"}}')
    _write(root, "b/package.json", '{"dependencies":{"b":"1"}}')

    result = parse_project_manifests(store, ROOT_ID, walk_config=WalkConfig(max_files=1))

    assert result.scan_truncated is True
    assert result.scan_limit_reason == "file_count"
    assert [item.path for item in result.manifests] == ["a/package.json"]


def test_registered_root_enforcement_and_replacement(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "package.json", '{"dependencies":{}}')

    assert parse_project_manifests(store, ROOT_ID).manifests
    with pytest.raises(Exception) as unknown:
        parse_project_manifests(store, "missing")
    assert getattr(unknown.value, "code", None) == "project_unavailable"

    moved = tmp_path / "moved"
    root.rename(moved)
    with pytest.raises(Exception) as unavailable:
        parse_project_manifests(store, ROOT_ID)
    assert getattr(unavailable.value, "code", None) == "project_unavailable"

    moved.rename(root)
    replacement = tmp_path / "replacement"
    root.rename(replacement)
    root.mkdir()
    with pytest.raises(Exception) as replaced:
        parse_project_manifests(store, ROOT_ID)
    assert getattr(replaced.value, "code", None) == "project_root_replaced"


def test_results_are_deterministic(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    _write(root, "package.json", '{"version":"1.0.0","dependencies":{"b":"2","a":"1"}}')

    first = parse_project_manifests(store, ROOT_ID)
    second = parse_project_manifests(store, ROOT_ID)

    assert first == second
    assert [dep.name for dep in first.manifests[0].dependencies] == ["a", "b"]


def test_cli_manifests_summary_never_prints_paths_or_sentinels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    _write(
        root,
        "package.json",
        '{"version":"1.0.0","scripts":{"x":"' + SENTINEL + '"},"dependencies":{"react":"1"}}',
    )
    ProjectRootStore(default_database(load_settings(require_provider=False))).register(
        ROOT_ID, root, actor="test"
    )

    result = runner.invoke(app, ["project", "manifests", ROOT_ID])

    assert result.exit_code == 0, result.output
    assert "format=npm" in result.output
    assert "dependencies=1" in result.output
    assert "package.json" not in result.output
    assert SENTINEL not in result.output
    assert str(root) not in result.output
