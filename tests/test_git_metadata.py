# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only Git metadata adapter tests."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.git_metadata import GitAdapterConfig, GitMetadataError, read_git_metadata
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.project_roots import ProjectRootStore

ROOT_ID = "demo"
runner = CliRunner()
SENTINEL = "sentinel-secret-value"
COMMIT_SENTINEL = "commit-message-sentinel"
FILENAME_SENTINEL = "secret-filename-sentinel"
FAKE_SHA = "a" * 40


def _store(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return database, ProjectRootStore(database)


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_AUTHOR_NAME": "EIS Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "EIS Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=root,
        env=_git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=check,
    )


def _init_repo(
    tmp_path: Path,
    *,
    root_name: str = "project",
    commit_message: str = "initial",
) -> tuple[SqliteDatabase, ProjectRootStore, Path, str]:
    if shutil.which("git") is None:
        pytest.skip("git executable unavailable")
    root = tmp_path / root_name
    root.mkdir(exist_ok=True)
    _git(root, "init", "-b", "main")
    (root / "app.py").write_text("content\n", encoding="utf-8")
    _git(root, "add", "app.py")
    _git(root, "commit", "-m", commit_message)
    sha = _git(root, "rev-parse", "HEAD").stdout.strip()
    database, store = _store(tmp_path)
    store.register(ROOT_ID, root, actor="test")
    return database, store, root, sha


def _fake_process(
    output: bytes = b"",
    returncode: int = 0,
    *,
    timeout: bool = False,
) -> Any:
    class FakeProcess:
        def __init__(self) -> None:
            self.stdout = io.BytesIO(output)
            self.returncode = returncode
            self.killed = False
            self._timeout = timeout

        def wait(self, timeout: float | None = None) -> int:
            if self._timeout and not self.killed:
                raise subprocess.TimeoutExpired("git", timeout or 0)
            return self.returncode

        def kill(self) -> None:
            self.killed = True
            self.returncode = -9

    return FakeProcess()


def _fake_popen(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> list[tuple[list[str], dict[str, Any]]]:
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_popen(args: list[str], **kwargs: Any) -> Any:
        calls.append((list(args), dict(kwargs)))
        return handler(args, kwargs)

    monkeypatch.setattr("eis.core.git_metadata.shutil.which", lambda _: "git")
    monkeypatch.setattr("eis.core.git_metadata.subprocess.Popen", fake_popen)
    return calls


def _fake_handler(root: Path, *, status_output: bytes = b"") -> Any:
    def handler(args: list[str], kwargs: dict[str, Any]) -> Any:
        if "--is-bare-repository" in args:
            return _fake_process(b"false\n")
        if "--is-inside-work-tree" in args:
            return _fake_process(b"true\n")
        if "--show-toplevel" in args:
            return _fake_process((str(root) + "\n").encode())
        if "--absolute-git-dir" in args:
            return _fake_process((str(root / ".git") + "\n").encode())
        if "--git-common-dir" in args:
            return _fake_process(b".git\n")
        if "symbolic-ref" in args:
            return _fake_process(b"main\n")
        if "rev-parse" in args and "HEAD" in args:
            return _fake_process((FAKE_SHA + "\n").encode())
        if "status" in args:
            return _fake_process(status_output)
        raise AssertionError(f"unexpected git argv: {args}")

    return handler


def test_clean_repository_metadata_is_deterministic_and_read_only(tmp_path: Path) -> None:
    _, store, root, sha = _init_repo(tmp_path, commit_message=COMMIT_SENTINEL)
    _git(root, "remote", "add", "origin", f"https://user:{SENTINEL}@example.invalid/repo.git")
    watched = [root / ".git" / name for name in ("index", "HEAD", "config")]
    before = {path.name: path.read_bytes() for path in watched if path.exists()}

    first = read_git_metadata(store, ROOT_ID)
    second = read_git_metadata(store, ROOT_ID)
    after = {path.name: path.read_bytes() for path in watched if path.exists()}

    assert first == second
    assert first.repository_kind == "repository"
    assert first.branch == "main"
    assert first.head_sha == sha
    assert first.detached_head is False
    assert first.working_tree_state == "clean"
    assert first.changed_files == 0
    assert SENTINEL not in repr(first)
    assert COMMIT_SENTINEL not in repr(first)
    assert str(root) not in repr(first)
    assert after == before


def test_dirty_repository_counts_without_filenames(tmp_path: Path) -> None:
    _, store, root, _sha = _init_repo(tmp_path)
    (root / "app.py").write_text("dirty\n", encoding="utf-8")
    (root / "staged.py").write_text("staged\n", encoding="utf-8")
    _git(root, "add", "staged.py")
    (root / FILENAME_SENTINEL).write_text("untracked\n", encoding="utf-8")

    result = read_git_metadata(store, ROOT_ID)

    assert result.working_tree_state == "dirty"
    assert result.staged_files == 1
    assert result.unstaged_files == 1
    assert result.untracked_files == 1
    assert result.conflicted_files == 0
    assert result.changed_files == 3
    assert FILENAME_SENTINEL not in repr(result)
    assert str(root) not in repr(result)


def test_detached_head_and_empty_repository(tmp_path: Path) -> None:
    _, store, root, sha = _init_repo(tmp_path)
    _git(root, "checkout", "--detach", "HEAD")
    detached = read_git_metadata(store, ROOT_ID)
    assert detached.branch is None
    assert detached.detached_head is True
    assert detached.head_sha == sha

    empty = tmp_path / "empty"
    empty.mkdir()
    _git(empty, "init", "-b", "main")
    store.register("empty", empty, actor="test")
    result = read_git_metadata(store, "empty")
    assert result.branch == "main"
    assert result.head_sha is None
    assert result.detached_head is False
    assert result.working_tree_state == "clean"


def test_bare_repository_and_linked_worktree(tmp_path: Path) -> None:
    _, store, root, sha = _init_repo(tmp_path)
    bare = tmp_path / "bare.git"
    _git(tmp_path, "clone", "--bare", str(root), str(bare))
    store.register("bare", bare, actor="test")
    bare_result = read_git_metadata(store, "bare")
    assert bare_result.repository_kind == "bare"
    assert bare_result.branch == "main"
    assert bare_result.head_sha == sha
    assert bare_result.working_tree_state == "not_applicable"
    assert bare_result.changed_files == 0

    linked = tmp_path / "linked"
    _git(root, "worktree", "add", str(linked), "HEAD")
    store.register("linked", linked, actor="test")
    linked_result = read_git_metadata(store, "linked")
    assert linked_result.repository_kind == "linked_worktree"
    assert linked_result.branch is None  # worktree add detaches by default here
    assert linked_result.detached_head is True
    assert linked_result.head_sha == sha


def test_non_repository_and_root_mismatch_fail_closed(tmp_path: Path) -> None:
    _, store, root = _fixture(tmp_path)
    with pytest.raises(GitMetadataError) as not_repo:
        read_git_metadata(store, ROOT_ID)
    # Outside CI the temp tree may sit under an ancestor repository, which the
    # top-level/root check also rejects; hosted temp dirs report not_a_repository.
    assert not_repo.value.code in {"not_a_repository", "git_root_mismatch"}

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _git(repo_root, "init", "-b", "main")
    subdir = repo_root / "sub"
    subdir.mkdir()
    store.register("sub", subdir, actor="test")
    with pytest.raises(GitMetadataError) as mismatch:
        read_git_metadata(store, "sub")
    assert mismatch.value.code == "git_root_mismatch"


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, ProjectRootStore, Path]:
    root = tmp_path / "project"
    root.mkdir()
    database, store = _store(tmp_path)
    store.register(ROOT_ID, root, actor="test")
    return database, store, root


def test_missing_and_replaced_root_fail_closed_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)
    calls: list[list[str]] = []

    def forbidden_popen(args: list[str], **kwargs: Any) -> Any:
        calls.append(list(args))
        raise AssertionError("git must not run for an invalid root")

    monkeypatch.setattr("eis.core.git_metadata.subprocess.Popen", forbidden_popen)
    with pytest.raises(GitMetadataError) as unknown:
        read_git_metadata(store, "missing")
    assert unknown.value.code == "project_unavailable"

    moved = tmp_path / "moved"
    root.rename(moved)
    with pytest.raises(GitMetadataError) as unavailable:
        read_git_metadata(store, ROOT_ID)
    assert unavailable.value.code == "project_unavailable"

    moved.rename(root)
    replacement = tmp_path / "replacement"
    root.rename(replacement)
    root.mkdir()
    with pytest.raises(GitMetadataError) as replaced:
        read_git_metadata(store, ROOT_ID)
    assert replaced.value.code == "project_root_replaced"
    assert calls == []


def test_git_entry_symlink_is_rejected_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, store, root, _sha = _init_repo(tmp_path)
    real_git = root / ".git"
    saved_git = tmp_path / "saved-git"
    real_git.rename(saved_git)
    try:
        (root / ".git").symlink_to(saved_git, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlink creation unavailable")
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "eis.core.git_metadata.subprocess.Popen",
        lambda *args, **kwargs: calls.append(list(args)),
    )

    with pytest.raises(GitMetadataError) as unsafe:
        read_git_metadata(store, ROOT_ID)

    assert unsafe.value.code == "git_metadata_unsafe"
    assert calls == []
    assert database.path.exists()


def test_fixed_argv_no_shell_scrubbed_env_and_aggregate_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)
    monkeypatch.setenv("GIT_DIR", SENTINEL)
    monkeypatch.setenv("EIS_SECRET_SENTINEL", SENTINEL)
    status = (
        b" M " + FILENAME_SENTINEL.encode() + b".txt\x00"
        b"A  staged.txt\x00"
        b"?? untracked.txt\x00"
        b"UU conflict.txt\x00"
    )
    calls = _fake_popen(monkeypatch, _fake_handler(root, status_output=status))

    result = read_git_metadata(store, ROOT_ID)

    assert result.working_tree_state == "dirty"
    assert result.changed_files == 4
    assert result.staged_files == 1
    assert result.unstaged_files == 1
    assert result.untracked_files == 1
    assert result.conflicted_files == 1
    assert FILENAME_SENTINEL not in repr(result)
    assert SENTINEL not in repr(result)
    assert str(root) not in repr(result)
    assert calls
    for args, kwargs in calls:
        assert kwargs["shell"] is False
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["cwd"] == root
        assert "--no-optional-locks" in args
        assert "remote" not in args
        assert "log" not in args
        assert "config" not in args
        assert "checkout" not in args
        env = kwargs["env"]
        assert "GIT_DIR" not in env
        assert SENTINEL not in str(env)
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_missing_executable_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, store, _root = _fixture(tmp_path)
    monkeypatch.setattr("eis.core.git_metadata.shutil.which", lambda _: None)
    with pytest.raises(GitMetadataError) as missing:
        read_git_metadata(store, ROOT_ID)
    assert missing.value.code == "git_unavailable"


def test_timeout_and_output_overflow_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)

    def timing_out(args: list[str], kwargs: dict[str, Any]) -> Any:
        return _fake_process(b"", timeout=True)

    _fake_popen(monkeypatch, timing_out)
    with pytest.raises(GitMetadataError) as timed_out:
        read_git_metadata(store, ROOT_ID, config=GitAdapterConfig(timeout_seconds=0.1))
    assert timed_out.value.code == "git_timeout"

    oversized_status = b" M " + b"x" * 2048 + b"\x00"
    _fake_popen(monkeypatch, _fake_handler(root, status_output=oversized_status))
    with pytest.raises(GitMetadataError) as overflow:
        read_git_metadata(
            store,
            ROOT_ID,
            config=GitAdapterConfig(timeout_seconds=2.0, max_output_bytes=1024),
        )
    assert overflow.value.code == "git_output_too_large"


def test_invalid_encoding_and_subprocess_failure_are_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, root = _fixture(tmp_path)

    def invalid_encoding(args: list[str], kwargs: dict[str, Any]) -> Any:
        return _fake_process(b"\xff\n")

    _fake_popen(monkeypatch, invalid_encoding)
    with pytest.raises(GitMetadataError) as invalid:
        read_git_metadata(store, ROOT_ID)
    assert invalid.value.code == "git_output_invalid"

    def handler(args: list[str], kwargs: dict[str, Any]) -> Any:
        if "--show-toplevel" in args:
            return _fake_process(b"fatal: " + SENTINEL.encode() + b"\n", returncode=128)
        return _fake_handler(root)(args, kwargs)

    _fake_popen(monkeypatch, handler)
    with pytest.raises(GitMetadataError) as failed:
        read_git_metadata(store, ROOT_ID)
    assert failed.value.code == "git_command_failed"
    assert SENTINEL not in str(failed.value)
    assert SENTINEL not in repr(failed.value)


def test_secret_shaped_branch_is_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, store, root = _fixture(tmp_path)
    sentinel_branch = "feature/" + "AK" + "IA" + "A" * 16

    def handler(args: list[str], kwargs: dict[str, Any]) -> Any:
        if "symbolic-ref" in args:
            return _fake_process((sentinel_branch + "\n").encode())
        return _fake_handler(root)(args, kwargs)

    _fake_popen(monkeypatch, handler)
    result = read_git_metadata(store, ROOT_ID)

    assert result.branch is None
    assert SENTINEL.rstrip("value") not in repr(result)
    assert sentinel_branch not in repr(result)


def test_cli_project_git_is_private_and_content_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    root = tmp_path / "project"
    root.mkdir()
    _git(root, "init", "-b", "main")
    (root / "app.py").write_text("content\n", encoding="utf-8")
    _git(root, "add", "app.py")
    _git(root, "commit", "-m", COMMIT_SENTINEL)
    (root / FILENAME_SENTINEL).write_text("dirty\n", encoding="utf-8")
    ProjectRootStore(default_database(load_settings(require_provider=False))).register(
        ROOT_ID, root, actor="test"
    )

    result = runner.invoke(app, ["project", "git", ROOT_ID])

    assert result.exit_code == 0, result.output
    assert f"project_id={ROOT_ID}" in result.output
    assert "repository=repository" in result.output
    assert "branch=main" in result.output
    assert "working_tree=dirty" in result.output
    assert "untracked_files=1" in result.output
    assert FILENAME_SENTINEL not in result.output
    assert COMMIT_SENTINEL not in result.output
    assert str(root) not in result.output
