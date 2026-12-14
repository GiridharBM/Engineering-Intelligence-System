# SPDX-License-Identifier: Apache-2.0

"""Bounded, read-only Git metadata for explicitly registered project roots.

The adapter accepts only a project ID and resolves its root through the
durable registry. Git is invoked as a fixed argument vector with no shell:
it never receives model- or caller-supplied subcommands or arguments. The
result contains only repository kind, a validated branch name, the current
commit ID, detached/empty HEAD state and aggregate working-tree counts. It
never returns commit messages, remote URLs, filenames, file contents or
stderr text.

Registered-root identity is verified before and after subprocess work. The
`.git` entry itself must not be a symlink or junction. A linked worktree's
regular `.git` file (and Git's common-dir resolution) is a documented Git
boundary: Git resolves that admin directory itself, while this adapter still
anchors execution at the verified registered top-level directory and never
walks `.git` with the repository scanner.
"""

from __future__ import annotations

import contextlib
import math
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from eis.core.project_roots import ProjectRootRecord, ProjectRootRepository, is_junction
from eis.core.redaction import redact_text
from eis.core.safe_access import SafeAccessError, verify_root

MAX_GIT_TIMEOUT_SECONDS = 30.0
MAX_GIT_OUTPUT_BYTES = 16 * 1024 * 1024
_MIN_GIT_OUTPUT_BYTES = 1024

RepositoryKind = Literal["repository", "linked_worktree", "bare"]
WorkingTreeState = Literal["clean", "dirty", "not_applicable"]

_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_GLOBAL_GIT_OPTIONS: tuple[str, ...] = (
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.untrackedCache=false",
    "-c",
    "status.submoduleSummary=false",
    "-c",
    "maintenance.auto=false",
    "-c",
    "gc.auto=0",
)


class GitMetadataError(RuntimeError):
    """Raised with a stable, content-free error code; callers fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class GitAdapterConfig:
    """Per-invocation overall timeout and per-command output bound."""

    timeout_seconds: float = 5.0
    max_output_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        if not math.isfinite(self.timeout_seconds) or not (
            0 < self.timeout_seconds <= MAX_GIT_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds is outside the supported range")
        if not _MIN_GIT_OUTPUT_BYTES <= self.max_output_bytes <= MAX_GIT_OUTPUT_BYTES:
            raise ValueError("max_output_bytes is outside the supported range")


@dataclass(frozen=True)
class GitMetadata:
    """Content-free Git metadata needed by later M2 profiling."""

    project_id: str
    repository_kind: RepositoryKind
    branch: str | None
    head_sha: str | None
    detached_head: bool
    working_tree_state: WorkingTreeState
    changed_files: int
    staged_files: int
    unstaged_files: int
    untracked_files: int
    conflicted_files: int


@dataclass(frozen=True)
class _WorkingTreeCounts:
    changed_files: int = 0
    staged_files: int = 0
    unstaged_files: int = 0
    untracked_files: int = 0
    conflicted_files: int = 0


def read_git_metadata(
    repository: ProjectRootRepository,
    project_id: str,
    *,
    config: GitAdapterConfig | None = None,
) -> GitMetadata:
    """Read bounded metadata for one registered project without modifying it."""
    selected = config or GitAdapterConfig()
    record = repository.get(project_id)
    if record is None:
        raise GitMetadataError("project_unavailable")
    root = _verify(record)
    _assert_git_entry_safe(root)

    executable = shutil.which("git")
    if executable is None:
        raise GitMetadataError("git_unavailable")
    env = _git_env()
    deadline = time.monotonic() + selected.timeout_seconds

    def run(tail: Sequence[str]) -> tuple[int, bytes]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GitMetadataError("git_timeout")
        return _run_git(
            executable,
            tail,
            cwd=root,
            env=env,
            timeout_seconds=remaining,
            max_output_bytes=selected.max_output_bytes,
        )

    bare_code, bare_output = run(("rev-parse", "--is-bare-repository"))
    if bare_code != 0:
        raise GitMetadataError("not_a_repository")
    bare = _parse_bool(bare_output)

    repository_kind: RepositoryKind
    if bare:
        repository_kind = "bare"
    else:
        inside_code, inside_output = run(("rev-parse", "--is-inside-work-tree"))
        if inside_code != 0:
            raise GitMetadataError("git_command_failed")
        if not _parse_bool(inside_output):
            raise GitMetadataError("not_a_repository")

        top_code, top_output = run(("rev-parse", "--show-toplevel"))
        if top_code != 0:
            raise GitMetadataError("git_command_failed")
        if not _same_path(_decode(top_output).strip(), root):
            raise GitMetadataError("git_root_mismatch")

        git_dir_code, git_dir_output = run(("rev-parse", "--absolute-git-dir"))
        common_code, common_output = run(("rev-parse", "--git-common-dir"))
        if git_dir_code != 0 or common_code != 0:
            raise GitMetadataError("git_command_failed")
        git_dir = Path(os.path.abspath(_decode(git_dir_output).strip()))
        common_raw = _decode(common_output).strip()
        common_path = Path(common_raw)
        common_dir = common_path if common_path.is_absolute() else root / common_path
        common_dir = Path(os.path.abspath(str(common_dir)))
        repository_kind = "repository" if _same_path(git_dir, common_dir) else "linked_worktree"

    branch, detached_head, head_sha = _read_head(run)
    if bare:
        counts = _WorkingTreeCounts()
        working_tree_state: WorkingTreeState = "not_applicable"
    else:
        status_code, status_output = run(
            (
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=normal",
                "--ignore-submodules=all",
            )
        )
        if status_code != 0:
            raise GitMetadataError("git_command_failed")
        counts = _parse_status(status_output)
        working_tree_state = "dirty" if counts.changed_files else "clean"

    _verify(record)
    return GitMetadata(
        project_id=project_id,
        repository_kind=repository_kind,
        branch=branch,
        head_sha=head_sha,
        detached_head=detached_head,
        working_tree_state=working_tree_state,
        changed_files=counts.changed_files,
        staged_files=counts.staged_files,
        unstaged_files=counts.unstaged_files,
        untracked_files=counts.untracked_files,
        conflicted_files=counts.conflicted_files,
    )


def _read_head(
    run: Callable[[Sequence[str]], tuple[int, bytes]],
) -> tuple[str | None, bool, str | None]:
    symbolic_code, symbolic_output = run(("symbolic-ref", "--quiet", "--short", "HEAD"))
    head_code, head_output = run(("rev-parse", "--verify", "--quiet", "HEAD"))
    head_sha: str | None = None
    if head_code == 0:
        candidate = _decode(head_output).strip()
        if not _COMMIT_RE.fullmatch(candidate):
            raise GitMetadataError("git_output_invalid")
        head_sha = candidate
    elif head_code != 1 or head_output.strip():
        raise GitMetadataError("git_command_failed")

    if symbolic_code == 0:
        return _safe_branch(_decode(symbolic_output).strip()), False, head_sha
    if symbolic_code == 1 and head_sha is not None:
        return None, True, head_sha
    raise GitMetadataError("git_output_invalid")


def _parse_status(output: bytes) -> _WorkingTreeCounts:
    """Count porcelain entries without decoding or retaining filenames."""
    if not output:
        return _WorkingTreeCounts()
    if not output.endswith(b"\x00"):
        raise GitMetadataError("git_output_invalid")
    records = output.split(b"\x00")[:-1]
    staged = 0
    unstaged = 0
    untracked = 0
    conflicted = 0
    changed = 0
    index = 0
    while index < len(records):
        record = records[index]
        if len(record) < 3 or record[2:3] != b" ":
            raise GitMetadataError("git_output_invalid")
        try:
            code = record[:2].decode("ascii")
        except UnicodeDecodeError:
            raise GitMetadataError("git_output_invalid") from None
        if any(character not in " MADRCTU?!" for character in code):
            raise GitMetadataError("git_output_invalid")
        if code == "??":
            untracked += 1
        elif "U" in code or code in {"AA", "DD"}:
            conflicted += 1
        elif code != "!!":
            if code[0] != " ":
                staged += 1
            if code[1] != " ":
                unstaged += 1
        changed += 1
        index += 2 if ("R" in code or "C" in code) else 1
        if index > len(records):
            raise GitMetadataError("git_output_invalid")
    return _WorkingTreeCounts(
        changed_files=changed,
        staged_files=staged,
        unstaged_files=unstaged,
        untracked_files=untracked,
        conflicted_files=conflicted,
    )


def _run_git(
    executable: str,
    tail: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: float,
    max_output_bytes: int,
) -> tuple[int, bytes]:
    argv = [executable, *_GLOBAL_GIT_OPTIONS, *tail]
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=dict(env),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError:
        raise GitMetadataError("git_unavailable") from None

    output = bytearray()
    overflow = threading.Event()

    def drain() -> None:
        stream = process.stdout
        if stream is None:
            return
        while chunk := stream.read(8192):
            remaining = max_output_bytes - len(output)
            if remaining > 0:
                output.extend(chunk[:remaining])
            if len(chunk) > remaining:
                overflow.set()
                with contextlib.suppress(OSError):
                    process.kill()
                return

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        returncode = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait()
        finally:
            reader.join(timeout=1)
        raise GitMetadataError("git_timeout") from None
    reader.join(timeout=1)
    if overflow.is_set():
        raise GitMetadataError("git_output_too_large")
    return returncode, bytes(output)


def _git_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}
    }
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
        }
    )
    return env


def _verify(record: ProjectRootRecord) -> Path:
    try:
        return verify_root(record)
    except SafeAccessError as exc:
        raise GitMetadataError(exc.code) from None


def _assert_git_entry_safe(root: Path) -> None:
    path = root / ".git"
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        raise GitMetadataError("git_metadata_unsafe") from None
    if (
        stat.S_ISLNK(metadata.st_mode)
        or is_junction(path)
        or not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode))
    ):
        raise GitMetadataError("git_metadata_unsafe")


def _parse_bool(output: bytes) -> bool:
    text = _decode(output).strip()
    if text == "true":
        return True
    if text == "false":
        return False
    raise GitMetadataError("git_output_invalid")


def _decode(output: bytes) -> str:
    try:
        return output.decode("utf-8")
    except UnicodeDecodeError:
        raise GitMetadataError("git_output_invalid") from None


def _safe_branch(value: str) -> str | None:
    if (
        not _BRANCH_RE.fullmatch(value)
        or ".." in value
        or "//" in value
        or value.endswith((".", "/", ".lock"))
        or redact_text(value) != value
    ):
        return None
    return value


def _same_path(first: str | Path, second: str | Path) -> bool:
    left = os.path.normcase(os.path.abspath(str(first)))
    right = os.path.normcase(os.path.abspath(str(second)))
    return left == right
