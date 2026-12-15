# SPDX-License-Identifier: Apache-2.0

"""NFR-01 benchmark script/result and hosted-workflow invariant tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "benchmark_nfr01.py"
WORKFLOW = ROOT / ".github" / "workflows" / "nfr01.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _load_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("benchmark_nfr01", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tiny_kwargs() -> dict[str, object]:
    return {"directories": 2, "files_per_directory": 10, "py_files": 2}


def test_fixture_generation_is_deterministic(tmp_path: Path) -> None:
    module = _load_module()
    first = tmp_path / "first"
    second = tmp_path / "second"
    stats_first = module.generate_fixture(first, **_tiny_kwargs())
    stats_second = module.generate_fixture(second, **_tiny_kwargs())
    assert (
        stats_first
        == stats_second
        == {
            "directories": 2,
            "file_count": 20,
            "manifests": 5,
            "py_files": 2,
        }
    )

    def snapshot(root: Path) -> dict[str, str]:
        return {
            path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    assert snapshot(first) == snapshot(second)
    assert len(snapshot(first)) == 20


def test_benchmark_result_schema_and_no_absolute_paths(tmp_path: Path) -> None:
    module = _load_module()
    result = module.run_benchmark(tmp_path, **_tiny_kwargs())  # type: ignore[arg-type]

    assert result["benchmark"] == "nfr01-50k-scan"
    assert result["threshold_seconds"] == 60.0
    assert result["result"] == "pass"
    assert all(result["checks"].values())  # type: ignore[attr-defined]
    assert result["scan"]["file_count"] == 20  # type: ignore[index]
    assert result["scan"]["truncated"] is False  # type: ignore[index]
    assert result["scan"]["manifest_count"] == 5  # type: ignore[index]
    assert result["scan"]["manifest_issue_count"] == 0  # type: ignore[index]
    for value in result["hashes"].values():  # type: ignore[attr-defined]
        assert re.fullmatch(r"[0-9a-f]{64}", value)
    encoded = json.dumps(result)
    assert str(tmp_path) not in encoded
    assert json.loads(encoded) == result


def test_benchmark_failure_is_reported_not_raised(tmp_path: Path) -> None:
    module = _load_module()
    zero_threshold = module.run_benchmark(
        tmp_path / "zero",
        threshold_seconds=0.0,
        **_tiny_kwargs(),  # type: ignore[arg-type]
    )
    assert zero_threshold["result"] == "fail"
    assert zero_threshold["checks"]["elapsed_within_threshold"] is False  # type: ignore[index]

    truncated = module.run_benchmark(
        tmp_path / "trunc",
        walk_max_files=5,
        **_tiny_kwargs(),  # type: ignore[arg-type]
    )
    assert truncated["result"] == "fail"
    assert truncated["checks"]["file_count_ok"] is False  # type: ignore[index]
    assert truncated["checks"]["no_truncation"] is False  # type: ignore[index]
    assert truncated["scan"]["truncated"] is True  # type: ignore[index]


def test_workflow_triggers_permissions_and_bounds() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert 'cron: "23 4 * * *"' in text
    assert "workflow_dispatch:" in text
    assert "pull_request" not in text
    assert "push:" not in text
    assert re.search(r"(?m)^permissions:\n  contents: read$", text)
    assert "write-all" not in text
    assert "timeout-minutes: 20" in text
    assert "concurrency:" in text
    assert "cancel-in-progress: false" in text
    assert "secrets." not in text
    assert ".env" not in text
    assert "persist-credentials: false" in text


def test_workflow_actions_are_pinned_and_artifact_is_result_only() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    for line in text.splitlines():
        if "uses:" in line:
            ref = line.split("uses:", 1)[1].strip().split(" ")[0]
            _action, _, sha = ref.partition("@")
            assert SHA_RE.fullmatch(sha), ref
            assert re.search(r"# v\d+", line), line
    assert "scripts/benchmark_nfr01.py" in text
    assert "path: benchmark-result/nfr01-result.json" in text
    assert "retention-days: 30" in text
    assert "if: always()" in text
    # The generated fixture itself must never be uploaded: the only upload
    # path is the small JSON result.
    upload_paths = re.findall(r"(?m)^\s+path:\s*(\S+)$", text)
    assert upload_paths == ["benchmark-result/nfr01-result.json"]


def test_benchmark_is_not_part_of_pull_request_ci() -> None:
    ci_text = CI.read_text(encoding="utf-8")
    assert "benchmark_nfr01" not in ci_text
    assert "nfr01" not in ci_text.lower()
    assert "EIS_RUN_PERF" not in ci_text
