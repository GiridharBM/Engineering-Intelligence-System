# SPDX-License-Identifier: Apache-2.0

"""Hosted/local NFR-01 benchmark: cold scan of a deterministic 50k-file fixture.

NFR-01 (docs/EIS_PRODUCT_SPEC.md): "Cold project scan of a 50k-file repository
<= 60 s on a 4-core laptop, excluding dependency downloads". The timed work is
the real registered-root scan path: ``create_project_scan_snapshot`` (bounded
walker + detector + allowlisted manifest parsing + audit-atomic snapshot
persist) followed by durable profile derivation. Fixture creation is timed
and reported separately and excluded from the scan elapsed, matching the
existing local benchmark convention in tests/test_repo_walker.py; there are
no dependency downloads and no network use. A second, warm scan checks that
summaries/hashes are deterministic. The result is written as JSON with no
absolute paths; the generated fixture is deleted afterwards and never
uploaded.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import tempfile
import time
from pathlib import Path

from eis.core.project_scans import (
    create_project_scan_snapshot,
    derive_project_profile,
)
from eis.core.repo_walker import WalkConfig
from eis.storage.db import SqliteDatabase
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore

PROJECT_ID = "bench50k"
THRESHOLD_SECONDS = 60.0
MANIFESTS: tuple[tuple[str, str], ...] = (
    (
        "package.json",
        '{"name":"bench","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}\n',
    ),
    (
        "pyproject.toml",
        '[project]\nname = "bench"\nversion = "1.0.0"\ndependencies = ["requests"]\n',
    ),
    ("requirements.txt", "requests\n"),
    ("go.mod", "module example.com/bench\n\ngo 1.22\n"),
    ("Cargo.toml", '[package]\nname = "bench"\nversion = "1.0.0"\n'),
)
PY_CONTENT = "value = 1\n"


def generate_fixture(
    root: Path,
    *,
    directories: int = 100,
    files_per_directory: int = 500,
    py_files: int = 40,
    manifests: tuple[tuple[str, str], ...] = MANIFESTS,
) -> dict[str, int]:
    """Create the deterministic synthetic fixture; returns count statistics."""
    total = directories * files_per_directory
    if total < py_files + len(manifests):
        raise ValueError("fixture slots are fewer than py files plus manifests")
    root.mkdir(parents=True, exist_ok=True)
    py_remaining = py_files
    manifest_index = 0
    for directory in range(directories):
        folder = root / f"d{directory:03d}"
        folder.mkdir(parents=True, exist_ok=True)
        for index in range(files_per_directory):
            if directory == 0 and manifest_index < len(manifests):
                name, content = manifests[manifest_index]
                manifest_index += 1
                (folder / name).write_text(content, encoding="utf-8")
            elif directory == 0 and py_remaining > 0:
                py_remaining -= 1
                (folder / f"f{index:03d}.py").write_text(PY_CONTENT, encoding="utf-8")
            else:
                (folder / f"f{index:03d}.txt").touch()
    return {
        "directories": directories,
        "file_count": total,
        "manifests": len(manifests),
        "py_files": py_files,
    }


def _is_hash(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64


def run_benchmark(
    work_dir: Path,
    *,
    directories: int = 100,
    files_per_directory: int = 500,
    py_files: int = 40,
    manifests: tuple[tuple[str, str], ...] = MANIFESTS,
    threshold_seconds: float = THRESHOLD_SECONDS,
    walk_max_files: int | None = None,
) -> dict[str, object]:
    """Run creation (untimed for NFR-01), one cold scan+profile, one warm scan."""
    root = work_dir / "project"
    started = time.perf_counter()
    stats = generate_fixture(
        root,
        directories=directories,
        files_per_directory=files_per_directory,
        py_files=py_files,
        manifests=manifests,
    )
    creation_seconds = time.perf_counter() - started

    database = SqliteDatabase(work_dir / "eis.sqlite3")
    roots = ProjectRootStore(database)
    roots.register(PROJECT_ID, root, actor="benchmark")
    scans = ProjectScanStore(database)
    walk_config = WalkConfig(
        max_files=walk_max_files or stats["file_count"],
        max_depth=4,
        max_total_bytes=256 * 1024 * 1024,
    )

    started = time.perf_counter()
    cold = create_project_scan_snapshot(
        roots, scans, PROJECT_ID, walk_config=walk_config, actor="benchmark"
    )
    scan_seconds = time.perf_counter() - started
    started = time.perf_counter()
    profile = derive_project_profile(scans, PROJECT_ID, actor="benchmark")
    profile_seconds = time.perf_counter() - started
    total_seconds = scan_seconds + profile_seconds

    started = time.perf_counter()
    warm = create_project_scan_snapshot(
        roots, scans, PROJECT_ID, walk_config=walk_config, actor="benchmark"
    )
    warm_seconds = time.perf_counter() - started

    summary = cold.snapshot.summary
    scan_section = summary.get("scan")
    scan_section = scan_section if isinstance(scan_section, dict) else {}
    manifest_list = summary.get("manifests")
    issue_list = summary.get("manifest_issues")
    detections = summary.get("detections")
    checks = {
        "deterministic": bool(
            warm.snapshot.summary == summary
            and warm.snapshot.summary_hash == cold.snapshot.summary_hash
            and warm.snapshot.config_hash == cold.snapshot.config_hash
        ),
        "directories_ok": cold.walk_result.directories == directories + 1,
        "elapsed_within_threshold": total_seconds <= threshold_seconds,
        "file_count_ok": cold.walk_result.file_count == stats["file_count"],
        "manifest_count_ok": isinstance(manifest_list, list)
        and len(manifest_list) == len(manifests),
        "manifest_issues_ok": isinstance(issue_list, list) and len(issue_list) == 0,
        "no_truncation": cold.snapshot.truncated is False
        and cold.walk_result.truncated is False
        and cold.snapshot.limit_reason is None,
        "profile_ok": profile.completeness in {"complete", "partial"}
        and _is_hash(profile.profile_hash),
    }
    passed = all(checks.values())
    return {
        "benchmark": "nfr01-50k-scan",
        "checks": checks,
        "environment": {
            "cpu_count": os.cpu_count(),
            "machine": platform.machine(),
            "os": platform.system(),
            "os_release": platform.release(),
            "python_version": platform.python_version(),
            "runner_name": os.environ.get("RUNNER_NAME"),
        },
        "fixture": {
            **stats,
            "creation_seconds": round(creation_seconds, 3),
        },
        "hashes": {
            "config_hash": cold.snapshot.config_hash,
            "profile_hash": profile.profile_hash,
            "summary_hash": cold.snapshot.summary_hash,
        },
        "method": (
            "fresh process; deterministic synthetic fixture (creation excluded, "
            "reported separately); one cold timed scan+profile asserted against "
            "the threshold, one warm repeat for determinism; no network or "
            "dependency downloads"
        ),
        "result": "pass" if passed else "fail",
        "scan": {
            "case_collision_groups": len(cold.walk_result.case_collisions),
            "cold_and_profile_seconds": round(total_seconds, 3),
            "detection_count": len(detections) if isinstance(detections, list) else 0,
            "directories": cold.walk_result.directories,
            "excluded": cold.walk_result.excluded,
            "file_count": cold.walk_result.file_count,
            "limit_reason": cold.walk_result.limit_reason,
            "manifest_count": len(manifest_list) if isinstance(manifest_list, list) else 0,
            "manifest_issue_count": len(issue_list) if isinstance(issue_list, list) else 0,
            "cold_seconds": round(scan_seconds, 3),
            "profile_seconds": round(profile_seconds, 3),
            "total_bytes": scan_section.get("total_bytes")
            if isinstance(scan_section.get("total_bytes"), int)
            else cold.walk_result.total_bytes,
            "truncated": cold.snapshot.truncated,
            "warm_seconds": round(warm_seconds, 3),
            "walker_limit_reason": cold.walk_result.limit_reason,
        },
        "threshold_seconds": threshold_seconds,
        "version": 1,
    }


def _summary_markdown(result: dict[str, object]) -> str:
    scan = result["scan"]
    assert isinstance(scan, dict)
    fixture = result["fixture"]
    assert isinstance(fixture, dict)
    lines = [
        "## NFR-01 benchmark",
        "",
        f"- Result: **{result['result']}** (threshold {result['threshold_seconds']}s)",
        f"- Cold scan+profile: {scan['cold_and_profile_seconds']}s; "
        f"warm repeat: {scan['warm_seconds']}s",
        f"- Fixture creation (excluded): {fixture['creation_seconds']}s",
        f"- Files: {scan['file_count']}; truncated: {scan['truncated']}; "
        f"manifests: {scan['manifest_count']}; issues: {scan['manifest_issue_count']}",
        f"- Summary hash: `{result['hashes']['summary_hash']}`",  # type: ignore[index]
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default="benchmark-result/nfr01-result.json",
        help="Where to write the machine-readable result JSON.",
    )
    args = parser.parse_args()
    work_dir = Path(tempfile.mkdtemp(prefix="eis-nfr01-"))
    try:
        result = run_benchmark(work_dir)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = _summary_markdown(result)
    print(summary)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as handle:
            handle.write(summary)
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
