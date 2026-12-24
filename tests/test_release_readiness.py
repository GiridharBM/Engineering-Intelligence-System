# SPDX-License-Identifier: Apache-2.0

"""M11 public-release readiness, deterministic SBOM and samples (ADR-105)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from eis.cli import app
from eis.privacy import find_violations

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]


def test_public_docs_samples_and_templates() -> None:
    required = (
        "docs/INSTALL.md",
        "docs/CONTRIBUTING.md",
        "docs/SECURITY.md",
        "docs/RELEASE_CHECKLIST.md",
        "docs/EIS_INTEGRATION_GUIDE.md",
        "docs/SBOM.json",
        "docs/M7_ACCEPTANCE_MATRIX.md",
        "docs/M8_ACCEPTANCE_MATRIX.md",
        "docs/M9_ACCEPTANCE_MATRIX.md",
        "docs/M10_ACCEPTANCE_MATRIX.md",
        "samples/synthetic-python/pyproject.toml",
        "samples/synthetic-python/tests/test_calc.py",
        "samples/synthetic-node/package.json",
        ".github/CODEOWNERS",
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
    )
    for rel in required:
        assert (ROOT / rel).is_file(), rel
    assert find_violations(ROOT / "samples", use_git=False) == []
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG BASE_IMAGE" in dockerfile
    assert "digest-pinned" in dockerfile
    assert "--network=none" in dockerfile
    assert "USER 10001" in dockerfile


def test_sbom_is_deterministic_and_matches_locks() -> None:
    sbom = json.loads((ROOT / "docs" / "SBOM.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "EIS-SBOM" and len(sbom["digest"]) == 64
    assert sbom["python_packages"] and sbom["npm_packages"]
    check = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_sbom.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert check.returncode == 0, check.stdout + check.stderr
    assert sbom["digest"] in check.stdout


def test_release_check_cli_safe_metadata() -> None:
    result = runner.invoke(app, ["release-check", "--strict"])
    assert result.exit_code == 0, result.output
    assert "release_check=pass failures=none" in result.output
    assert "sbom_digest=" in result.output
