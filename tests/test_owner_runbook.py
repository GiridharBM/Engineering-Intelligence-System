# SPDX-License-Identifier: Apache-2.0

"""Owner release runbook links, dry-run evidence and honest status (M11 closeout)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_owner_runbook_links_and_sections() -> None:
    runbook = (ROOT / "docs" / "OWNER_RELEASE_RUNBOOK.md").read_text(encoding="utf-8")
    for section in (
        "## 1. Local verification",
        "## 2. Safe dry-run checks",
        "## 3. GitHub admin actions",
        "## 4. AWS / S3 Object Lock actions",
        "## 5. Real-tool and T2 operator validation",
        "## 6. Independent release and research verification",
        "## 7. Minimum actions for release levels",
        "## 8. Owner decisions still open",
    ):
        assert section in runbook
    for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", runbook):
        if target.startswith(("http://", "https://", "#")):
            continue
        assert (ROOT / "docs" / target).exists(), target
    assert "OWNER ONLY" in runbook
    assert "remain **UNVERIFIED**" in runbook


def test_completion_checklist_links_runbook_and_dry_run() -> None:
    checklist = (ROOT / "docs" / "PROJECT_COMPLETION_CHECKLIST.md").read_text(encoding="utf-8")
    assert "OWNER_RELEASE_RUNBOOK.md" in checklist
    assert "RELEASE_DRY_RUN.md" in checklist
    assert "Full project completion is **not declared**" in checklist
    dry = (ROOT / "docs" / "RELEASE_DRY_RUN.md").read_text(encoding="utf-8")
    assert "release_check=pass failures=none" in dry
    assert "verification_error: scanner_unavailable" in dry
    assert "eis 0.1.0a0" in dry
