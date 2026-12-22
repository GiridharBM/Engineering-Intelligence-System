# SPDX-License-Identifier: Apache-2.0

"""Consistent private-by-default approval review summaries (ADR-087)."""

from __future__ import annotations

import pytest

from eis.core.approval_review import (
    DIFF_PREVIEW_BYTES,
    bounded_diff,
    build_approval_review,
    require_review_ready,
)
from eis.core.approvals import ApprovalError, ApprovalRecord

DIFF_MARKER = "DIFF-PRIVATE-SENTINEL"
CONTENT_MARKER = "CONTENT-PRIVATE-SENTINEL"
NOW = 1_000_000


def _record(**overrides: object) -> ApprovalRecord:
    payload: dict[str, object] = {
        "approval_id": "apr_" + "1" * 32,
        "task_id": "tsk_" + "2" * 32,
        "action": "project.write",
        "on_behalf_of": "agent:eis.primary",
        "resource": "project:demo/private/path.py",
        "project_root_hash": "a" * 64,
        "policy_decision_id": "pol_" + "3" * 32,
        "policy_version": "m6-review-v1",
        "policy_hash": "b" * 64,
        "expected_sha256": "c" * 64,
        "new_sha256": "d" * 64,
        "diff_sha256": "e" * 64,
        "diff_text": f"--- a\n+++ b\n{DIFF_MARKER}\n",
        "new_content": f"new {CONTENT_MARKER}\n",
        "summary": "Update file",
        "risk_class": "A3",
        "request_digest": "f" * 64,
        "status": "pending",
        "requested_at_ms": 1,
        "expires_at_ms": NOW + 10_000,
    }
    payload.update(overrides)
    return ApprovalRecord(
        **{key: value for key, value in payload.items()}  # type: ignore[arg-type]
    )


def test_a3_review_summary_is_private_and_complete() -> None:
    review = build_approval_review(_record(), now_ms=NOW)
    assert review.risk_class == "A3"
    assert review.expiry_state == "active"
    assert review.material_complete is True
    assert review.requires_confirmation is True
    assert review.reversible is True
    assert review.backup_status == "not_yet_created"
    assert review.diff_available is True and review.diff_truncated is False
    line = review.summary_line()
    for marker in (DIFF_MARKER, CONTENT_MARKER, "private/path.py"):
        assert marker not in line
    require_review_ready(review)


def test_a4_summary_has_no_diff_material() -> None:
    review = build_approval_review(
        _record(
            action="project.delete",
            risk_class="A4",
            diff_text=None,
            new_content=None,
            diff_sha256=None,
        ),
        now_ms=NOW,
    )
    assert review.risk_class == "A4"
    assert review.material_complete is True
    assert review.reversible is False
    assert review.backup_status == "not_applicable"
    assert review.diff_available is False


def test_a5_summary_requires_activation_bindings() -> None:
    complete = build_approval_review(
        _record(
            action="skill.install",
            risk_class="A5",
            skill_package_id="pkg_" + "4" * 32,
            skill_package_hash="5" * 64,
            evaluation_id="evl_" + "6" * 32,
            image_digest="sha256:" + "7" * 64,
            seccomp_profile_hash="sha256:" + "8" * 64,
            diff_text=None,
            new_content=None,
            diff_sha256=None,
        ),
        now_ms=NOW,
    )
    assert complete.material_complete is True
    assert complete.backup_status == "not_applicable"
    missing = build_approval_review(
        _record(action="skill.install", risk_class="A5", diff_text=None, new_content=None),
        now_ms=NOW,
    )
    assert missing.material_complete is False
    assert "package_id_unavailable" in missing.material_issues
    with pytest.raises(ApprovalError) as exc:
        require_review_ready(missing)
    assert str(exc.value) == "review_material_incomplete"


def test_expired_rejected_and_consumed_states() -> None:
    expired = build_approval_review(_record(), now_ms=NOW + 10_000)
    assert expired.expiry_state == "expired"
    assert "approval_expired" in expired.material_issues
    with pytest.raises(ApprovalError) as exc:
        require_review_ready(expired)
    assert str(exc.value) == "approval_expired"
    for status in ("rejected", "consumed"):
        record = _record(status=status)
        review = build_approval_review(record, now_ms=NOW)
        assert review.status == status
        assert review.expiry_state == "not_applicable"
        assert review.material_complete is True


def test_incomplete_material_and_changed_policy_are_blocked() -> None:
    missing = build_approval_review(_record(diff_text=None, new_content=None), now_ms=NOW)
    assert {"diff_unavailable", "content_unavailable"} <= set(missing.material_issues)
    with pytest.raises(ApprovalError):
        require_review_ready(missing)
    changed = build_approval_review(_record(), now_ms=NOW)
    with pytest.raises(ApprovalError) as exc:
        require_review_ready(
            changed, current_policy_version="other", current_policy_hash=changed.policy_hash
        )
    assert str(exc.value) == "policy_changed"
    with pytest.raises(ApprovalError) as exc:
        require_review_ready(
            changed,
            current_policy_version=changed.policy_version,
            current_policy_hash="9" * 64,
        )
    assert str(exc.value) == "policy_changed"
    unknown = build_approval_review(_record(risk_class="A9"), now_ms=NOW)
    assert unknown.risk_class == "unknown"
    assert "risk_class_unknown" in unknown.material_issues


def test_truncated_diff_is_bounded_for_display() -> None:
    large = "x" * (DIFF_PREVIEW_BYTES + 100)
    record = _record(diff_text=large)
    review = build_approval_review(record, now_ms=NOW)
    assert review.diff_truncated is True
    preview, truncated = bounded_diff(record)
    assert truncated is True
    assert len(preview.encode("utf-8")) <= DIFF_PREVIEW_BYTES
    short, cut = bounded_diff(_record(diff_text="short"))
    assert (short, cut) == ("short", False)
