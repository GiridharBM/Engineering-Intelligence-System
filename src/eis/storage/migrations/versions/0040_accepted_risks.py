# SPDX-License-Identifier: Apache-2.0
"""M7 append-only accepted-risk workflow (FR-VERIFY-05/06).

Revision ID: 0040_accepted_risks
Revises: 0039_container_build_runner
Create Date: 2026-12-24

Historical migrations 0031-0039 are never edited. Accepted risks record the
item key, bounded rationale, approver, expiry, recorded policy decision and
audit sequence; updates and deletes are blocked by triggers.
"""

from __future__ import annotations

from alembic import op

revision = "0040_accepted_risks"
down_revision = "0039_container_build_runner"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE accepted_risks (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 37
                AND substr(id, 1, 5) = 'risk_'
                AND substr(id, 6) NOT GLOB '*[^0-9a-f]*'
            ),
            project_id TEXT NOT NULL CHECK (
                length(project_id) BETWEEN 1 AND 80
                AND project_id NOT GLOB '*[^A-Za-z0-9._-]*'
            ),
            item_key TEXT NOT NULL CHECK (
                length(item_key) BETWEEN 1 AND 64
                AND item_key NOT GLOB '*[^a-z0-9_-]*'
            ),
            rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
            approver TEXT NOT NULL CHECK (
                length(approver) BETWEEN 1 AND 96
                AND approver NOT GLOB '*[<>]*'
            ),
            expires_at INTEGER NOT NULL CHECK (expires_at >= 1),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            policy_decision_id TEXT NOT NULL CHECK (
                length(policy_decision_id) BETWEEN 1 AND 128
            ),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute("CREATE INDEX ix_accepted_risks_project ON accepted_risks (project_id, item_key)")
    op.execute(
        """
        CREATE TRIGGER accepted_risks_no_update BEFORE UPDATE ON accepted_risks
        BEGIN SELECT RAISE(ABORT, 'accepted_risks is append-only'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER accepted_risks_no_delete BEFORE DELETE ON accepted_risks
        BEGIN SELECT RAISE(ABORT, 'accepted_risks is append-only'); END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER accepted_risks_no_delete")
    op.execute("DROP TRIGGER accepted_risks_no_update")
    op.execute("DROP INDEX ix_accepted_risks_project")
    op.execute("DROP TABLE accepted_risks")
