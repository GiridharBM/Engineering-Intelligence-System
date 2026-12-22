# SPDX-License-Identifier: Apache-2.0
"""M5 durable links from tasks to specialist delegation and synthesis records.

Revision ID: 0028_task_specialist_links
Revises: 0027_primary_synthesis
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

revision = "0028_task_specialist_links"
down_revision = "0027_primary_synthesis"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE task_specialist_links (
            task_id TEXT NOT NULL CHECK (
                length(task_id) = 36
                AND substr(task_id, 1, 4) = 'tsk_'
                AND substr(task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            kind TEXT NOT NULL CHECK (kind IN ('delegation', 'synthesis')),
            record_id TEXT NOT NULL CHECK (
                length(record_id) = 36
                AND (
                    (kind = 'delegation' AND substr(record_id, 1, 4) = 'dlg_')
                    OR (kind = 'synthesis' AND substr(record_id, 1, 4) = 'syn_')
                )
                AND substr(record_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            PRIMARY KEY (task_id, kind, record_id)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_task_specialist_links_task
        ON task_specialist_links(task_id, created_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER task_specialist_links_no_update
        BEFORE UPDATE ON task_specialist_links
        BEGIN
            SELECT RAISE(ABORT, 'task specialist links are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER task_specialist_links_no_delete
        BEFORE DELETE ON task_specialist_links
        BEGIN
            SELECT RAISE(ABORT, 'task specialist links are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER task_specialist_links_no_delete")
    op.execute("DROP TRIGGER task_specialist_links_no_update")
    op.execute("DROP INDEX idx_task_specialist_links_task")
    op.execute("DROP TABLE task_specialist_links")
