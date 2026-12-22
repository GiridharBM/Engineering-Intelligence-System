# SPDX-License-Identifier: Apache-2.0
"""M5 durable specialist review role decisions (append-only).

Revision ID: 0029_specialist_review_records
Revises: 0028_task_specialist_links
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

revision = "0029_specialist_review_records"
down_revision = "0028_task_specialist_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE specialist_review_records (
            review_id TEXT NOT NULL CHECK (
                length(review_id) = 36
                AND substr(review_id, 1, 4) = 'rev_'
                AND substr(review_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            task_id TEXT NOT NULL CHECK (
                length(task_id) = 36
                AND substr(task_id, 1, 4) = 'tsk_'
                AND substr(task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            role_name TEXT NOT NULL CHECK (
                length(role_name) BETWEEN 1 AND 32
                AND role_name NOT GLOB '*[^a-z0-9-]*'
            ),
            status TEXT NOT NULL CHECK (status IN ('completed', 'failed', 'skipped')),
            reason_code TEXT CHECK (
                reason_code IS NULL
                OR (
                    length(reason_code) BETWEEN 1 AND 64
                    AND substr(reason_code, 1, 1) BETWEEN 'a' AND 'z'
                    AND reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            PRIMARY KEY (review_id, role_name),
            CHECK (
                (status = 'completed' AND reason_code IS NULL)
                OR (status IN ('failed', 'skipped') AND reason_code IS NOT NULL)
            )
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_specialist_review_records_task
        ON specialist_review_records(task_id, created_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_review_records_no_update
        BEFORE UPDATE ON specialist_review_records
        BEGIN
            SELECT RAISE(ABORT, 'specialist review records are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_review_records_no_delete
        BEFORE DELETE ON specialist_review_records
        BEGIN
            SELECT RAISE(ABORT, 'specialist review records are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER specialist_review_records_no_delete")
    op.execute("DROP TRIGGER specialist_review_records_no_update")
    op.execute("DROP INDEX idx_specialist_review_records_task")
    op.execute("DROP TABLE specialist_review_records")
