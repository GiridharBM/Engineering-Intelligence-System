# SPDX-License-Identifier: Apache-2.0
"""Explicit retention tombstones for M2 snapshots and profiles.

Revision ID: 0013_project_retention
Revises: 0012_project_profiles
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0013_project_retention"
down_revision = "0012_project_profiles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE project_retention_tombstones (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            batch_id TEXT NOT NULL CHECK (length(batch_id) BETWEEN 1 AND 128),
            project_id TEXT NOT NULL CHECK (length(project_id) BETWEEN 1 AND 80),
            record_kind TEXT NOT NULL CHECK (record_kind IN ('snapshot', 'profile')),
            record_id TEXT NOT NULL CHECK (length(record_id) BETWEEN 1 AND 128),
            record_hash TEXT NOT NULL CHECK (
                length(record_hash) = 64 AND record_hash NOT GLOB '*[^0-9a-f]*'
            ),
            status_at_purge TEXT NOT NULL CHECK (
                status_at_purge IN ('superseded', 'stale')
            ),
            record_created_at INTEGER NOT NULL CHECK (record_created_at >= 1),
            cutoff_ms INTEGER NOT NULL CHECK (cutoff_ms >= 1),
            purged_at INTEGER NOT NULL CHECK (purged_at >= 1),
            actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
            UNIQUE (record_kind, record_id)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_project_retention_tombstones_project
        ON project_retention_tombstones(project_id, purged_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_retention_tombstones_no_update
        BEFORE UPDATE ON project_retention_tombstones
        BEGIN
            SELECT RAISE(ABORT, 'retention tombstones are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_retention_tombstones_no_delete
        BEFORE DELETE ON project_retention_tombstones
        BEGIN
            SELECT RAISE(ABORT, 'retention tombstones are append-only');
        END
        """
    )
    # Replace unconditional delete bans with tombstone-gated retention deletes.
    # Current rows and snapshots still referenced by profiles can never pass.
    op.execute("DROP TRIGGER project_snapshots_no_delete")
    op.execute(
        """
        CREATE TRIGGER project_snapshots_retention_delete
        BEFORE DELETE ON project_snapshots
        WHEN OLD.status = 'current'
            OR OLD.is_current = 1
            OR NOT EXISTS (
                SELECT 1 FROM project_retention_tombstones t
                WHERE t.record_kind = 'snapshot' AND t.record_id = OLD.id
            )
            OR EXISTS (
                SELECT 1 FROM project_profiles p WHERE p.snapshot_id = OLD.id
            )
        BEGIN
            SELECT RAISE(ABORT, 'project snapshot purge is not eligible');
        END
        """
    )
    op.execute("DROP TRIGGER project_profiles_no_delete")
    op.execute(
        """
        CREATE TRIGGER project_profiles_retention_delete
        BEFORE DELETE ON project_profiles
        WHEN OLD.status = 'current'
            OR OLD.is_current = 1
            OR NOT EXISTS (
                SELECT 1 FROM project_retention_tombstones t
                WHERE t.record_kind = 'profile' AND t.record_id = OLD.id
            )
        BEGIN
            SELECT RAISE(ABORT, 'project profile purge is not eligible');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER project_profiles_retention_delete")
    op.execute(
        """
        CREATE TRIGGER project_profiles_no_delete
        BEFORE DELETE ON project_profiles
        BEGIN
            SELECT RAISE(ABORT, 'project profiles are append-only');
        END
        """
    )
    op.execute("DROP TRIGGER project_snapshots_retention_delete")
    op.execute(
        """
        CREATE TRIGGER project_snapshots_no_delete
        BEFORE DELETE ON project_snapshots
        BEGIN
            SELECT RAISE(ABORT, 'project snapshots are append-only');
        END
        """
    )
    op.execute("DROP TRIGGER project_retention_tombstones_no_delete")
    op.execute("DROP TRIGGER project_retention_tombstones_no_update")
    op.execute("DROP INDEX idx_project_retention_tombstones_project")
    op.execute("DROP TABLE project_retention_tombstones")
