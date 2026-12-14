# SPDX-License-Identifier: Apache-2.0
"""Persisted M2 project scan settings and append-only snapshot history.

Revision ID: 0011_project_scan_history
Revises: 0010_approval_execution_recovery
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0011_project_scan_history"
down_revision = "0010_approval_execution_recovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE project_scan_settings (
            project_id TEXT PRIMARY KEY CHECK (length(project_id) BETWEEN 1 AND 80),
            labels_json TEXT NOT NULL CHECK (
                json_valid(labels_json) AND length(labels_json) <= 4096
            ),
            exclusions_json TEXT NOT NULL CHECK (
                json_valid(exclusions_json) AND length(exclusions_json) <= 32768
            ),
            version INTEGER NOT NULL CHECK (version >= 1),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE project_snapshots (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            project_id TEXT NOT NULL CHECK (length(project_id) BETWEEN 1 AND 80),
            root_sha256 TEXT NOT NULL CHECK (
                length(root_sha256) = 64 AND root_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            root_identity TEXT NOT NULL CHECK (
                length(root_identity) = 64 AND root_identity NOT GLOB '*[^0-9a-f]*'
            ),
            status TEXT NOT NULL CHECK (status IN ('current', 'superseded', 'stale')),
            is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            completed_at INTEGER NOT NULL CHECK (completed_at >= created_at),
            walker_version TEXT NOT NULL CHECK (length(walker_version) BETWEEN 1 AND 64),
            detector_version TEXT NOT NULL CHECK (length(detector_version) BETWEEN 1 AND 64),
            parser_version TEXT NOT NULL CHECK (length(parser_version) BETWEEN 1 AND 64),
            config_hash TEXT NOT NULL CHECK (
                length(config_hash) = 64 AND config_hash NOT GLOB '*[^0-9a-f]*'
            ),
            summary_json TEXT NOT NULL CHECK (
                json_valid(summary_json) AND length(summary_json) <= 262144
            ),
            summary_hash TEXT NOT NULL CHECK (
                length(summary_hash) = 64 AND summary_hash NOT GLOB '*[^0-9a-f]*'
            ),
            truncated INTEGER NOT NULL CHECK (truncated IN (0, 1)),
            limit_reason TEXT CHECK (
                limit_reason IS NULL OR limit_reason IN (
                    'file_count', 'depth', 'bytes', 'entry_limit',
                    'detection_count', 'evidence_paths',
                    'manifest_count', 'total_bytes', 'time', 'dependencies'
                )
            ),
            stale_reason TEXT CHECK (
                stale_reason IS NULL OR stale_reason IN (
                    'root_removed', 'root_unavailable', 'root_replaced',
                    'configuration_changed'
                )
            ),
            superseded_by TEXT CHECK (
                superseded_by IS NULL OR length(superseded_by) BETWEEN 1 AND 128
            ),
            CHECK (
                (status = 'current' AND is_current = 1)
                OR (status <> 'current' AND is_current = 0)
            ),
            CHECK (stale_reason IS NULL OR status = 'stale'),
            CHECK (superseded_by IS NULL OR status = 'superseded')
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX idx_project_snapshots_current
        ON project_snapshots(project_id) WHERE is_current = 1
        """
    )
    op.execute(
        """
        CREATE INDEX idx_project_snapshots_project_created
        ON project_snapshots(project_id, created_at DESC, completed_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_snapshots_no_delete
        BEFORE DELETE ON project_snapshots
        BEGIN
            SELECT RAISE(ABORT, 'project snapshots are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_snapshots_lifecycle
        BEFORE UPDATE ON project_snapshots
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.project_id = OLD.project_id
            AND NEW.root_sha256 = OLD.root_sha256
            AND NEW.root_identity = OLD.root_identity
            AND NEW.created_at = OLD.created_at
            AND NEW.completed_at = OLD.completed_at
            AND NEW.walker_version = OLD.walker_version
            AND NEW.detector_version = OLD.detector_version
            AND NEW.parser_version = OLD.parser_version
            AND NEW.config_hash = OLD.config_hash
            AND NEW.summary_json = OLD.summary_json
            AND NEW.summary_hash = OLD.summary_hash
            AND NEW.truncated = OLD.truncated
            AND NEW.limit_reason IS OLD.limit_reason
            AND (
                (
                    OLD.status = 'current'
                    AND NEW.status = 'superseded'
                    AND NEW.is_current = 0
                    AND NEW.stale_reason IS NULL
                    AND NEW.superseded_by IS NOT NULL
                )
                OR (
                    OLD.status = 'current'
                    AND NEW.status = 'stale'
                    AND NEW.is_current = 0
                    AND NEW.stale_reason IS NOT NULL
                    AND NEW.superseded_by IS NULL
                )
                OR (
                    NEW.status = OLD.status
                    AND NEW.is_current = OLD.is_current
                    AND NEW.stale_reason IS OLD.stale_reason
                    AND NEW.superseded_by IS OLD.superseded_by
                )
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'project snapshot content is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER project_snapshots_lifecycle")
    op.execute("DROP TRIGGER project_snapshots_no_delete")
    op.execute("DROP INDEX idx_project_snapshots_project_created")
    op.execute("DROP INDEX idx_project_snapshots_current")
    op.execute("DROP TABLE project_snapshots")
    op.execute("DROP TABLE project_scan_settings")
