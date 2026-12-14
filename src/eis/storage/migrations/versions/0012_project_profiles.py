# SPDX-License-Identifier: Apache-2.0
"""Durable M2 project profiles derived from scan snapshots.

Revision ID: 0012_project_profiles
Revises: 0011_project_scan_history
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0012_project_profiles"
down_revision = "0011_project_scan_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE project_profiles (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            project_id TEXT NOT NULL CHECK (length(project_id) BETWEEN 1 AND 80),
            snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) BETWEEN 1 AND 128),
            root_sha256 TEXT NOT NULL CHECK (
                length(root_sha256) = 64 AND root_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            root_identity TEXT NOT NULL CHECK (
                length(root_identity) = 64 AND root_identity NOT GLOB '*[^0-9a-f]*'
            ),
            config_hash TEXT NOT NULL CHECK (
                length(config_hash) = 64 AND config_hash NOT GLOB '*[^0-9a-f]*'
            ),
            summary_hash TEXT NOT NULL CHECK (
                length(summary_hash) = 64 AND summary_hash NOT GLOB '*[^0-9a-f]*'
            ),
            walker_version TEXT NOT NULL CHECK (length(walker_version) BETWEEN 1 AND 64),
            detector_version TEXT NOT NULL CHECK (length(detector_version) BETWEEN 1 AND 64),
            parser_version TEXT NOT NULL CHECK (length(parser_version) BETWEEN 1 AND 64),
            profile_hash TEXT NOT NULL UNIQUE CHECK (
                length(profile_hash) = 64 AND profile_hash NOT GLOB '*[^0-9a-f]*'
            ),
            profile_json TEXT NOT NULL CHECK (
                json_valid(profile_json) AND length(profile_json) <= 262144
            ),
            status TEXT NOT NULL CHECK (status IN ('current', 'superseded', 'stale')),
            is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
            completeness TEXT NOT NULL CHECK (completeness IN ('complete', 'partial')),
            confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
            truncated INTEGER NOT NULL CHECK (truncated IN (0, 1)),
            limit_reason TEXT CHECK (
                limit_reason IS NULL OR length(limit_reason) BETWEEN 1 AND 64
            ),
            stale_reason TEXT CHECK (
                stale_reason IS NULL OR stale_reason IN (
                    'root_removed', 'root_unavailable', 'root_replaced',
                    'configuration_changed', 'snapshot_superseded', 'snapshot_stale'
                )
            ),
            superseded_by TEXT CHECK (
                superseded_by IS NULL OR length(superseded_by) BETWEEN 1 AND 128
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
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
        CREATE UNIQUE INDEX idx_project_profiles_current
        ON project_profiles(project_id) WHERE is_current = 1
        """
    )
    op.execute(
        """
        CREATE INDEX idx_project_profiles_project_created
        ON project_profiles(project_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_profiles_no_delete
        BEFORE DELETE ON project_profiles
        BEGIN
            SELECT RAISE(ABORT, 'project profiles are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER project_profiles_lifecycle
        BEFORE UPDATE ON project_profiles
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.project_id = OLD.project_id
            AND NEW.snapshot_id = OLD.snapshot_id
            AND NEW.root_sha256 = OLD.root_sha256
            AND NEW.root_identity = OLD.root_identity
            AND NEW.config_hash = OLD.config_hash
            AND NEW.summary_hash = OLD.summary_hash
            AND NEW.walker_version = OLD.walker_version
            AND NEW.detector_version = OLD.detector_version
            AND NEW.parser_version = OLD.parser_version
            AND NEW.profile_hash = OLD.profile_hash
            AND NEW.profile_json = OLD.profile_json
            AND NEW.completeness = OLD.completeness
            AND NEW.confidence = OLD.confidence
            AND NEW.truncated = OLD.truncated
            AND NEW.limit_reason IS OLD.limit_reason
            AND NEW.created_at = OLD.created_at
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
            SELECT RAISE(ABORT, 'project profile content is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER project_profiles_lifecycle")
    op.execute("DROP TRIGGER project_profiles_no_delete")
    op.execute("DROP INDEX idx_project_profiles_project_created")
    op.execute("DROP INDEX idx_project_profiles_current")
    op.execute("DROP TABLE project_profiles")
