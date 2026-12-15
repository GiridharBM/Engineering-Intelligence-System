# SPDX-License-Identifier: Apache-2.0
"""M4 skill activation version pointers (declarative skills only).

Revision ID: 0020_skill_activation
Revises: 0019_skill_packages
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0020_skill_activation"
down_revision = "0019_skill_packages"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_active_versions (
            skill_name TEXT PRIMARY KEY CHECK (length(skill_name) BETWEEN 1 AND 64),
            package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 128),
            package_hash TEXT NOT NULL CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            version TEXT NOT NULL CHECK (length(version) BETWEEN 1 AND 32),
            status TEXT NOT NULL CHECK (status IN ('active', 'deactivated', 'revoked')),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_active_versions_no_delete
        BEFORE DELETE ON skill_active_versions
        BEGIN
            SELECT RAISE(ABORT, 'skill active-version pointers are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_active_versions_lifecycle
        BEFORE UPDATE ON skill_active_versions
        WHEN NOT (
            NEW.skill_name = OLD.skill_name
            AND NEW.created_at = OLD.created_at
            AND NEW.updated_at >= OLD.updated_at
            AND NEW.status IN ('active', 'deactivated', 'revoked')
        )
        BEGIN
            SELECT RAISE(ABORT, 'skill active-version identity is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_active_versions_lifecycle")
    op.execute("DROP TRIGGER skill_active_versions_no_delete")
    op.execute("DROP TABLE skill_active_versions")
