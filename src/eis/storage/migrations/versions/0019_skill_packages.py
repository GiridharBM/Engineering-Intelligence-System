# SPDX-License-Identifier: Apache-2.0
"""M4 skill package quarantine registry (non-executing foundation).

Revision ID: 0019_skill_packages
Revises: 0018_obsidian_projections
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0019_skill_packages"
down_revision = "0018_obsidian_projections"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_packages (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            package_hash TEXT NOT NULL UNIQUE CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            name TEXT CHECK (name IS NULL OR length(name) BETWEEN 1 AND 64),
            version TEXT CHECK (version IS NULL OR length(version) BETWEEN 1 AND 32),
            trust_class TEXT NOT NULL CHECK (
                trust_class IN (
                    'quarantined-invalid', 'quarantined-declarative',
                    'quarantined-executable'
                )
            ),
            status TEXT NOT NULL CHECK (
                status IN ('quarantined', 'installed', 'revoked')
            ),
            quarantine_relpath TEXT NOT NULL CHECK (
                length(quarantine_relpath) BETWEEN 1 AND 128
            ),
            parser_version TEXT NOT NULL CHECK (length(parser_version) BETWEEN 1 AND 64),
            validator_version TEXT NOT NULL CHECK (length(validator_version) BETWEEN 1 AND 64),
            entry_count INTEGER NOT NULL CHECK (entry_count >= 0 AND entry_count <= 200),
            total_bytes INTEGER NOT NULL CHECK (total_bytes >= 0),
            capabilities_json TEXT NOT NULL CHECK (
                json_valid(capabilities_json) AND length(capabilities_json) <= 4096
            ),
            stages_json TEXT NOT NULL CHECK (
                json_valid(stages_json) AND length(stages_json) <= 8192
            ),
            report_hash TEXT NOT NULL CHECK (
                length(report_hash) = 64 AND report_hash NOT GLOB '*[^0-9a-f]*'
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_packages_created
        ON skill_packages(created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_packages_no_delete
        BEFORE DELETE ON skill_packages
        BEGIN
            SELECT RAISE(ABORT, 'skill packages are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_packages_lifecycle
        BEFORE UPDATE ON skill_packages
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.package_hash = OLD.package_hash
            AND NEW.name IS OLD.name
            AND NEW.version IS OLD.version
            AND NEW.trust_class = OLD.trust_class
            AND NEW.quarantine_relpath = OLD.quarantine_relpath
            AND NEW.parser_version = OLD.parser_version
            AND NEW.validator_version = OLD.validator_version
            AND NEW.entry_count = OLD.entry_count
            AND NEW.total_bytes = OLD.total_bytes
            AND NEW.capabilities_json = OLD.capabilities_json
            AND NEW.stages_json = OLD.stages_json
            AND NEW.report_hash = OLD.report_hash
            AND NEW.created_at = OLD.created_at
            AND NEW.status IN ('quarantined', 'installed', 'revoked')
        )
        BEGIN
            SELECT RAISE(ABORT, 'skill package identity is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_packages_lifecycle")
    op.execute("DROP TRIGGER skill_packages_no_delete")
    op.execute("DROP INDEX idx_skill_packages_created")
    op.execute("DROP TABLE skill_packages")
