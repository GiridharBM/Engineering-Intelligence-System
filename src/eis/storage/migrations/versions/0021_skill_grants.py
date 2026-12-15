# SPDX-License-Identifier: Apache-2.0
"""M4 skill capability grants: version-bound, expiring, revocable.

Revision ID: 0021_skill_grants
Revises: 0020_skill_activation
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0021_skill_grants"
down_revision = "0020_skill_activation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_grants (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            skill_name TEXT NOT NULL CHECK (length(skill_name) BETWEEN 1 AND 64),
            package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 128),
            package_hash TEXT NOT NULL CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            version TEXT NOT NULL CHECK (length(version) BETWEEN 1 AND 32),
            principal TEXT NOT NULL CHECK (length(principal) BETWEEN 1 AND 96),
            capabilities_json TEXT NOT NULL CHECK (
                json_valid(capabilities_json) AND length(capabilities_json) <= 4096
            ),
            status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
            expires_at INTEGER NOT NULL CHECK (expires_at >= 1),
            policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
            revoked_at INTEGER CHECK (revoked_at IS NULL OR revoked_at >= created_at)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX idx_skill_grants_active
        ON skill_grants(skill_name, principal, package_hash) WHERE status = 'active'
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_grants_skill_created
        ON skill_grants(skill_name, principal, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_grants_no_delete
        BEFORE DELETE ON skill_grants
        BEGIN
            SELECT RAISE(ABORT, 'skill grants are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_grants_lifecycle
        BEFORE UPDATE ON skill_grants
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.skill_name = OLD.skill_name
            AND NEW.package_id = OLD.package_id
            AND NEW.package_hash = OLD.package_hash
            AND NEW.version = OLD.version
            AND NEW.principal = OLD.principal
            AND NEW.capabilities_json = OLD.capabilities_json
            AND NEW.expires_at = OLD.expires_at
            AND NEW.policy_version = OLD.policy_version
            AND NEW.policy_hash = OLD.policy_hash
            AND NEW.created_at = OLD.created_at
            AND NEW.updated_at >= OLD.updated_at
            AND (
                (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)
                OR (NEW.status = OLD.status AND NEW.revoked_at IS OLD.revoked_at)
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'skill grant identity is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_grants_lifecycle")
    op.execute("DROP TRIGGER skill_grants_no_delete")
    op.execute("DROP INDEX idx_skill_grants_skill_created")
    op.execute("DROP INDEX idx_skill_grants_active")
    op.execute("DROP TABLE skill_grants")
