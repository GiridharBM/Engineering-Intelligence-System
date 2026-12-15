# SPDX-License-Identifier: Apache-2.0
"""Obsidian projection metadata (one-way export state, ADR-067).

Revision ID: 0018_obsidian_projections
Revises: 0017_reuse_assessments
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0018_obsidian_projections"
down_revision = "0017_reuse_assessments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE obsidian_projections (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            entity_kind TEXT NOT NULL CHECK (entity_kind IN ('incident', 'reuse_assessment')),
            entity_id TEXT NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 128),
            vault_fingerprint TEXT NOT NULL CHECK (
                length(vault_fingerprint) = 64 AND vault_fingerprint NOT GLOB '*[^0-9a-f]*'
            ),
            filename TEXT NOT NULL CHECK (length(filename) BETWEEN 1 AND 128),
            content_hash TEXT NOT NULL CHECK (
                length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'
            ),
            status TEXT NOT NULL CHECK (status IN ('active', 'archived')),
            projection_version TEXT NOT NULL CHECK (length(projection_version) BETWEEN 1 AND 64),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
            UNIQUE (entity_kind, entity_id, vault_fingerprint)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_obsidian_projections_entity
        ON obsidian_projections(entity_kind, entity_id, vault_fingerprint)
        """
    )
    op.execute(
        """
        CREATE TRIGGER obsidian_projections_no_delete
        BEFORE DELETE ON obsidian_projections
        BEGIN
            SELECT RAISE(ABORT, 'obsidian projections are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER obsidian_projections_lifecycle
        BEFORE UPDATE ON obsidian_projections
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.entity_kind = OLD.entity_kind
            AND NEW.entity_id = OLD.entity_id
            AND NEW.vault_fingerprint = OLD.vault_fingerprint
            AND NEW.filename = OLD.filename
            AND NEW.projection_version = OLD.projection_version
            AND NEW.created_at = OLD.created_at
            AND NEW.updated_at >= OLD.updated_at
            AND NEW.status IN ('active', 'archived')
        )
        BEGIN
            SELECT RAISE(ABORT, 'obsidian projection identity is immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER obsidian_projections_lifecycle")
    op.execute("DROP TRIGGER obsidian_projections_no_delete")
    op.execute("DROP INDEX idx_obsidian_projections_entity")
    op.execute("DROP TABLE obsidian_projections")
