# SPDX-License-Identifier: Apache-2.0
"""Append-only M3 reuse assessments (evidence-based, hypothesis-only).

Revision ID: 0017_reuse_assessments
Revises: 0016_incident_scores
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0017_reuse_assessments"
down_revision = "0016_incident_scores"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE reuse_assessments (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 128),
            source_project_id TEXT CHECK (
                source_project_id IS NULL OR length(source_project_id) BETWEEN 1 AND 80
            ),
            target_project_id TEXT CHECK (
                target_project_id IS NULL OR length(target_project_id) BETWEEN 1 AND 80
            ),
            source_profile_id TEXT CHECK (
                source_profile_id IS NULL OR length(source_profile_id) BETWEEN 1 AND 128
            ),
            target_profile_id TEXT CHECK (
                target_profile_id IS NULL OR length(target_profile_id) BETWEEN 1 AND 128
            ),
            source_context_hash TEXT NOT NULL CHECK (
                length(source_context_hash) = 64 AND source_context_hash NOT GLOB '*[^0-9a-f]*'
            ),
            target_context_hash TEXT NOT NULL CHECK (
                length(target_context_hash) = 64 AND target_context_hash NOT GLOB '*[^0-9a-f]*'
            ),
            verdict TEXT NOT NULL CHECK (
                verdict IN (
                    'applicable', 'partially_applicable', 'not_applicable',
                    'insufficient_evidence'
                )
            ),
            comparable_count INTEGER NOT NULL CHECK (
                comparable_count >= 0 AND comparable_count <= 5
            ),
            difference_count INTEGER NOT NULL CHECK (
                difference_count >= 0 AND difference_count <= 5
            ),
            dimensions_json TEXT NOT NULL CHECK (
                json_valid(dimensions_json) AND length(dimensions_json) <= 16384
            ),
            differences_json TEXT NOT NULL CHECK (
                json_valid(differences_json) AND length(differences_json) <= 16384
            ),
            solution_hash TEXT CHECK (
                solution_hash IS NULL
                OR (length(solution_hash) = 64 AND solution_hash NOT GLOB '*[^0-9a-f]*')
            ),
            source_incident_state TEXT NOT NULL CHECK (
                length(source_incident_state) BETWEEN 1 AND 32
            ),
            assessment_version TEXT NOT NULL CHECK (length(assessment_version) BETWEEN 1 AND 64),
            facts_hash TEXT NOT NULL CHECK (
                length(facts_hash) = 64 AND facts_hash NOT GLOB '*[^0-9a-f]*'
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            UNIQUE (incident_id, facts_hash)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_reuse_assessments_incident
        ON reuse_assessments(incident_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER reuse_assessments_no_update
        BEFORE UPDATE ON reuse_assessments
        BEGIN
            SELECT RAISE(ABORT, 'reuse assessments are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER reuse_assessments_no_delete
        BEFORE DELETE ON reuse_assessments
        BEGIN
            SELECT RAISE(ABORT, 'reuse assessments are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER reuse_assessments_no_delete")
    op.execute("DROP TRIGGER reuse_assessments_no_update")
    op.execute("DROP INDEX idx_reuse_assessments_incident")
    op.execute("DROP TABLE reuse_assessments")
