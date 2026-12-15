# SPDX-License-Identifier: Apache-2.0
"""Append-only ECS score history for M3 incidents.

Revision ID: 0016_incident_scores
Revises: 0015_incident_fts
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0016_incident_scores"
down_revision = "0015_incident_fts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE incident_scores (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 128),
            ecs REAL NOT NULL CHECK (ecs >= 0 AND ecs <= 100),
            v REAL NOT NULL CHECK (v >= 0 AND v <= 1),
            e REAL NOT NULL CHECK (e >= 0 AND e <= 1),
            a REAL NOT NULL CHECK (a >= 0 AND a <= 1),
            r REAL NOT NULL CHECK (r >= 0 AND r <= 1),
            formula_version TEXT NOT NULL CHECK (length(formula_version) BETWEEN 1 AND 64),
            applicability TEXT NOT NULL CHECK (
                applicability IN ('exact', 'same_stack_different_version', 'analogous', 'unknown')
            ),
            evidence_kind TEXT NOT NULL CHECK (
                evidence_kind IN (
                    'artifact_tool_output', 'tool_output', 'user_statement',
                    'model_reasoning', 'none'
                )
            ),
            verification_basis TEXT NOT NULL CHECK (
                verification_basis IN ('run', 'manual', 'observed', 'hypothesised', 'superseded')
            ),
            state_at_scoring TEXT NOT NULL CHECK (length(state_at_scoring) BETWEEN 1 AND 32),
            age_days REAL NOT NULL CHECK (age_days >= 0),
            target_context_hash TEXT NOT NULL CHECK (
                length(target_context_hash) = 64 AND target_context_hash NOT GLOB '*[^0-9a-f]*'
            ),
            facts_hash TEXT NOT NULL CHECK (
                length(facts_hash) = 64 AND facts_hash NOT GLOB '*[^0-9a-f]*'
            ),
            source_facts_json TEXT NOT NULL CHECK (
                json_valid(source_facts_json) AND length(source_facts_json) <= 4096
            ),
            calculated_at INTEGER NOT NULL CHECK (calculated_at >= 1),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            UNIQUE (incident_id, facts_hash)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_incident_scores_incident
        ON incident_scores(incident_id, calculated_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER incident_scores_no_update
        BEFORE UPDATE ON incident_scores
        BEGIN
            SELECT RAISE(ABORT, 'incident scores are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER incident_scores_no_delete
        BEFORE DELETE ON incident_scores
        BEGIN
            SELECT RAISE(ABORT, 'incident scores are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER incident_scores_no_delete")
    op.execute("DROP TRIGGER incident_scores_no_update")
    op.execute("DROP INDEX idx_incident_scores_incident")
    op.execute("DROP TABLE incident_scores")
