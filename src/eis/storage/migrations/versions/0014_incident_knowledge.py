# SPDX-License-Identifier: Apache-2.0
"""Versioned M3 incident knowledge foundation (schema + signatures).

Revision ID: 0014_incident_knowledge
Revises: 0013_project_retention
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0014_incident_knowledge"
down_revision = "0013_project_retention"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            project_id TEXT CHECK (
                project_id IS NULL OR length(project_id) BETWEEN 1 AND 80
            ),
            title_norm TEXT NOT NULL CHECK (length(title_norm) BETWEEN 1 AND 512),
            symptom_norm TEXT NOT NULL CHECK (length(symptom_norm) BETWEEN 1 AND 8000),
            error_norm TEXT CHECK (error_norm IS NULL OR length(error_norm) BETWEEN 1 AND 8000),
            root_cause_norm TEXT CHECK (
                root_cause_norm IS NULL OR length(root_cause_norm) BETWEEN 1 AND 8000
            ),
            solution_norm TEXT CHECK (
                solution_norm IS NULL OR length(solution_norm) BETWEEN 1 AND 8000
            ),
            error_code TEXT CHECK (error_code IS NULL OR length(error_code) BETWEEN 1 AND 64),
            signature_hash TEXT NOT NULL CHECK (
                length(signature_hash) = 64 AND signature_hash NOT GLOB '*[^0-9a-f]*'
            ),
            signature_version TEXT NOT NULL CHECK (length(signature_version) BETWEEN 1 AND 64),
            norm_version TEXT NOT NULL CHECK (length(norm_version) BETWEEN 1 AND 64),
            state TEXT NOT NULL CHECK (state IN ('hypothesised', 'verified')),
            creator TEXT NOT NULL CHECK (length(creator) BETWEEN 1 AND 64),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_incidents_project_created
        ON incidents(project_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX idx_incidents_signature
        ON incidents(signature_hash, id)
        """
    )
    op.execute(
        """
        CREATE TRIGGER incidents_no_delete
        BEFORE DELETE ON incidents
        BEGIN
            SELECT RAISE(ABORT, 'incidents are append-only in this slice');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER incidents_lifecycle
        BEFORE UPDATE ON incidents
        WHEN NOT (
            NEW.id = OLD.id
            AND NEW.project_id IS OLD.project_id
            AND NEW.title_norm = OLD.title_norm
            AND NEW.symptom_norm = OLD.symptom_norm
            AND NEW.error_norm IS OLD.error_norm
            AND NEW.root_cause_norm IS OLD.root_cause_norm
            AND NEW.solution_norm IS OLD.solution_norm
            AND NEW.error_code IS OLD.error_code
            AND NEW.signature_hash = OLD.signature_hash
            AND NEW.signature_version = OLD.signature_version
            AND NEW.norm_version = OLD.norm_version
            AND NEW.creator = OLD.creator
            AND NEW.created_at = OLD.created_at
            AND NEW.updated_at >= OLD.updated_at
            AND (
                (OLD.state = 'hypothesised' AND NEW.state = 'verified')
                OR (NEW.state = OLD.state)
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'incident content is immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TABLE incident_verifications (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 128),
            method TEXT NOT NULL CHECK (method IN ('manual_review', 'test_run', 'execution')),
            evidence_hash TEXT CHECK (
                evidence_hash IS NULL
                OR (length(evidence_hash) = 64 AND evidence_hash NOT GLOB '*[^0-9a-f]*')
            ),
            verifier TEXT NOT NULL CHECK (length(verifier) BETWEEN 1 AND 64),
            created_at INTEGER NOT NULL CHECK (created_at >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_incident_verifications_incident
        ON incident_verifications(incident_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER incident_verifications_no_update
        BEFORE UPDATE ON incident_verifications
        BEGIN
            SELECT RAISE(ABORT, 'incident verifications are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER incident_verifications_no_delete
        BEFORE DELETE ON incident_verifications
        BEGIN
            SELECT RAISE(ABORT, 'incident verifications are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER incident_verifications_no_delete")
    op.execute("DROP TRIGGER incident_verifications_no_update")
    op.execute("DROP INDEX idx_incident_verifications_incident")
    op.execute("DROP TABLE incident_verifications")
    op.execute("DROP TRIGGER incidents_lifecycle")
    op.execute("DROP TRIGGER incidents_no_delete")
    op.execute("DROP INDEX idx_incidents_signature")
    op.execute("DROP INDEX idx_incidents_project_created")
    op.execute("DROP TABLE incidents")
