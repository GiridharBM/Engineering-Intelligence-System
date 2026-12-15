# SPDX-License-Identifier: Apache-2.0
"""Local FTS5 index over incident knowledge text (external content).

Revision ID: 0015_incident_fts
Revises: 0014_incident_knowledge
Create Date: 2026-11-27
"""

from __future__ import annotations

from alembic import op

revision = "0015_incident_fts"
down_revision = "0014_incident_knowledge"
branch_labels = None
depends_on = None

_COLUMNS = "title_norm, symptom_norm, error_norm, root_cause_norm, solution_norm"


def upgrade() -> None:
    # FTS5 is required: on a SQLite build without it this CREATE fails and the
    # migration aborts fail-closed instead of leaving a half-built index.
    op.execute(
        f"""
        CREATE VIRTUAL TABLE incidents_fts USING fts5(
            {_COLUMNS},
            content='incidents',
            content_rowid='rowid',
            tokenize='unicode61 remove_diacritics 1'
        )
        """
    )
    # Transactional backfill of every existing incident row.
    op.execute("INSERT INTO incidents_fts(incidents_fts) VALUES('rebuild')")
    op.execute(
        f"""
        CREATE TRIGGER incidents_fts_ai
        AFTER INSERT ON incidents
        BEGIN
            INSERT INTO incidents_fts(rowid, {_COLUMNS})
            VALUES (new.rowid, {", ".join("new." + c for c in _COLUMNS.split(", "))});
        END
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER incidents_fts_ad
        AFTER DELETE ON incidents
        BEGIN
            INSERT INTO incidents_fts(incidents_fts, rowid, {_COLUMNS})
            VALUES ('delete', old.rowid, {", ".join("old." + c for c in _COLUMNS.split(", "))});
        END
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER incidents_fts_au
        AFTER UPDATE ON incidents
        BEGIN
            INSERT INTO incidents_fts(incidents_fts, rowid, {_COLUMNS})
            VALUES ('delete', old.rowid, {", ".join("old." + c for c in _COLUMNS.split(", "))});
            INSERT INTO incidents_fts(rowid, {_COLUMNS})
            VALUES (new.rowid, {", ".join("new." + c for c in _COLUMNS.split(", "))});
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER incidents_fts_au")
    op.execute("DROP TRIGGER incidents_fts_ad")
    op.execute("DROP TRIGGER incidents_fts_ai")
    op.execute("DROP TABLE incidents_fts")
