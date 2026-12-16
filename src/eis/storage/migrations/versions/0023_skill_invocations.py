# SPDX-License-Identifier: Apache-2.0
"""M4 built-in declarative skill invocation records (append-only events).

Revision ID: 0023_skill_invocations
Revises: 0022_skill_evaluations
Create Date: 2026-12-16
"""

from __future__ import annotations

from alembic import op

revision = "0023_skill_invocations"
down_revision = "0022_skill_evaluations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_invocations (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 36
                AND substr(id, 1, 4) = 'siv_'
                AND substr(id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            invocation_id TEXT NOT NULL CHECK (
                length(invocation_id) = 36
                AND substr(invocation_id, 1, 4) = 'siv_'
                AND substr(invocation_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            phase TEXT NOT NULL CHECK (phase IN ('started', 'terminated')),
            task_id TEXT NOT NULL CHECK (
                length(task_id) = 36
                AND substr(task_id, 1, 4) = 'tsk_'
                AND substr(task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            session_id TEXT NOT NULL CHECK (
                length(session_id) = 36
                AND substr(session_id, 1, 4) = 'ses_'
                AND substr(session_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            skill_id TEXT NOT NULL CHECK (
                length(skill_id) BETWEEN 1 AND 128
                AND skill_id NOT GLOB '*[^a-z0-9:._-]*'
            ),
            skill_name TEXT NOT NULL CHECK (
                length(skill_name) BETWEEN 1 AND 64
                AND skill_name NOT GLOB '*[^a-z0-9-]*'
            ),
            version TEXT NOT NULL CHECK (
                length(version) BETWEEN 1 AND 32
                AND version NOT GLOB '*[^0-9.]*'
            ),
            package_hash TEXT NOT NULL CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            effective_capability_hash TEXT NOT NULL CHECK (
                length(effective_capability_hash) = 64
                AND effective_capability_hash NOT GLOB '*[^0-9a-f]*'
            ),
            status TEXT NOT NULL CHECK (
                status IN ('running', 'completed', 'failed', 'interrupted', 'cancelled')
            ),
            reason_code TEXT CHECK (
                reason_code IS NULL
                OR (
                    length(reason_code) BETWEEN 1 AND 64
                    AND reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            started_at INTEGER NOT NULL CHECK (started_at >= 1),
            ended_at INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
            input_sha256 TEXT NOT NULL CHECK (
                length(input_sha256) = 64 AND input_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            input_bytes INTEGER NOT NULL CHECK (input_bytes BETWEEN 0 AND 1000000),
            output_sha256 TEXT CHECK (
                output_sha256 IS NULL
                OR (
                    length(output_sha256) = 64
                    AND output_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            output_bytes INTEGER NOT NULL CHECK (output_bytes BETWEEN 0 AND 1000000),
            CHECK (
                (
                    phase = 'started'
                    AND status = 'running'
                    AND reason_code IS NULL
                    AND ended_at IS NULL
                    AND output_sha256 IS NULL
                    AND output_bytes = 0
                )
                OR (
                    phase = 'terminated'
                    AND status IN ('completed', 'failed', 'interrupted', 'cancelled')
                    AND reason_code IS NOT NULL
                    AND ended_at IS NOT NULL
                    AND ended_at >= started_at
                    AND (
                        (output_sha256 IS NULL AND output_bytes = 0)
                        OR (output_sha256 IS NOT NULL AND output_bytes >= 1)
                    )
                )
            ),
            UNIQUE (invocation_id, phase)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX idx_skill_invocations_task_started
        ON skill_invocations(task_id) WHERE phase = 'started'
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_invocations_task
        ON skill_invocations(task_id, started_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_invocations_skill
        ON skill_invocations(skill_id, started_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_invocations_no_update
        BEFORE UPDATE ON skill_invocations
        BEGIN
            SELECT RAISE(ABORT, 'skill invocations are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_invocations_no_delete
        BEFORE DELETE ON skill_invocations
        BEGIN
            SELECT RAISE(ABORT, 'skill invocations are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_invocations_terminal_requires_start
        BEFORE INSERT ON skill_invocations
        WHEN NEW.phase = 'terminated'
        BEGIN
            SELECT RAISE(ABORT, 'skill invocation terminal requires matching start')
            WHERE NOT EXISTS (
                SELECT 1 FROM skill_invocations s
                WHERE s.invocation_id = NEW.invocation_id
                  AND s.phase = 'started'
                  AND s.task_id = NEW.task_id
                  AND s.session_id = NEW.session_id
                  AND s.skill_id = NEW.skill_id
                  AND s.skill_name = NEW.skill_name
                  AND s.version = NEW.version
                  AND s.package_hash = NEW.package_hash
                  AND s.effective_capability_hash = NEW.effective_capability_hash
                  AND s.started_at = NEW.started_at
                  AND s.input_sha256 = NEW.input_sha256
                  AND s.input_bytes = NEW.input_bytes
            );
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_invocations_terminal_requires_start")
    op.execute("DROP TRIGGER skill_invocations_no_delete")
    op.execute("DROP TRIGGER skill_invocations_no_update")
    op.execute("DROP INDEX idx_skill_invocations_skill")
    op.execute("DROP INDEX idx_skill_invocations_task")
    op.execute("DROP INDEX idx_skill_invocations_task_started")
    op.execute("DROP TABLE skill_invocations")
