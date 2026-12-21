# SPDX-License-Identifier: Apache-2.0
"""M5 primary synthesis records (validated results and append-only lifecycles).

Revision ID: 0027_primary_synthesis
Revises: 0026_specialist_delegations
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

revision = "0027_primary_synthesis"
down_revision = "0026_specialist_delegations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Private local validated specialist results, keyed by delegation and bound
    # to the terminal delegation event's result hash. Never copied into audit.
    op.execute(
        """
        CREATE TABLE specialist_delegation_results (
            delegation_id TEXT PRIMARY KEY CHECK (
                length(delegation_id) = 36
                AND substr(delegation_id, 1, 4) = 'dlg_'
                AND substr(delegation_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            parent_task_id TEXT NOT NULL CHECK (
                length(parent_task_id) = 36
                AND substr(parent_task_id, 1, 4) = 'tsk_'
                AND substr(parent_task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            role_name TEXT NOT NULL CHECK (
                length(role_name) BETWEEN 1 AND 32
                AND role_name NOT GLOB '*[^a-z0-9-]*'
            ),
            role_version TEXT NOT NULL CHECK (length(role_version) BETWEEN 5 AND 32),
            result_sha256 TEXT NOT NULL CHECK (
                length(result_sha256) = 64
                AND result_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            payload_json TEXT NOT NULL CHECK (length(payload_json) BETWEEN 2 AND 131072),
            created_at INTEGER NOT NULL CHECK (created_at >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_specialist_delegation_results_parent
        ON specialist_delegation_results(parent_task_id, created_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_delegation_results_no_update
        BEFORE UPDATE ON specialist_delegation_results
        BEGIN
            SELECT RAISE(ABORT, 'specialist delegation results are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_delegation_results_no_delete
        BEFORE DELETE ON specialist_delegation_results
        BEGIN
            SELECT RAISE(ABORT, 'specialist delegation results are append-only');
        END
        """
    )

    op.execute(
        """
        CREATE TABLE synthesis_events (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 36
                AND substr(id, 1, 4) = 'sye_'
                AND substr(id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            synthesis_id TEXT NOT NULL CHECK (
                length(synthesis_id) = 36
                AND substr(synthesis_id, 1, 4) = 'syn_'
                AND substr(synthesis_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            phase TEXT NOT NULL CHECK (phase IN ('started', 'terminated')),
            parent_task_id TEXT NOT NULL CHECK (
                length(parent_task_id) = 36
                AND substr(parent_task_id, 1, 4) = 'tsk_'
                AND substr(parent_task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            input_hash TEXT NOT NULL CHECK (
                length(input_hash) = 64 AND input_hash NOT GLOB '*[^0-9a-f]*'
            ),
            result_count INTEGER NOT NULL CHECK (result_count BETWEEN 0 AND 100),
            claim_count INTEGER NOT NULL CHECK (claim_count BETWEEN 0 AND 1000),
            hypothesis_count INTEGER NOT NULL CHECK (hypothesis_count BETWEEN 0 AND 500),
            evidence_count INTEGER NOT NULL CHECK (evidence_count BETWEEN 0 AND 1000),
            conflict_count INTEGER NOT NULL CHECK (conflict_count BETWEEN 0 AND 500),
            summary_requested INTEGER NOT NULL CHECK (summary_requested IN (0, 1)),
            summary_sha256 TEXT CHECK (
                summary_sha256 IS NULL
                OR (length(summary_sha256) = 64 AND summary_sha256 NOT GLOB '*[^0-9a-f]*')
            ),
            output_sha256 TEXT CHECK (
                output_sha256 IS NULL
                OR (length(output_sha256) = 64 AND output_sha256 NOT GLOB '*[^0-9a-f]*')
            ),
            status TEXT NOT NULL CHECK (
                status IN (
                    'running',
                    'completed',
                    'failed',
                    'unavailable',
                    'synthesis_unverified'
                )
            ),
            reason_code TEXT CHECK (
                reason_code IS NULL
                OR (
                    length(reason_code) BETWEEN 1 AND 64
                    AND substr(reason_code, 1, 1) BETWEEN 'a' AND 'z'
                    AND reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            policy_decision_id TEXT NOT NULL CHECK (length(policy_decision_id) BETWEEN 1 AND 128),
            policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
            started_at INTEGER NOT NULL CHECK (started_at >= 1),
            ended_at INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
            duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms BETWEEN 0 AND 3600000),
            CHECK (
                (
                    phase = 'started'
                    AND status = 'running'
                    AND reason_code IS NULL
                    AND summary_sha256 IS NULL
                    AND output_sha256 IS NULL
                    AND ended_at IS NULL
                    AND duration_ms IS NULL
                )
                OR (
                    phase = 'terminated'
                    AND status IN (
                        'completed',
                        'failed',
                        'unavailable',
                        'synthesis_unverified'
                    )
                    AND reason_code IS NOT NULL
                    AND ended_at IS NOT NULL
                    AND duration_ms IS NOT NULL
                    AND (
                        (status = 'completed' AND output_sha256 IS NOT NULL)
                        OR (status <> 'completed' AND output_sha256 IS NULL)
                    )
                    AND (summary_requested = 1 OR summary_sha256 IS NULL)
                )
            ),
            UNIQUE (synthesis_id, phase)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX idx_synthesis_events_completed
        ON synthesis_events(parent_task_id, input_hash, summary_requested)
        WHERE phase = 'terminated' AND status = 'completed'
        """
    )
    op.execute(
        """
        CREATE INDEX idx_synthesis_events_parent
        ON synthesis_events(parent_task_id, started_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER synthesis_events_no_update
        BEFORE UPDATE ON synthesis_events
        BEGIN
            SELECT RAISE(ABORT, 'synthesis records are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER synthesis_events_no_delete
        BEFORE DELETE ON synthesis_events
        BEGIN
            SELECT RAISE(ABORT, 'synthesis records are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER synthesis_events_terminal_requires_start
        BEFORE INSERT ON synthesis_events
        WHEN NEW.phase = 'terminated'
        BEGIN
            SELECT RAISE(ABORT, 'synthesis terminal requires matching start')
            WHERE NOT EXISTS (
                SELECT 1 FROM synthesis_events s
                WHERE s.synthesis_id = NEW.synthesis_id
                  AND s.phase = 'started'
                  AND s.parent_task_id = NEW.parent_task_id
                  AND s.input_hash = NEW.input_hash
                  AND s.result_count = NEW.result_count
                  AND s.summary_requested = NEW.summary_requested
                  AND s.policy_decision_id = NEW.policy_decision_id
                  AND s.policy_version = NEW.policy_version
                  AND s.policy_hash = NEW.policy_hash
                  AND s.started_at = NEW.started_at
            );
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER synthesis_events_terminal_requires_start")
    op.execute("DROP TRIGGER synthesis_events_no_delete")
    op.execute("DROP TRIGGER synthesis_events_no_update")
    op.execute("DROP INDEX idx_synthesis_events_parent")
    op.execute("DROP INDEX idx_synthesis_events_completed")
    op.execute("DROP TABLE synthesis_events")
    op.execute("DROP TRIGGER specialist_delegation_results_no_delete")
    op.execute("DROP TRIGGER specialist_delegation_results_no_update")
    op.execute("DROP INDEX idx_specialist_delegation_results_parent")
    op.execute("DROP TABLE specialist_delegation_results")
