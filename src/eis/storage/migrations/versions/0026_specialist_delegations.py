# SPDX-License-Identifier: Apache-2.0
"""M5 specialist delegation lifecycle records (append-only).

Revision ID: 0026_specialist_delegations
Revises: 0025_skill_execution_runtime
Create Date: 2026-12-21
"""

from __future__ import annotations

from alembic import op

revision = "0026_specialist_delegations"
down_revision = "0025_skill_execution_runtime"
branch_labels = None
depends_on = None

_HASH = "length({col}) = 64 AND {col} NOT GLOB '*[^0-9a-f]*'"


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE specialist_delegation_events (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 36
                AND substr(id, 1, 4) = 'sde_'
                AND substr(id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            delegation_id TEXT NOT NULL CHECK (
                length(delegation_id) = 36
                AND substr(delegation_id, 1, 4) = 'dlg_'
                AND substr(delegation_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            phase TEXT NOT NULL CHECK (phase IN ('started', 'terminated')),
            parent_task_id TEXT NOT NULL CHECK (
                length(parent_task_id) = 36
                AND substr(parent_task_id, 1, 4) = 'tsk_'
                AND substr(parent_task_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            parent_principal TEXT NOT NULL CHECK (length(parent_principal) BETWEEN 1 AND 96),
            role_name TEXT NOT NULL CHECK (
                length(role_name) BETWEEN 1 AND 32
                AND role_name NOT GLOB '*[^a-z0-9-]*'
            ),
            role_version TEXT NOT NULL CHECK (
                length(role_version) BETWEEN 5 AND 32
                AND role_version NOT GLOB '*[^0-9.]*'
            ),
            role_principal TEXT NOT NULL CHECK (length(role_principal) BETWEEN 1 AND 96),
            effective_capability_hash TEXT NOT NULL CHECK (
                length(effective_capability_hash) = 64
                AND effective_capability_hash NOT GLOB '*[^0-9a-f]*'
            ),
            capability_count INTEGER NOT NULL CHECK (capability_count BETWEEN 0 AND 20),
            max_steps INTEGER NOT NULL CHECK (max_steps BETWEEN 1 AND 40),
            max_tokens INTEGER NOT NULL CHECK (max_tokens BETWEEN 1 AND 200000),
            deadline_seconds INTEGER NOT NULL CHECK (deadline_seconds BETWEEN 1 AND 3600),
            policy_decision_id TEXT NOT NULL CHECK (length(policy_decision_id) BETWEEN 1 AND 128),
            policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            input_sha256 TEXT NOT NULL CHECK (
                length(input_sha256) = 64 AND input_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            input_bytes INTEGER NOT NULL CHECK (input_bytes BETWEEN 1 AND 20000),
            status TEXT NOT NULL CHECK (
                status IN (
                    'running',
                    'completed',
                    'blocked',
                    'failed',
                    'cancelled',
                    'delegation_unverified'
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
            request_hash TEXT CHECK (
                request_hash IS NULL
                OR (length(request_hash) = 64 AND request_hash NOT GLOB '*[^0-9a-f]*')
            ),
            response_sha256 TEXT CHECK (
                response_sha256 IS NULL
                OR (length(response_sha256) = 64 AND response_sha256 NOT GLOB '*[^0-9a-f]*')
            ),
            response_bytes INTEGER CHECK (
                response_bytes IS NULL OR response_bytes BETWEEN 0 AND 1048576
            ),
            result_sha256 TEXT CHECK (
                result_sha256 IS NULL
                OR (length(result_sha256) = 64 AND result_sha256 NOT GLOB '*[^0-9a-f]*')
            ),
            steps_used INTEGER CHECK (steps_used IS NULL OR steps_used BETWEEN 0 AND 40),
            tokens_used INTEGER CHECK (
                tokens_used IS NULL OR tokens_used BETWEEN 0 AND 200000
            ),
            tool_calls INTEGER CHECK (tool_calls IS NULL OR tool_calls BETWEEN 0 AND 40),
            started_at INTEGER NOT NULL CHECK (started_at >= 1),
            ended_at INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
            duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms BETWEEN 0 AND 3600000),
            CHECK (
                (
                    phase = 'started'
                    AND status = 'running'
                    AND reason_code IS NULL
                    AND request_hash IS NOT NULL
                    AND response_sha256 IS NULL
                    AND response_bytes IS NULL
                    AND result_sha256 IS NULL
                    AND steps_used IS NULL
                    AND tokens_used IS NULL
                    AND tool_calls IS NULL
                    AND ended_at IS NULL
                    AND duration_ms IS NULL
                )
                OR (
                    phase = 'terminated'
                    AND status IN (
                        'completed',
                        'blocked',
                        'failed',
                        'cancelled',
                        'delegation_unverified'
                    )
                    AND reason_code IS NOT NULL
                    AND request_hash IS NOT NULL
                    AND ended_at IS NOT NULL
                    AND duration_ms IS NOT NULL
                    AND (
                        (
                            status = 'delegation_unverified'
                            AND response_sha256 IS NULL
                            AND response_bytes IS NULL
                            AND result_sha256 IS NULL
                            AND steps_used IS NULL
                            AND tokens_used IS NULL
                            AND tool_calls IS NULL
                        )
                        OR (
                            status IN ('completed', 'blocked')
                            AND response_sha256 IS NOT NULL
                            AND response_bytes IS NOT NULL
                            AND result_sha256 IS NOT NULL
                            AND steps_used IS NOT NULL
                            AND tokens_used IS NOT NULL
                            AND tool_calls IS NOT NULL
                        )
                        OR status IN ('failed', 'cancelled')
                    )
                )
            ),
            UNIQUE (delegation_id, phase)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_specialist_delegations_started
        ON specialist_delegation_events(started_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX idx_specialist_delegations_parent
        ON specialist_delegation_events(parent_task_id, started_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_delegation_events_no_update
        BEFORE UPDATE ON specialist_delegation_events
        BEGIN
            SELECT RAISE(ABORT, 'specialist delegations are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_delegation_events_no_delete
        BEFORE DELETE ON specialist_delegation_events
        BEGIN
            SELECT RAISE(ABORT, 'specialist delegations are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER specialist_delegation_events_terminal_requires_start
        BEFORE INSERT ON specialist_delegation_events
        WHEN NEW.phase = 'terminated'
        BEGIN
            SELECT RAISE(ABORT, 'specialist delegation terminal requires matching start')
            WHERE NOT EXISTS (
                SELECT 1 FROM specialist_delegation_events s
                WHERE s.delegation_id = NEW.delegation_id
                  AND s.phase = 'started'
                  AND s.parent_task_id = NEW.parent_task_id
                  AND s.parent_principal = NEW.parent_principal
                  AND s.role_name = NEW.role_name
                  AND s.role_version = NEW.role_version
                  AND s.role_principal = NEW.role_principal
                  AND s.effective_capability_hash = NEW.effective_capability_hash
                  AND s.capability_count = NEW.capability_count
                  AND s.max_steps = NEW.max_steps
                  AND s.max_tokens = NEW.max_tokens
                  AND s.deadline_seconds = NEW.deadline_seconds
                  AND s.policy_decision_id = NEW.policy_decision_id
                  AND s.policy_version = NEW.policy_version
                  AND s.policy_hash = NEW.policy_hash
                  AND s.input_sha256 = NEW.input_sha256
                  AND s.input_bytes = NEW.input_bytes
                  AND s.request_hash = NEW.request_hash
                  AND s.started_at = NEW.started_at
            );
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER specialist_delegation_events_terminal_requires_start")
    op.execute("DROP TRIGGER specialist_delegation_events_no_delete")
    op.execute("DROP TRIGGER specialist_delegation_events_no_update")
    op.execute("DROP INDEX idx_specialist_delegations_parent")
    op.execute("DROP INDEX idx_specialist_delegations_started")
    op.execute("DROP TABLE specialist_delegation_events")
