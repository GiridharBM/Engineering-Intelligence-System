# SPDX-License-Identifier: Apache-2.0
"""M4 bounded executable-trust skill execution invocation records (append-only).

Revision ID: 0025_skill_execution_runtime
Revises: 0024_skill_approval_gate
Create Date: 2026-12-17
"""

from __future__ import annotations

from alembic import op

revision = "0025_skill_execution_runtime"
down_revision = "0024_skill_approval_gate"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_execution_events (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 36
                AND substr(id, 1, 4) = 'sxe_'
                AND substr(id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            invocation_id TEXT NOT NULL CHECK (
                length(invocation_id) = 36
                AND substr(invocation_id, 1, 4) = 'run_'
                AND substr(invocation_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            phase TEXT NOT NULL CHECK (phase IN ('started', 'terminated')),
            skill_name TEXT NOT NULL CHECK (
                length(skill_name) BETWEEN 1 AND 64
                AND skill_name NOT GLOB '*[^a-z0-9-]*'
            ),
            version TEXT NOT NULL CHECK (
                length(version) BETWEEN 1 AND 32
                AND version NOT GLOB '*[^0-9.]*'
            ),
            package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 128),
            package_hash TEXT NOT NULL CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            evaluation_id TEXT NOT NULL CHECK (length(evaluation_id) BETWEEN 1 AND 128),
            approval_id TEXT NOT NULL CHECK (length(approval_id) BETWEEN 1 AND 128),
            principal TEXT NOT NULL CHECK (length(principal) BETWEEN 1 AND 96),
            project_id TEXT CHECK (
                project_id IS NULL
                OR (
                    length(project_id) BETWEEN 1 AND 64
                    AND project_id NOT GLOB '*[^A-Za-z0-9._-]*'
                )
            ),
            effective_capability_hash TEXT NOT NULL CHECK (
                length(effective_capability_hash) = 64
                AND effective_capability_hash NOT GLOB '*[^0-9a-f]*'
            ),
            policy_decision_id TEXT NOT NULL CHECK (length(policy_decision_id) BETWEEN 1 AND 128),
            policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            harness_version TEXT NOT NULL CHECK (length(harness_version) BETWEEN 1 AND 64),
            validator_version TEXT NOT NULL CHECK (length(validator_version) BETWEEN 1 AND 64),
            image_digest TEXT NOT NULL CHECK (
                length(image_digest) = 71
                AND substr(image_digest, 1, 7) = 'sha256:'
                AND substr(image_digest, 8) NOT GLOB '*[^0-9a-f]*'
            ),
            seccomp_profile_hash TEXT NOT NULL CHECK (
                length(seccomp_profile_hash) = 71
                AND substr(seccomp_profile_hash, 1, 7) = 'sha256:'
                AND substr(seccomp_profile_hash, 8) NOT GLOB '*[^0-9a-f]*'
            ),
            sandbox_profile_version TEXT NOT NULL CHECK (
                length(sandbox_profile_version) BETWEEN 1 AND 64
            ),
            entrypoint_sha256 TEXT NOT NULL CHECK (
                length(entrypoint_sha256) = 64
                AND entrypoint_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            status TEXT NOT NULL CHECK (
                status IN ('running', 'completed', 'failed', 'execution_unverified')
            ),
            reason_code TEXT CHECK (
                reason_code IS NULL
                OR (
                    length(reason_code) BETWEEN 1 AND 64
                    AND substr(reason_code, 1, 1) BETWEEN 'a' AND 'z'
                    AND reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            started_at INTEGER NOT NULL CHECK (started_at >= 1),
            ended_at INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
            duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms BETWEEN 0 AND 3600000),
            exit_code INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN -256 AND 65535),
            stdout_sha256 TEXT CHECK (
                stdout_sha256 IS NULL
                OR (
                    length(stdout_sha256) = 64
                    AND stdout_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            stderr_sha256 TEXT CHECK (
                stderr_sha256 IS NULL
                OR (
                    length(stderr_sha256) = 64
                    AND stderr_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            stdout_bytes INTEGER NOT NULL CHECK (stdout_bytes BETWEEN 0 AND 65536),
            stderr_bytes INTEGER NOT NULL CHECK (stderr_bytes BETWEEN 0 AND 65536),
            CHECK (
                (
                    phase = 'started'
                    AND status = 'running'
                    AND reason_code IS NULL
                    AND ended_at IS NULL
                    AND duration_ms IS NULL
                    AND exit_code IS NULL
                    AND stdout_sha256 IS NULL
                    AND stderr_sha256 IS NULL
                    AND stdout_bytes = 0
                    AND stderr_bytes = 0
                )
                OR (
                    phase = 'terminated'
                    AND status IN ('completed', 'failed', 'execution_unverified')
                    AND reason_code IS NOT NULL
                    AND ended_at IS NOT NULL
                    AND duration_ms IS NOT NULL
                    AND (
                        (
                            status = 'execution_unverified'
                            AND exit_code IS NULL
                            AND stdout_sha256 IS NULL
                            AND stderr_sha256 IS NULL
                            AND stdout_bytes = 0
                            AND stderr_bytes = 0
                        )
                        OR (
                            status IN ('completed', 'failed')
                            AND stdout_sha256 IS NOT NULL
                            AND stderr_sha256 IS NOT NULL
                        )
                    )
                )
            ),
            UNIQUE (invocation_id, phase)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX idx_skill_execution_events_invocation
        ON skill_execution_events(invocation_id, phase)
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_execution_events_started
        ON skill_execution_events(started_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_execution_events_package
        ON skill_execution_events(package_id, started_at DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_execution_events_no_update
        BEFORE UPDATE ON skill_execution_events
        BEGIN
            SELECT RAISE(ABORT, 'skill executions are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_execution_events_no_delete
        BEFORE DELETE ON skill_execution_events
        BEGIN
            SELECT RAISE(ABORT, 'skill executions are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_execution_events_terminal_requires_start
        BEFORE INSERT ON skill_execution_events
        WHEN NEW.phase = 'terminated'
        BEGIN
            SELECT RAISE(ABORT, 'skill execution terminal requires matching start')
            WHERE NOT EXISTS (
                SELECT 1 FROM skill_execution_events s
                WHERE s.invocation_id = NEW.invocation_id
                  AND s.phase = 'started'
                  AND s.skill_name = NEW.skill_name
                  AND s.version = NEW.version
                  AND s.package_id = NEW.package_id
                  AND s.package_hash = NEW.package_hash
                  AND s.evaluation_id = NEW.evaluation_id
                  AND s.approval_id = NEW.approval_id
                  AND s.principal = NEW.principal
                  AND s.project_id IS NEW.project_id
                  AND s.effective_capability_hash = NEW.effective_capability_hash
                  AND s.policy_decision_id = NEW.policy_decision_id
                  AND s.policy_version = NEW.policy_version
                  AND s.policy_hash = NEW.policy_hash
                  AND s.harness_version = NEW.harness_version
                  AND s.validator_version = NEW.validator_version
                  AND s.image_digest = NEW.image_digest
                  AND s.seccomp_profile_hash = NEW.seccomp_profile_hash
                  AND s.sandbox_profile_version = NEW.sandbox_profile_version
                  AND s.entrypoint_sha256 = NEW.entrypoint_sha256
                  AND s.started_at = NEW.started_at
            );
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_execution_events_terminal_requires_start")
    op.execute("DROP TRIGGER skill_execution_events_no_delete")
    op.execute("DROP TRIGGER skill_execution_events_no_update")
    op.execute("DROP INDEX idx_skill_execution_events_package")
    op.execute("DROP INDEX idx_skill_execution_events_started")
    op.execute("DROP INDEX idx_skill_execution_events_invocation")
    op.execute("DROP TABLE skill_execution_events")
