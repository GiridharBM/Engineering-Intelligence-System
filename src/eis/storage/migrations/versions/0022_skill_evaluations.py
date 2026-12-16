# SPDX-License-Identifier: Apache-2.0
"""M4 T2 skill-package evaluation evidence (append-only).

Revision ID: 0022_skill_evaluations
Revises: 0021_skill_grants
Create Date: 2026-12-16
"""

from __future__ import annotations

from alembic import op

revision = "0022_skill_evaluations"
down_revision = "0021_skill_grants"
branch_labels = None
depends_on = None

_REASONS = (
    "'timeout', 'output_truncated', 'nonzero_exit', 'entrypoint_unavailable', "
    "'harness_rejected', 'isolation_unavailable', 'workspace_copy_failed', "
    "'backend_unavailable', 'invalid_profile', 'invalid_run_id', 'container_error', "
    "'container_unavailable'"
)


def upgrade() -> None:
    op.execute(
        f"""
        CREATE TABLE skill_evaluations (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
            package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 128),
            package_hash TEXT NOT NULL CHECK (
                length(package_hash) = 64 AND package_hash NOT GLOB '*[^0-9a-f]*'
            ),
            skill_name TEXT CHECK (skill_name IS NULL OR length(skill_name) BETWEEN 1 AND 64),
            version TEXT CHECK (version IS NULL OR length(version) BETWEEN 1 AND 32),
            entrypoint_sha256 TEXT NOT NULL CHECK (
                length(entrypoint_sha256) = 64 AND entrypoint_sha256 NOT GLOB '*[^0-9a-f]*'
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
            result TEXT NOT NULL CHECK (result IN ('passed', 'failed')),
            reason_code TEXT CHECK (reason_code IS NULL OR reason_code IN ({_REASONS})),
            exit_code INTEGER CHECK (
                exit_code IS NULL OR (exit_code BETWEEN -256 AND 65535)
            ),
            timed_out INTEGER NOT NULL CHECK (timed_out IN (0, 1)),
            truncated INTEGER NOT NULL CHECK (truncated IN (0, 1)),
            duration_ms INTEGER NOT NULL CHECK (duration_ms BETWEEN 0 AND 3600000),
            stdout_sha256 TEXT NOT NULL CHECK (
                length(stdout_sha256) = 64 AND stdout_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            stderr_sha256 TEXT NOT NULL CHECK (
                length(stderr_sha256) = 64 AND stderr_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            stdout_bytes INTEGER NOT NULL CHECK (stdout_bytes BETWEEN 0 AND 65536),
            stderr_bytes INTEGER NOT NULL CHECK (stderr_bytes BETWEEN 0 AND 65536),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            CHECK (
                (result = 'passed' AND reason_code IS NULL)
                OR (result = 'failed' AND reason_code IS NOT NULL)
            ),
            UNIQUE (
                package_id, package_hash, harness_version, validator_version,
                image_digest, seccomp_profile_hash, sandbox_profile_version
            )
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_skill_evaluations_package
        ON skill_evaluations(package_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_evaluations_no_update
        BEFORE UPDATE ON skill_evaluations
        BEGIN
            SELECT RAISE(ABORT, 'skill evaluations are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER skill_evaluations_no_delete
        BEFORE DELETE ON skill_evaluations
        BEGIN
            SELECT RAISE(ABORT, 'skill evaluations are append-only');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER skill_evaluations_no_delete")
    op.execute("DROP TRIGGER skill_evaluations_no_update")
    op.execute("DROP INDEX idx_skill_evaluations_package")
    op.execute("DROP TABLE skill_evaluations")
