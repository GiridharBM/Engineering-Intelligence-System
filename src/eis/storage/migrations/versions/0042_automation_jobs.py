# SPDX-License-Identifier: Apache-2.0
"""M9 durable automation jobs, idempotent runs and lease recovery (ADR-102).

Revision ID: 0042_automation_jobs
Revises: 0041_skill_evolution
Create Date: 2026-12-24

Historical migrations 0031-0041 are never edited. Definitions, state changes,
run transitions, idempotency keys and local notifications are append-only with
update/delete triggers and content-free audit references.
"""

from __future__ import annotations

from alembic import op

revision = "0042_automation_jobs"
down_revision = "0041_skill_evolution"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE automation_jobs (
            job_id TEXT PRIMARY KEY CHECK (
                length(job_id) = 36
                AND substr(job_id, 1, 4) = 'job_'
                AND substr(job_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            name TEXT NOT NULL CHECK (
                length(name) BETWEEN 1 AND 64 AND name NOT GLOB '*[^a-z0-9-]*'
            ),
            project_id TEXT NOT NULL CHECK (
                length(project_id) BETWEEN 1 AND 80
                AND project_id NOT GLOB '*[^A-Za-z0-9._-]*'
            ),
            action TEXT NOT NULL CHECK (action IN ('scan', 'verify', 'report', 'write')),
            schedule_kind TEXT NOT NULL CHECK (schedule_kind IN ('interval', 'cron')),
            schedule_expr TEXT NOT NULL CHECK (length(schedule_expr) BETWEEN 1 AND 128),
            max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1),
            UNIQUE (name)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE automation_job_state (
            state_id TEXT PRIMARY KEY CHECK (
                length(state_id) = 37
                AND substr(state_id, 1, 5) = 'ajst_'
                AND substr(state_id, 6) NOT GLOB '*[^0-9a-f]*'
            ),
            job_id TEXT NOT NULL REFERENCES automation_jobs(job_id) ON DELETE RESTRICT,
            state TEXT NOT NULL CHECK (state IN ('enabled', 'disabled')),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE automation_run_keys (
            idempotency_key TEXT PRIMARY KEY CHECK (length(idempotency_key) BETWEEN 1 AND 192),
            run_id TEXT NOT NULL CHECK (
                length(run_id) = 36
                AND substr(run_id, 1, 4) = 'ajr_'
                AND substr(run_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            job_id TEXT NOT NULL REFERENCES automation_jobs(job_id) ON DELETE RESTRICT,
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE automation_runs (
            event_id TEXT PRIMARY KEY CHECK (
                length(event_id) = 36
                AND substr(event_id, 1, 4) = 'ajx_'
                AND substr(event_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            run_id TEXT NOT NULL CHECK (
                length(run_id) = 36
                AND substr(run_id, 1, 4) = 'ajr_'
                AND substr(run_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            job_id TEXT NOT NULL REFERENCES automation_jobs(job_id) ON DELETE RESTRICT,
            status TEXT NOT NULL CHECK (
                status IN ('queued', 'running', 'completed', 'failed',
                           'paused_for_approval', 'dead_letter', 'recovered')
            ),
            attempt INTEGER NOT NULL CHECK (attempt BETWEEN 1 AND 5),
            max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
            lease_owner TEXT CHECK (lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 64),
            lease_until INTEGER CHECK (lease_until IS NULL OR lease_until >= 1),
            not_before INTEGER NOT NULL CHECK (not_before >= 1),
            reason_code TEXT CHECK (
                reason_code IS NULL OR (
                    length(reason_code) BETWEEN 1 AND 64
                    AND reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            evidence_hash TEXT CHECK (
                evidence_hash IS NULL OR (
                    length(evidence_hash) = 64 AND evidence_hash NOT GLOB '*[^0-9a-f]*'
                )
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute("CREATE INDEX ix_automation_runs_run ON automation_runs (run_id, created_at)")
    op.execute(
        "CREATE INDEX ix_automation_runs_job ON automation_runs (job_id, status, not_before)"
    )
    op.execute(
        """
        CREATE TABLE automation_notifications (
            notif_id TEXT PRIMARY KEY CHECK (
                length(notif_id) = 37
                AND substr(notif_id, 1, 5) = 'anot_'
                AND substr(notif_id, 6) NOT GLOB '*[^0-9a-f]*'
            ),
            job_id TEXT NOT NULL REFERENCES automation_jobs(job_id) ON DELETE RESTRICT,
            run_id TEXT NOT NULL,
            kind TEXT NOT NULL CHECK (
                kind IN ('failed', 'dead_letter', 'paused_for_approval', 'recovered')
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    for table in (
        "automation_jobs",
        "automation_job_state",
        "automation_run_keys",
        "automation_runs",
        "automation_notifications",
    ):
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table}
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table}
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END
            """
        )
