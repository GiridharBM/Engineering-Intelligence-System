# SPDX-License-Identifier: Apache-2.0
"""M8 append-only controlled skill evolution ledger (ADR-100/101).

Revision ID: 0041_skill_evolution
Revises: 0040_accepted_risks
Create Date: 2026-12-24

Historical migrations 0031-0040 are never edited. Proposals, decisions,
watchdog outcomes and freeze/kill-switch state changes are append-only with
update/delete triggers and content-free audit references.
"""

from __future__ import annotations

from alembic import op

revision = "0041_skill_evolution"
down_revision = "0040_accepted_risks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE skill_evolution_proposals (
            proposal_id TEXT PRIMARY KEY CHECK (
                length(proposal_id) = 38
                AND substr(proposal_id, 1, 6) = 'evo_p_'
                AND substr(proposal_id, 7) NOT GLOB '*[^0-9a-f]*'
            ),
            skill_name TEXT NOT NULL CHECK (
                length(skill_name) BETWEEN 1 AND 64
                AND skill_name NOT GLOB '*[^a-z0-9-]*'
            ),
            base_version TEXT NOT NULL CHECK (
                length(base_version) BETWEEN 1 AND 64
                AND base_version NOT GLOB '*[<>]*'
            ),
            candidate_hash TEXT NOT NULL CHECK (
                length(candidate_hash) = 64 AND candidate_hash NOT GLOB '*[^0-9a-f]*'
            ),
            diff_hash TEXT NOT NULL CHECK (
                length(diff_hash) = 64 AND diff_hash NOT GLOB '*[^0-9a-f]*'
            ),
            classification TEXT NOT NULL CHECK (
                classification IN ('E0', 'E1', 'E2', 'E3', 'E4', 'E5')
            ),
            permission_diff_json TEXT NOT NULL CHECK (json_valid(permission_diff_json)),
            trigger_refs_json TEXT NOT NULL CHECK (json_valid(trigger_refs_json)),
            mutation_passed INTEGER NOT NULL CHECK (mutation_passed IN (0, 1)),
            status TEXT NOT NULL CHECK (
                status IN (
                    'proposed', 'approved', 'activated', 'rejected', 'rolled_back', 'blocked'
                )
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE skill_evolution_decisions (
            decision_id TEXT PRIMARY KEY CHECK (
                length(decision_id) = 38
                AND substr(decision_id, 1, 6) = 'evo_d_'
                AND substr(decision_id, 7) NOT GLOB '*[^0-9a-f]*'
            ),
            proposal_id TEXT NOT NULL
                REFERENCES skill_evolution_proposals(proposal_id) ON DELETE RESTRICT,
            decision TEXT NOT NULL CHECK (
                decision IN ('auto_activate', 'requires_approval', 'blocked', 'rejected')
            ),
            reason_code TEXT NOT NULL CHECK (
                length(reason_code) BETWEEN 1 AND 64
                AND reason_code NOT GLOB '*[^a-z0-9_]*'
            ),
            classification TEXT NOT NULL CHECK (
                classification IN ('E0', 'E1', 'E2', 'E3', 'E4', 'E5')
            ),
            candidate_hash TEXT NOT NULL CHECK (
                length(candidate_hash) = 64 AND candidate_hash NOT GLOB '*[^0-9a-f]*'
            ),
            active_rate REAL CHECK (active_rate IS NULL OR (active_rate >= 0 AND active_rate <= 1)),
            candidate_rate REAL CHECK (
                candidate_rate IS NULL OR (candidate_rate >= 0 AND candidate_rate <= 1)
            ),
            wilson_low REAL CHECK (wilson_low IS NULL OR (wilson_low >= 0 AND wilson_low <= 1)),
            wilson_high REAL CHECK (wilson_high IS NULL OR (wilson_high >= 0 AND wilson_high <= 1)),
            metrics_json TEXT NOT NULL CHECK (json_valid(metrics_json)),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE skill_evolution_watchdog (
            watchdog_id TEXT PRIMARY KEY CHECK (
                length(watchdog_id) = 39
                AND substr(watchdog_id, 1, 7) = 'evo_wd_'
                AND substr(watchdog_id, 8) NOT GLOB '*[^0-9a-f]*'
            ),
            skill_name TEXT NOT NULL CHECK (
                length(skill_name) BETWEEN 1 AND 64
                AND skill_name NOT GLOB '*[^a-z0-9-]*'
            ),
            proposal_id TEXT NOT NULL
                REFERENCES skill_evolution_proposals(proposal_id) ON DELETE RESTRICT,
            outcome TEXT NOT NULL CHECK (
                outcome IN ('healthy', 'rolled_back', 'observation_unavailable')
            ),
            reason_code TEXT NOT NULL CHECK (
                length(reason_code) BETWEEN 1 AND 64
                AND reason_code NOT GLOB '*[^a-z0-9_]*'
            ),
            evidence_hash TEXT NOT NULL CHECK (
                length(evidence_hash) = 64 AND evidence_hash NOT GLOB '*[^0-9a-f]*'
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE skill_evolution_state (
            state_id TEXT PRIMARY KEY CHECK (
                length(state_id) = 39
                AND substr(state_id, 1, 7) = 'evo_st_'
                AND substr(state_id, 8) NOT GLOB '*[^0-9a-f]*'
            ),
            skill_name TEXT CHECK (
                skill_name IS NULL OR (
                    length(skill_name) BETWEEN 1 AND 64
                    AND skill_name NOT GLOB '*[^a-z0-9-]*'
                )
            ),
            state TEXT NOT NULL CHECK (
                state IN ('active', 'frozen', 'kill_switch_on', 'kill_switch_off')
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            audit_seq INTEGER NOT NULL CHECK (audit_seq >= 1)
        ) STRICT
        """
    )
    for table in (
        "skill_evolution_proposals",
        "skill_evolution_decisions",
        "skill_evolution_watchdog",
        "skill_evolution_state",
    ):
        op.execute(
            f"CREATE INDEX ix_{table}_lookup ON {table} (skill_name, created_at)"
            if table
            in {"skill_evolution_proposals", "skill_evolution_watchdog", "skill_evolution_state"}
            else f"CREATE INDEX ix_{table}_proposal ON {table} (proposal_id, created_at)"
        )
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
