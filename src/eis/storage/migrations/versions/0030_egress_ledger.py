# SPDX-License-Identifier: Apache-2.0
"""M6 content-free egress authorization ledger (append-only).

Revision ID: 0030_egress_ledger
Revises: 0029_specialist_review_records
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

revision = "0030_egress_ledger"
down_revision = "0029_specialist_review_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE egress_ledger_events (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 36
                AND substr(id, 1, 4) = 'ege_'
                AND substr(id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            egress_id TEXT NOT NULL CHECK (
                length(egress_id) = 36
                AND substr(egress_id, 1, 4) = 'egr_'
                AND substr(egress_id, 5) NOT GLOB '*[^0-9a-f]*'
            ),
            phase TEXT NOT NULL CHECK (phase IN ('authorized', 'denied', 'outcome')),
            decision TEXT NOT NULL CHECK (
                decision IN ('allow', 'deny', 'completed', 'failed')
            ),
            reason_code TEXT NOT NULL CHECK (
                length(reason_code) BETWEEN 1 AND 64
                AND substr(reason_code, 1, 1) BETWEEN 'a' AND 'z'
                AND reason_code NOT GLOB '*[^a-z0-9_]*'
            ),
            scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 64),
            scheme TEXT CHECK (scheme IS NULL OR scheme IN ('http', 'https')),
            host TEXT CHECK (
                host IS NULL
                OR (
                    length(host) BETWEEN 1 AND 253
                    AND host NOT GLOB '*[^A-Za-z0-9.:-]*'
                )
            ),
            port INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
            resolved_addresses TEXT NOT NULL CHECK (length(resolved_addresses) <= 2048),
            data_class TEXT NOT NULL CHECK (data_class IN ('C0', 'C1', 'C2', 'C3')),
            policy_decision_id TEXT CHECK (
                policy_decision_id IS NULL OR length(policy_decision_id) BETWEEN 1 AND 128
            ),
            policy_version TEXT CHECK (
                policy_version IS NULL OR length(policy_version) BETWEEN 1 AND 64
            ),
            policy_hash TEXT CHECK (
                policy_hash IS NULL
                OR (length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*')
            ),
            consent_id TEXT CHECK (consent_id IS NULL OR length(consent_id) BETWEEN 1 AND 128),
            status_code INTEGER CHECK (status_code IS NULL OR status_code BETWEEN 100 AND 599),
            response_bytes INTEGER CHECK (
                response_bytes IS NULL OR response_bytes BETWEEN 0 AND 8388608
            ),
            duration_ms INTEGER CHECK (
                duration_ms IS NULL OR duration_ms BETWEEN 0 AND 3600000
            ),
            created_at INTEGER NOT NULL CHECK (created_at >= 1),
            CHECK (
                (
                    phase = 'authorized'
                    AND decision = 'allow'
                    AND reason_code = 'authorized'
                    AND scheme IS NOT NULL
                    AND host IS NOT NULL
                    AND port IS NOT NULL
                    AND policy_decision_id IS NOT NULL
                    AND status_code IS NULL
                    AND response_bytes IS NULL
                    AND duration_ms IS NULL
                )
                OR (
                    phase = 'denied'
                    AND decision = 'deny'
                    AND status_code IS NULL
                    AND response_bytes IS NULL
                    AND duration_ms IS NULL
                )
                OR (
                    phase = 'outcome'
                    AND decision IN ('completed', 'failed')
                    AND scheme IS NOT NULL
                    AND host IS NOT NULL
                    AND port IS NOT NULL
                    AND duration_ms IS NOT NULL
                )
            ),
            UNIQUE (egress_id, phase)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE INDEX idx_egress_ledger_created
        ON egress_ledger_events(created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE TRIGGER egress_ledger_events_no_update
        BEFORE UPDATE ON egress_ledger_events
        BEGIN
            SELECT RAISE(ABORT, 'egress ledger is append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER egress_ledger_events_no_delete
        BEFORE DELETE ON egress_ledger_events
        BEGIN
            SELECT RAISE(ABORT, 'egress ledger is append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER egress_ledger_events_outcome_requires_authorization
        BEFORE INSERT ON egress_ledger_events
        WHEN NEW.phase = 'outcome'
        BEGIN
            SELECT RAISE(ABORT, 'egress outcome requires matching authorization')
            WHERE NOT EXISTS (
                SELECT 1 FROM egress_ledger_events a
                WHERE a.egress_id = NEW.egress_id
                  AND a.phase = 'authorized'
                  AND a.scheme = NEW.scheme
                  AND a.host = NEW.host
                  AND a.port = NEW.port
                  AND a.scope = NEW.scope
                  AND a.data_class = NEW.data_class
            );
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER egress_ledger_events_outcome_requires_authorization")
    op.execute("DROP TRIGGER egress_ledger_events_no_delete")
    op.execute("DROP TRIGGER egress_ledger_events_no_update")
    op.execute("DROP INDEX idx_egress_ledger_created")
    op.execute("DROP TABLE egress_ledger_events")
