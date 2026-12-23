# SPDX-License-Identifier: Apache-2.0
"""M7 admit the pytest test runner and persist structured test counts.

Revision ID: 0035_pytest_runner
Revises: 0034_trivy_scanner
Create Date: 2026-12-23

Migrations 0031-0034 are never edited. SQLite cannot alter CHECK
constraints, so the append-only verification tables are rebuilt with
`pytest` added to the scanner allowlist and three nullable, validated
columns added to findings (package, ecosystem, advisory_id). Rows are copied
verbatim; indexes and triggers are recreated.
"""

from __future__ import annotations

from alembic import op

revision = "0035_pytest_runner"
down_revision = "0034_trivy_scanner"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DROP TRIGGER verification_findings_require_outcome")
    for table in ("verification_findings", "verification_run_outcomes", "verification_runs"):
        op.execute(f"DROP TRIGGER {table}_no_update")
        op.execute(f"DROP TRIGGER {table}_no_delete")

    op.execute(
        """
        CREATE TABLE verification_runs_next (
            id TEXT PRIMARY KEY CHECK (
                length(id) = 37
                AND substr(id, 1, 5) = 'vrun_'
                AND substr(id, 6) NOT GLOB '*[^0-9a-f]*'
            ),
            project_id TEXT NOT NULL CHECK (
                length(project_id) BETWEEN 1 AND 80
                AND project_id NOT GLOB '*[^A-Za-z0-9._-]*'
            ),
            scanner_id TEXT NOT NULL CHECK (
                scanner_id IN ('gitleaks', 'semgrep', 'osv-scanner', 'trivy', 'pytest')
            ),
            scanner_sha256 TEXT NOT NULL CHECK (
                length(scanner_sha256) = 64
                AND scanner_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            profile_id TEXT NOT NULL CHECK (
                length(profile_id) BETWEEN 1 AND 64
                AND profile_id NOT GLOB '*[^a-z0-9-]*'
            ),
            principal TEXT NOT NULL CHECK (length(principal) BETWEEN 1 AND 96),
            policy_decision_id TEXT NOT NULL CHECK (length(policy_decision_id) BETWEEN 1 AND 128),
            policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            max_output_bytes INTEGER NOT NULL CHECK (max_output_bytes BETWEEN 1024 AND 16777216),
            timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 3600),
            started_at INTEGER NOT NULL CHECK (started_at >= 1)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE verification_run_outcomes_next (
            run_id TEXT PRIMARY KEY REFERENCES verification_runs_next(id) ON DELETE RESTRICT,
            status TEXT NOT NULL CHECK (
                status IN ('completed', 'failed', 'unavailable', 'verification_unverified')
            ),
            reason_code TEXT NOT NULL CHECK (
                length(reason_code) BETWEEN 1 AND 64
                AND substr(reason_code, 1, 1) BETWEEN 'a' AND 'z'
                AND reason_code NOT GLOB '*[^a-z0-9_]*'
            ),
            coverage_json TEXT NOT NULL CHECK (
                json_valid(coverage_json) AND length(coverage_json) <= 4096
            ),
            output_sha256 TEXT CHECK (
                output_sha256 IS NULL
                OR (length(output_sha256) = 64 AND output_sha256 NOT GLOB '*[^0-9a-f]*')
            ),
            output_bytes INTEGER CHECK (
                output_bytes IS NULL OR output_bytes BETWEEN 0 AND 16777216
            ),
            finding_count INTEGER NOT NULL CHECK (finding_count BETWEEN 0 AND 10000),
            ended_at INTEGER NOT NULL CHECK (ended_at >= 1),
            duration_ms INTEGER NOT NULL CHECK (duration_ms BETWEEN 0 AND 3600000),
            CHECK (
                (status = 'completed' AND output_sha256 IS NOT NULL AND output_bytes IS NOT NULL)
                OR status <> 'completed'
            )
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TABLE verification_findings_next (
            run_id TEXT NOT NULL
                REFERENCES verification_run_outcomes_next(run_id) ON DELETE RESTRICT,
            fingerprint TEXT NOT NULL CHECK (
                length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'
            ),
            scanner TEXT NOT NULL CHECK (
                scanner IN ('gitleaks', 'semgrep', 'osv-scanner', 'trivy', 'pytest')
            ),
            rule_id TEXT NOT NULL CHECK (
                length(rule_id) BETWEEN 1 AND 128
                AND rule_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
            ),
            severity TEXT NOT NULL CHECK (
                severity IN ('critical', 'high', 'medium', 'low', 'info')
            ),
            category TEXT NOT NULL CHECK (length(category) BETWEEN 1 AND 64),
            file_path TEXT NOT NULL CHECK (
                length(file_path) BETWEEN 1 AND 512
                AND instr(file_path, char(92)) = 0
                AND substr(file_path, 1, 1) <> '/'
                AND instr(file_path, '..') = 0
            ),
            line INTEGER NOT NULL CHECK (line BETWEEN 0 AND 10000000),
            title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
            evidence_ref TEXT NOT NULL CHECK (length(evidence_ref) BETWEEN 1 AND 128),
            package TEXT CHECK (package IS NULL OR (
                length(package) BETWEEN 1 AND 128
                AND package NOT GLOB '*[^A-Za-z0-9._@/+:-]*'
            )),
            ecosystem TEXT CHECK (ecosystem IS NULL OR (
                length(ecosystem) BETWEEN 1 AND 32
                AND ecosystem NOT GLOB '*[^A-Za-z0-9._-]*'
            )),
            advisory_id TEXT CHECK (advisory_id IS NULL OR (
                length(advisory_id) BETWEEN 3 AND 64
                AND advisory_id NOT GLOB '*[^A-Za-z0-9-]*'
            )),
            PRIMARY KEY (run_id, fingerprint)
        ) STRICT
        """
    )
    op.execute(
        """
        INSERT INTO verification_runs_next
        SELECT id, project_id, scanner_id, scanner_sha256, profile_id, principal,
               policy_decision_id, policy_version, policy_hash, max_output_bytes,
               timeout_seconds, started_at
        FROM verification_runs
        """
    )
    op.execute(
        """
        INSERT INTO verification_run_outcomes_next
        SELECT run_id, status, reason_code, coverage_json, output_sha256, output_bytes,
               finding_count, ended_at, duration_ms
        FROM verification_run_outcomes
        """
    )
    op.execute(
        """
        INSERT INTO verification_findings_next
            (run_id, fingerprint, scanner, rule_id, severity, category, file_path,
             line, title, evidence_ref)
        SELECT run_id, fingerprint, scanner, rule_id, severity, category, file_path,
               line, title, evidence_ref
        FROM verification_findings
        """
    )
    op.execute("DROP TABLE verification_findings")
    op.execute("DROP TABLE verification_run_outcomes")
    op.execute("DROP TABLE verification_runs")
    op.execute("ALTER TABLE verification_runs_next RENAME TO verification_runs")
    op.execute("ALTER TABLE verification_run_outcomes_next RENAME TO verification_run_outcomes")
    op.execute("ALTER TABLE verification_findings_next RENAME TO verification_findings")

    op.execute(
        "CREATE INDEX idx_verification_runs_project "
        "ON verification_runs(project_id, started_at DESC)"
    )
    for table in ("verification_runs", "verification_run_outcomes", "verification_findings"):
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_update
            BEFORE UPDATE ON {table}
            BEGIN
                SELECT RAISE(ABORT, 'verification records are append-only');
            END
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_delete
            BEFORE DELETE ON {table}
            BEGIN
                SELECT RAISE(ABORT, 'verification records are append-only');
            END
            """
        )
    op.execute(
        """
        CREATE TABLE verification_test_results (
            run_id TEXT PRIMARY KEY REFERENCES verification_run_outcomes(run_id)
                ON DELETE RESTRICT,
            total INTEGER NOT NULL CHECK (total BETWEEN 0 AND 10000),
            passed INTEGER NOT NULL CHECK (passed BETWEEN 0 AND 10000),
            failed INTEGER NOT NULL CHECK (failed BETWEEN 0 AND 10000),
            errors INTEGER NOT NULL CHECK (errors BETWEEN 0 AND 10000),
            skipped INTEGER NOT NULL CHECK (skipped BETWEEN 0 AND 10000),
            duration_ms INTEGER NOT NULL CHECK (duration_ms BETWEEN 0 AND 86400000),
            report_sha256 TEXT NOT NULL CHECK (
                length(report_sha256) = 64
                AND report_sha256 NOT GLOB '*[^0-9a-f]*'
            ),
            CHECK (total = passed + failed + errors + skipped)
        ) STRICT
        """
    )
    op.execute(
        """
        CREATE TRIGGER verification_test_results_no_update
        BEFORE UPDATE ON verification_test_results
        BEGIN
            SELECT RAISE(ABORT, 'verification test results are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER verification_test_results_no_delete
        BEFORE DELETE ON verification_test_results
        BEGIN
            SELECT RAISE(ABORT, 'verification test results are append-only');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER verification_findings_require_outcome
        BEFORE INSERT ON verification_findings
        WHEN NOT EXISTS (
            SELECT 1 FROM verification_run_outcomes o WHERE o.run_id = NEW.run_id
        )
        BEGIN
            SELECT RAISE(ABORT, 'verification findings require a terminal run');
        END
        """
    )


def downgrade() -> None:
    raise RuntimeError("verification scanner allowlist migration is forward-only")
