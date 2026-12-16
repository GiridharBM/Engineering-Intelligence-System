# SPDX-License-Identifier: Apache-2.0
"""M4 A5 approval gate for executable-trust skill activation.

Revision ID: 0024_skill_approval_gate
Revises: 0023_skill_invocations
Create Date: 2026-12-16
"""

from __future__ import annotations

from alembic import op

revision = "0024_skill_approval_gate"
down_revision = "0023_skill_invocations"
branch_labels = None
depends_on = None

_HASH = "length({col}) = 64 AND {col} NOT GLOB '*[^0-9a-f]*'"
_DIGEST = (
    "length({col}) = 71 AND substr({col}, 1, 7) = 'sha256:' "
    "AND substr({col}, 8) NOT GLOB '*[^0-9a-f]*'"
)


def upgrade() -> None:
    # Rebuild the shared approvals table so A5 skill activation approvals reuse
    # the existing pending/approved/rejected/consumed lifecycle, digest and
    # content-free audit machinery while preserving every existing A3 row.
    for trigger in (
        "approvals_binding_immutable",
        "approvals_decision_note_once",
        "approvals_status_transition",
        "approvals_task_binding_immutable",
    ):
        op.execute(f"DROP TRIGGER {trigger}")
    op.execute("DROP INDEX idx_approvals_status_expiry")
    op.execute("DROP INDEX idx_approvals_task")
    op.execute(
        """
        CREATE TABLE approvals_next (
            id TEXT PRIMARY KEY,
            task_id TEXT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
            action TEXT NOT NULL CHECK (action IN ('project.write', 'skill.install')),
            on_behalf_of TEXT NOT NULL CHECK (length(on_behalf_of) BETWEEN 1 AND 96),
            resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 200),
            project_root_hash TEXT NULL CHECK (
                project_root_hash IS NULL OR (
                    length(project_root_hash) = 64
                    AND project_root_hash NOT GLOB '*[^0-9a-f]*'
                )
            ),
            policy_decision_id TEXT NOT NULL REFERENCES policy_decisions(decision_id)
                ON DELETE RESTRICT,
            policy_version TEXT NOT NULL,
            policy_hash TEXT NOT NULL CHECK (
                length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
            ),
            expected_sha256 TEXT NULL CHECK (
                expected_sha256 IS NULL OR (
                    length(expected_sha256) = 64
                    AND expected_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            new_sha256 TEXT NULL CHECK (
                new_sha256 IS NULL OR (
                    length(new_sha256) = 64 AND new_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            diff_sha256 TEXT NULL CHECK (
                diff_sha256 IS NULL OR (
                    length(diff_sha256) = 64 AND diff_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            diff_text TEXT NULL,
            new_content TEXT NULL,
            summary TEXT NOT NULL CHECK (length(summary) BETWEEN 1 AND 500),
            risk_class TEXT NOT NULL CHECK (risk_class IN ('A3', 'A5')),
            request_digest TEXT NOT NULL CHECK (
                length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'
            ),
            status TEXT NOT NULL CHECK (
                status IN ('pending', 'approved', 'rejected', 'consumed', 'revoked', 'expired')
            ),
            requested_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL CHECK (expires_at >= requested_at),
            decided_at INTEGER NULL,
            consumed_at INTEGER NULL,
            decision_note TEXT NULL,
            revoked_at INTEGER NULL,
            revoke_reason_code TEXT NULL CHECK (
                revoke_reason_code IS NULL OR (
                    length(revoke_reason_code) BETWEEN 1 AND 64
                    AND substr(revoke_reason_code, 1, 1) BETWEEN 'a' AND 'z'
                    AND revoke_reason_code NOT GLOB '*[^a-z0-9_]*'
                )
            ),
            skill_package_id TEXT NULL CHECK (
                skill_package_id IS NULL OR length(skill_package_id) BETWEEN 1 AND 128
            ),
            skill_package_hash TEXT NULL CHECK (
                skill_package_hash IS NULL OR (
                    length(skill_package_hash) = 64
                    AND skill_package_hash NOT GLOB '*[^0-9a-f]*'
                )
            ),
            skill_name TEXT NULL CHECK (
                skill_name IS NULL OR (
                    length(skill_name) BETWEEN 1 AND 64
                    AND skill_name NOT GLOB '*[^a-z0-9-]*'
                )
            ),
            skill_version TEXT NULL CHECK (
                skill_version IS NULL OR length(skill_version) BETWEEN 1 AND 32
            ),
            requested_capabilities_json TEXT NULL CHECK (
                requested_capabilities_json IS NULL OR (
                    json_valid(requested_capabilities_json)
                    AND length(requested_capabilities_json) <= 4096
                )
            ),
            effective_capabilities_json TEXT NULL CHECK (
                effective_capabilities_json IS NULL OR (
                    json_valid(effective_capabilities_json)
                    AND length(effective_capabilities_json) <= 4096
                )
            ),
            grant_state_sha256 TEXT NULL CHECK (
                grant_state_sha256 IS NULL OR (
                    length(grant_state_sha256) = 64
                    AND grant_state_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            evaluation_id TEXT NULL CHECK (
                evaluation_id IS NULL OR length(evaluation_id) BETWEEN 1 AND 128
            ),
            entrypoint_sha256 TEXT NULL CHECK (
                entrypoint_sha256 IS NULL OR (
                    length(entrypoint_sha256) = 64
                    AND entrypoint_sha256 NOT GLOB '*[^0-9a-f]*'
                )
            ),
            harness_version TEXT NULL CHECK (
                harness_version IS NULL OR length(harness_version) BETWEEN 1 AND 64
            ),
            validator_version TEXT NULL CHECK (
                validator_version IS NULL OR length(validator_version) BETWEEN 1 AND 64
            ),
            image_digest TEXT NULL CHECK (
                image_digest IS NULL OR (
                    length(image_digest) = 71
                    AND substr(image_digest, 1, 7) = 'sha256:'
                    AND substr(image_digest, 8) NOT GLOB '*[^0-9a-f]*'
                )
            ),
            seccomp_profile_hash TEXT NULL CHECK (
                seccomp_profile_hash IS NULL OR (
                    length(seccomp_profile_hash) = 71
                    AND substr(seccomp_profile_hash, 1, 7) = 'sha256:'
                    AND substr(seccomp_profile_hash, 8) NOT GLOB '*[^0-9a-f]*'
                )
            ),
            sandbox_profile_version TEXT NULL CHECK (
                sandbox_profile_version IS NULL OR length(sandbox_profile_version) BETWEEN 1 AND 64
            ),
            CHECK (
                (
                    action = 'project.write'
                    AND risk_class = 'A3'
                    AND project_root_hash IS NOT NULL
                    AND new_sha256 IS NOT NULL
                    AND diff_sha256 IS NOT NULL
                    AND diff_text IS NOT NULL
                    AND new_content IS NOT NULL
                    AND skill_package_id IS NULL
                    AND skill_package_hash IS NULL
                    AND skill_name IS NULL
                    AND skill_version IS NULL
                    AND requested_capabilities_json IS NULL
                    AND effective_capabilities_json IS NULL
                    AND grant_state_sha256 IS NULL
                    AND evaluation_id IS NULL
                    AND entrypoint_sha256 IS NULL
                    AND harness_version IS NULL
                    AND validator_version IS NULL
                    AND image_digest IS NULL
                    AND seccomp_profile_hash IS NULL
                    AND sandbox_profile_version IS NULL
                    AND revoked_at IS NULL
                    AND revoke_reason_code IS NULL
                )
                OR (
                    action = 'skill.install'
                    AND risk_class = 'A5'
                    AND task_id IS NULL
                    AND project_root_hash IS NULL
                    AND expected_sha256 IS NULL
                    AND new_sha256 IS NULL
                    AND diff_sha256 IS NULL
                    AND diff_text IS NULL
                    AND new_content IS NULL
                    AND skill_package_id IS NOT NULL
                    AND skill_package_hash IS NOT NULL
                    AND skill_name IS NOT NULL
                    AND skill_version IS NOT NULL
                    AND resource = 'skill:' || skill_name || '@' || skill_version
                    AND requested_capabilities_json IS NOT NULL
                    AND effective_capabilities_json IS NOT NULL
                    AND grant_state_sha256 IS NOT NULL
                    AND evaluation_id IS NOT NULL
                    AND entrypoint_sha256 IS NOT NULL
                    AND harness_version IS NOT NULL
                    AND validator_version IS NOT NULL
                    AND image_digest IS NOT NULL
                    AND seccomp_profile_hash IS NOT NULL
                    AND sandbox_profile_version IS NOT NULL
                    AND (
                        (
                            status = 'revoked'
                            AND revoked_at IS NOT NULL
                            AND revoke_reason_code IS NOT NULL
                        )
                        OR (
                            status <> 'revoked'
                            AND revoked_at IS NULL
                            AND revoke_reason_code IS NULL
                        )
                    )
                )
            )
        ) STRICT
        """
    )
    op.execute(
        """
        INSERT INTO approvals_next
            (id, task_id, action, on_behalf_of, resource, project_root_hash,
             policy_decision_id, policy_version, policy_hash, expected_sha256,
             new_sha256, diff_sha256, diff_text, new_content, summary, risk_class,
             request_digest, status, requested_at, expires_at, decided_at, consumed_at,
             decision_note, revoked_at, revoke_reason_code, skill_package_id,
             skill_package_hash, skill_name, skill_version, requested_capabilities_json,
             effective_capabilities_json, grant_state_sha256, evaluation_id,
             entrypoint_sha256, harness_version, validator_version, image_digest,
             seccomp_profile_hash, sandbox_profile_version)
        SELECT a.id, a.task_id, a.action, a.on_behalf_of, a.resource, a.project_root_hash,
               a.policy_decision_id, a.policy_version, pd.policy_hash, a.expected_sha256,
               a.new_sha256, a.diff_sha256, a.diff_text, a.new_content, a.summary,
               a.risk_class, a.request_digest, a.status, a.requested_at, a.expires_at,
               a.decided_at, a.consumed_at, a.decision_note, NULL, NULL, NULL, NULL, NULL,
               NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
        FROM approvals a
        JOIN policy_decisions pd ON pd.decision_id = a.policy_decision_id
        """
    )
    op.execute("PRAGMA legacy_alter_table=ON")
    op.execute("DROP TABLE approvals")
    op.execute("ALTER TABLE approvals_next RENAME TO approvals")
    op.execute("PRAGMA legacy_alter_table=OFF")
    op.execute("CREATE INDEX idx_approvals_status_expiry ON approvals(status, expires_at)")
    op.execute(
        "CREATE UNIQUE INDEX idx_approvals_task ON approvals(task_id) WHERE task_id IS NOT NULL"
    )
    op.execute(
        """
        CREATE TRIGGER approvals_binding_immutable BEFORE UPDATE ON approvals
        WHEN NEW.id <> OLD.id OR NEW.task_id IS NOT OLD.task_id
          OR NEW.action <> OLD.action OR NEW.on_behalf_of <> OLD.on_behalf_of
          OR NEW.resource <> OLD.resource
          OR NEW.project_root_hash IS NOT OLD.project_root_hash
          OR NEW.policy_decision_id <> OLD.policy_decision_id
          OR NEW.policy_version <> OLD.policy_version
          OR NEW.policy_hash <> OLD.policy_hash
          OR NEW.expected_sha256 IS NOT OLD.expected_sha256
          OR NEW.new_sha256 IS NOT OLD.new_sha256
          OR NEW.diff_sha256 IS NOT OLD.diff_sha256
          OR NEW.diff_text IS NOT OLD.diff_text
          OR NEW.new_content IS NOT OLD.new_content
          OR NEW.summary <> OLD.summary OR NEW.risk_class <> OLD.risk_class
          OR NEW.request_digest <> OLD.request_digest
          OR NEW.requested_at <> OLD.requested_at OR NEW.expires_at <> OLD.expires_at
          OR NEW.skill_package_id IS NOT OLD.skill_package_id
          OR NEW.skill_package_hash IS NOT OLD.skill_package_hash
          OR NEW.skill_name IS NOT OLD.skill_name
          OR NEW.skill_version IS NOT OLD.skill_version
          OR NEW.requested_capabilities_json IS NOT OLD.requested_capabilities_json
          OR NEW.effective_capabilities_json IS NOT OLD.effective_capabilities_json
          OR NEW.grant_state_sha256 IS NOT OLD.grant_state_sha256
          OR NEW.evaluation_id IS NOT OLD.evaluation_id
          OR NEW.entrypoint_sha256 IS NOT OLD.entrypoint_sha256
          OR NEW.harness_version IS NOT OLD.harness_version
          OR NEW.validator_version IS NOT OLD.validator_version
          OR NEW.image_digest IS NOT OLD.image_digest
          OR NEW.seccomp_profile_hash IS NOT OLD.seccomp_profile_hash
          OR NEW.sandbox_profile_version IS NOT OLD.sandbox_profile_version
        BEGIN SELECT RAISE(ABORT, 'approval binding is immutable'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_task_binding_immutable
        BEFORE UPDATE OF task_id ON approvals
        WHEN NEW.task_id IS NOT OLD.task_id
        BEGIN
            SELECT RAISE(ABORT, 'approval task binding is immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_decision_note_once BEFORE UPDATE OF decision_note ON approvals
        WHEN (OLD.decision_note IS NOT NULL AND NEW.decision_note IS NOT OLD.decision_note)
          OR NEW.status = OLD.status
          OR (NEW.decision_note IS NOT OLD.decision_note AND OLD.status <> 'pending')
        BEGIN SELECT RAISE(ABORT, 'approval decision note is immutable'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_status_transition BEFORE UPDATE OF status ON approvals
        WHEN NOT (
            (
                OLD.action = 'project.write'
                AND (
                    (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected'))
                    OR (OLD.status = 'approved' AND NEW.status = 'consumed')
                )
            )
            OR (
                OLD.action = 'skill.install'
                AND (
                    (OLD.status = 'pending'
                     AND NEW.status IN ('approved', 'rejected', 'revoked', 'expired'))
                    OR (OLD.status = 'approved'
                        AND NEW.status IN ('consumed', 'revoked', 'expired'))
                )
            )
        )
        BEGIN SELECT RAISE(ABORT, 'invalid approval status transition'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
        BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END
        """
    )


def downgrade() -> None:
    # Downgrade keeps the current history only when no A5 rows exist; restoring
    # the old A3-only table shape would otherwise discard A5 approval history.
    for trigger in (
        "approvals_binding_immutable",
        "approvals_decision_note_once",
        "approvals_status_transition",
        "approvals_task_binding_immutable",
        "approvals_no_delete",
    ):
        op.execute(f"DROP TRIGGER {trigger}")
    op.execute("DROP INDEX idx_approvals_status_expiry")
    op.execute("DROP INDEX idx_approvals_task")
    op.execute(
        """
        CREATE TABLE approvals_old (
            id TEXT PRIMARY KEY,
            task_id TEXT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
            action TEXT NOT NULL CHECK (action = 'project.write'),
            on_behalf_of TEXT NOT NULL,
            resource TEXT NOT NULL,
            project_root_hash TEXT NOT NULL CHECK (length(project_root_hash) = 64),
            policy_decision_id TEXT NOT NULL REFERENCES policy_decisions(decision_id)
                ON DELETE RESTRICT,
            policy_version TEXT NOT NULL,
            expected_sha256 TEXT NULL CHECK (
                expected_sha256 IS NULL OR length(expected_sha256) = 64
            ),
            new_sha256 TEXT NOT NULL CHECK (length(new_sha256) = 64),
            diff_sha256 TEXT NOT NULL CHECK (length(diff_sha256) = 64),
            diff_text TEXT NOT NULL,
            new_content TEXT NOT NULL,
            summary TEXT NOT NULL,
            risk_class TEXT NOT NULL CHECK (risk_class = 'A3'),
            request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
            status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','consumed')),
            requested_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            decided_at INTEGER NULL,
            consumed_at INTEGER NULL,
            decision_note TEXT NULL
        ) STRICT
        """
    )
    op.execute(
        """
        INSERT INTO approvals_old
            (id, task_id, action, on_behalf_of, resource, project_root_hash,
             policy_decision_id, policy_version, expected_sha256, new_sha256,
             diff_sha256, diff_text, new_content, summary, risk_class, request_digest,
             status, requested_at, expires_at, decided_at, consumed_at, decision_note)
        SELECT id, task_id, action, on_behalf_of, resource, project_root_hash,
               policy_decision_id, policy_version, expected_sha256, new_sha256,
               diff_sha256, diff_text, new_content, summary, risk_class, request_digest,
               status, requested_at, expires_at, decided_at, consumed_at, decision_note
        FROM approvals WHERE action = 'project.write'
        """
    )
    op.execute("PRAGMA legacy_alter_table=ON")
    op.execute("DROP TABLE approvals")
    op.execute("ALTER TABLE approvals_old RENAME TO approvals")
    op.execute("PRAGMA legacy_alter_table=OFF")
    op.execute("CREATE INDEX idx_approvals_status_expiry ON approvals(status, expires_at)")
    op.execute(
        "CREATE UNIQUE INDEX idx_approvals_task ON approvals(task_id) WHERE task_id IS NOT NULL"
    )
    op.execute(
        """
        CREATE TRIGGER approvals_binding_immutable BEFORE UPDATE ON approvals
        WHEN NEW.id <> OLD.id OR NEW.action <> OLD.action
          OR NEW.on_behalf_of <> OLD.on_behalf_of OR NEW.resource <> OLD.resource
          OR NEW.project_root_hash <> OLD.project_root_hash
          OR NEW.policy_decision_id <> OLD.policy_decision_id
          OR NEW.policy_version <> OLD.policy_version
          OR NEW.expected_sha256 IS NOT OLD.expected_sha256
          OR NEW.new_sha256 <> OLD.new_sha256 OR NEW.diff_text <> OLD.diff_text
          OR NEW.diff_sha256 <> OLD.diff_sha256
          OR NEW.new_content <> OLD.new_content OR NEW.summary <> OLD.summary
          OR NEW.risk_class <> OLD.risk_class OR NEW.request_digest <> OLD.request_digest
          OR NEW.requested_at <> OLD.requested_at OR NEW.expires_at <> OLD.expires_at
        BEGIN SELECT RAISE(ABORT, 'approval binding is immutable'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_task_binding_immutable
        BEFORE UPDATE OF task_id ON approvals
        WHEN NEW.task_id IS NOT OLD.task_id
        BEGIN
            SELECT RAISE(ABORT, 'approval task binding is immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_decision_note_once BEFORE UPDATE OF decision_note ON approvals
        WHEN OLD.decision_note IS NOT NULL OR NEW.status = OLD.status
        BEGIN SELECT RAISE(ABORT, 'approval decision note is immutable'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_status_transition BEFORE UPDATE OF status ON approvals
        WHEN NOT ((OLD.status = 'pending' AND NEW.status IN ('approved','rejected'))
               OR (OLD.status = 'approved' AND NEW.status = 'consumed'))
        BEGIN SELECT RAISE(ABORT, 'invalid approval status transition'); END
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
        BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END
        """
    )
