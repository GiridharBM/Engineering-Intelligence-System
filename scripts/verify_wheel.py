# SPDX-License-Identifier: Apache-2.0

"""Verify that the built wheel contains the bundled policy and schemas."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

REQUIRED = (
    "eis/_resources/policies/default.json",
    "eis/_resources/policies/t2-seccomp-probe.json",
    "eis/_resources/schemas/policy.schema.json",
    "eis/_resources/schemas/policy-decision.schema.json",
    "eis/_resources/dashboard/index.html",
    "eis/_resources/builtins/root-cause-analysis/SKILL.md",
    "eis/_resources/builtins/root-cause-analysis/eis-manifest.json",
    "eis/_resources/builtins/architecture-review/SKILL.md",
    "eis/_resources/builtins/architecture-review/eis-manifest.json",
    "eis/_resources/builtins/security-audit/SKILL.md",
    "eis/_resources/builtins/security-audit/eis-manifest.json",
    "eis/_resources/builtins/test-strategy-generation/SKILL.md",
    "eis/_resources/builtins/test-strategy-generation/eis-manifest.json",
    "eis/_resources/builtins/production-readiness-assessment/SKILL.md",
    "eis/_resources/builtins/production-readiness-assessment/eis-manifest.json",
    "eis/storage/migrations/versions/0001_provider_persistence.py",
    "eis/storage/migrations/versions/0002_audit_chain.py",
    "eis/storage/migrations/versions/0003_approvals_policy_projection.py",
    "eis/storage/migrations/versions/0004_sessions_tasks.py",
    "eis/storage/migrations/versions/0005_project_roots.py",
    "eis/storage/migrations/versions/0006_task_plans.py",
    "eis/storage/migrations/versions/0007_plan_recovery.py",
    "eis/storage/migrations/versions/0008_task_approval_link.py",
    "eis/storage/migrations/versions/0009_task_cancellation_review.py",
    "eis/storage/migrations/versions/0010_approval_execution_recovery.py",
    "eis/storage/migrations/versions/0011_project_scan_history.py",
    "eis/storage/migrations/versions/0012_project_profiles.py",
    "eis/storage/migrations/versions/0013_project_retention.py",
    "eis/storage/migrations/versions/0014_incident_knowledge.py",
    "eis/storage/migrations/versions/0015_incident_fts.py",
    "eis/storage/migrations/versions/0016_incident_scores.py",
    "eis/storage/migrations/versions/0017_reuse_assessments.py",
    "eis/storage/migrations/versions/0018_obsidian_projections.py",
    "eis/storage/migrations/versions/0019_skill_packages.py",
    "eis/storage/migrations/versions/0020_skill_activation.py",
    "eis/storage/migrations/versions/0021_skill_grants.py",
    "eis/storage/migrations/versions/0022_skill_evaluations.py",
    "eis/storage/migrations/versions/0023_skill_invocations.py",
    "eis/storage/migrations/versions/0024_skill_approval_gate.py",
    "eis/storage/migrations/versions/0025_skill_execution_runtime.py",
    "eis/storage/migrations/versions/0026_specialist_delegations.py",
    "eis/storage/migrations/versions/0027_primary_synthesis.py",
    "eis/storage/migrations/versions/0028_task_specialist_links.py",
    "eis/storage/migrations/versions/0029_specialist_review_records.py",
    "eis/storage/migrations/versions/0030_egress_ledger.py",
    "eis/storage/migrations/versions/0031_verification_runs.py",
    "eis/storage/migrations/versions/0032_semgrep_scanner.py",
    "eis/storage/migrations/versions/0033_osv_scanner.py",
    "eis/storage/migrations/versions/0034_trivy_scanner.py",
    "eis/storage/migrations/versions/0035_pytest_runner.py",
    "eis/storage/migrations/versions/0036_node_test_runner.py",
    "eis/storage/migrations/versions/0037_java_test_runner.py",
    "eis/storage/migrations/versions/0038_flutter_test_runner.py",
    "eis/storage/migrations/versions/0039_container_build_runner.py",
    "eis/storage/migrations/versions/0040_accepted_risks.py",
    "eis/storage/migrations/versions/0041_skill_evolution.py",
    "eis/storage/migrations/versions/0042_automation_jobs.py",
    "eis/core/verification.py",
    "eis/core/egress.py",
    "eis/storage/egress_ledger.py",
    "eis/core/synthesis.py",
    "eis/storage/synthesis.py",
    "eis/core/skill_activation.py",
    "eis/core/skill_runtime.py",
    "eis/core/skill_grants.py",
    "eis/core/skill_evaluation.py",
    "eis/core/skill_packages.py",
    "eis/core/builtin_skills.py",
    "eis/core/skill_invocations.py",
    "eis/storage/skills.py",
    "eis/core/reuse.py",
    "eis/core/obsidian.py",
    "eis/storage/obsidian.py",
    "eis/core/pam.py",
    "eis/core/incidents.py",
    "eis/core/ecs.py",
    "eis/core/retrieval.py",
    "eis/storage/incidents.py",
    "eis/core/project_roots.py",
    "eis/core/safe_access.py",
    "eis/core/project_tools.py",
    "eis/core/git_metadata.py",
    "eis/core/repo_detector.py",
    "eis/core/repo_manifests.py",
    "eis/core/project_scans.py",
    "eis/core/repo_walker.py",
    "eis/storage/project_scans.py",
    "eis/core/sandbox.py",
    "eis/core/runtime.py",
    "eis/core/model_envelope.py",
    "eis/core/model_plan.py",
    "eis/core/model_gateway.py",
    "eis/core/audit_chain.py",
    "eis/core/audit_anchor.py",
    "eis/core/audit_anchor_s3.py",
    "eis/core/api_auth.py",
    "eis/core/task_approval.py",
    "eis/api.py",
    "eis/cli.py",
    "eis/storage/project_roots.py",
    "eis/storage/sessions.py",
    "eis/storage/plans.py",
)


def main() -> int:
    wheels = sorted(Path("dist").glob("*.whl"))
    if len(wheels) != 1:
        print(f"expected exactly one wheel in dist/, found {len(wheels)}")
        return 1
    with zipfile.ZipFile(wheels[0]) as archive:
        names = set(archive.namelist())
    missing = [name for name in REQUIRED if name not in names]
    if missing:
        print(f"{wheels[0].name}: missing packaged resources: {missing}")
        return 1
    print(f"{wheels[0].name}: packaged resources ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
