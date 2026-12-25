# SPDX-License-Identifier: Apache-2.0

"""Command-line entry point for EIS."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import json
import os
import platform
import re
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import typer

from eis import __version__
from eis.adapters.models.base import CompletionRequest, CompletionResponse
from eis.config import (
    EXTERNAL_PROVIDERS,
    UNTRUSTED_EXECUTION_POLICY,
    ConfigurationError,
    ConsentRecord,
    DataClass,
    ModelProviderName,
    Settings,
    is_within,
    load_local_env,
    load_settings,
)
from eis.core.api_auth import load_or_create_token, rotate_token
from eis.core.approval_review import (
    ApprovalReview,
    bounded_diff,
    build_approval_review,
    require_review_ready,
)
from eis.core.approvals import ApprovalError, ApprovalRecord
from eis.core.audit_anchor import (
    AnchorUnavailable,
    AnchorVerificationError,
    AuditAnchorService,
)
from eis.core.audit_anchor_s3 import build_s3_object_lock_sink, load_s3_object_lock_config
from eis.core.audit_chain import AuditIntegrityError
from eis.core.automation import (
    AUTOMATION_VERSION,
    AutomationError,
    AutomationJob,
    AutomationOutcome,
    AutomationRun,
    AutomationStore,
    AutomationWorker,
)
from eis.core.backup import (
    BackupError,
    create_backup,
    restore_backup,
    run_restore_drill,
    verify_backup,
    write_drill_report,
)
from eis.core.builtin_skills import BuiltinSkillError, load_builtin_catalog
from eis.core.consent import ConsentGate
from eis.core.delegation import (
    DelegationError,
    DelegationRecord,
    delegation_summary,
    recover_delegation,
    run_delegation,
)
from eis.core.ecs import (
    IncidentScoreRecord,
    TargetApplicability,
    score_incident,
)
from eis.core.egress import EgressAuthorizer
from eis.core.evidence import LocalEvidenceResolver, local_evidence_factory
from eis.core.execution import ExecutionDenied, ExecutionGateway
from eis.core.git_metadata import GitMetadataError, read_git_metadata
from eis.core.incidents import (
    IncidentError,
    IncidentRecord,
    create_incident,
    record_incident_verification,
    search_incident_knowledge,
)
from eis.core.integrity import (
    IntegrityError,
    check_integrity,
    integrity_summary,
    require_integrity,
)
from eis.core.model_gateway import ModelGateway
from eis.core.obsidian import (
    ExportResult,
    ObsidianError,
    archive_projection,
    export_projections,
    vault_fingerprint,
)
from eis.core.pam import HttpPAMAdapter, PamAdapter, PamConfig, PamConfigError, pam_status
from eis.core.policy_service import PolicyService
from eis.core.project_roots import ProjectRootError, root_status
from eis.core.project_scans import (
    PROFILE_VERSION,
    ProjectScanError,
    ScanProfile,
    create_project_incremental_scan_snapshot,
    create_project_scan_snapshot,
    derive_project_profile,
)
from eis.core.project_tools import ReadOnlyProjectTools, ToolRequestError, parse_tool_call
from eis.core.redaction import redact_text
from eis.core.repo_detector import DETECTOR_VERSION, detect_project
from eis.core.repo_manifests import PARSER_VERSION, parse_project_manifests
from eis.core.repo_walker import WalkConfig, WalkError
from eis.core.retrieval import RetrievalTarget, derive_target_from_profile, retrieve_incidents
from eis.core.reuse import (
    ReuseAssessmentRecord,
    SideContext,
    assess_reuse,
    resolve_side,
    side_from_explicit,
)
from eis.core.runtime import (
    PlanRecord,
    PlanStepRecord,
    RuntimeStateError,
    SessionTaskRuntime,
    TaskRecord,
)
from eis.core.skill_activation import (
    SkillActivationError,
    activate_executable_skill_approval,
    approve_skill_activation_approval,
    request_executable_activation_approval,
    revoke_executable_activation_approval,
)
from eis.core.skill_evaluation import (
    EvaluationRecord,
    SkillEvaluationError,
    build_t2_evaluation_backend,
    evaluate_skill,
    load_t2_evaluation_config,
)
from eis.core.skill_evolution import (
    EVOLUTION_VERSION,
    EvolutionError,
    ExecutionObservation,
    PackageSnapshot,
    SqliteEvolutionStore,
    assess_watchdog,
    classify_change,
    decide_evolution,
    execute_rollback,
    mutation_check,
    static_suite_passes,
)
from eis.core.skill_grants import (
    GrantRecord,
    effective_capabilities,
    grant_skill_capabilities,
    revoke_skill_grant,
)
from eis.core.skill_invocations import SkillInvocationRecord
from eis.core.skill_packages import (
    ActiveVersionRecord,
    SkillPackageError,
    SkillPackageRecord,
    activate_skill,
    deactivate_skill,
    quarantine_and_validate,
    resolve_package_record,
    revoke_skill,
)
from eis.core.skill_runtime import (
    SkillExecutionRecord,
    SkillRuntimeError,
    invoke_executable_skill,
)
from eis.core.specialist_review import SpecialistReviewConfig
from eis.core.specialists import (
    DelegationConstraints,
    SpecialistError,
    get_role,
    list_roles,
)
from eis.core.synthesis import (
    SynthesisError,
    SynthesisRecord,
    recover_synthesis,
    synthesis_summary,
    synthesize_delegations,
)
from eis.core.task_approval import RegisteredProjectWriteProposer
from eis.core.timeline import TimelineEntry, TimelineError, build_timeline
from eis.core.verification import (
    VerificationError,
    VerificationRunRecord,
    VerifiedDatabase,
    VerifiedScanner,
    verify_scanner_binary,
)
from eis.core.verification_reports import (
    READINESS_ITEMS,
    AcceptedRiskStore,
    ReportError,
    VerificationReport,
    build_report,
    export_preview,
)
from eis.core.verification_runtime import (
    ContainerBuildConfig,
    GatewayProfileRunner,
    GitleaksConfig,
    JavaTestConfig,
    NodeTestConfig,
    PytestConfig,
    PytestVerifier,
    ScannerVerifier,
    container_build_profile,
    flutter_test_profile,
    java_test_profile,
    node_test_profile,
    osv_normalizer,
    pytest_profile,
    semgrep_normalizer,
    staged_gitleaks_runner_factory,
    staged_osv_runner_factory,
    staged_semgrep_runner_factory,
    staged_trivy_runner_factory,
    trivy_normalizer,
)
from eis.policy import (
    PolicyEngine,
    PolicyError,
    PolicyRequest,
    load_default_policy,
    load_policy,
)
from eis.privacy import find_violations
from eis.storage.approvals import ApprovalStore
from eis.storage.audit_chain import AuditChainStore
from eis.storage.consents import ConsentStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.delegations import SqliteDelegationStore
from eis.storage.egress_ledger import SqliteEgressLedger
from eis.storage.gateway import build_sqlite_gateway
from eis.storage.incidents import IncidentStore
from eis.storage.obsidian import ObsidianProjectionStore
from eis.storage.plans import PlanStore
from eis.storage.policy_decision_store import PolicyDecisionStore
from eis.storage.policy_decisions import SqlitePolicyDecisionSink
from eis.storage.project_roots import ProjectRootStore
from eis.storage.project_scans import ProjectScanStore
from eis.storage.review_records import SqliteReviewRecordStore
from eis.storage.sessions import SessionTaskStore
from eis.storage.skills import SkillPackageStore
from eis.storage.synthesis import SqliteSynthesisStore
from eis.storage.task_links import SqliteTaskLinkStore
from eis.storage.verification import SqliteVerificationStore

app = typer.Typer(no_args_is_help=True, help="Local-first engineering intelligence.")
consent_app = typer.Typer(no_args_is_help=True, help="Manage durable provider consent.")
audit_app = typer.Typer(no_args_is_help=True, help="Inspect the tamper-evident audit chain.")
anchor_app = typer.Typer(
    no_args_is_help=True, help="Inspect, create and verify external audit checkpoints."
)
approval_app = typer.Typer(
    no_args_is_help=True, help="Review and manage delegated write approvals."
)
session_app = typer.Typer(no_args_is_help=True, help="Create and manage durable sessions.")
task_app = typer.Typer(no_args_is_help=True, help="Submit and inspect durable tasks.")
project_app = typer.Typer(
    no_args_is_help=True,
    help="Register, inspect and scan explicit local project roots.",
)
profile_app = typer.Typer(no_args_is_help=True, help="Derive and inspect durable project profiles.")
project_app.add_typer(profile_app, name="profile")
retention_app = typer.Typer(
    no_args_is_help=True, help="Preview or explicitly purge eligible scan history."
)
project_app.add_typer(retention_app, name="retention")
knowledge_app = typer.Typer(
    no_args_is_help=True, help="Capture and verify local incident knowledge."
)
incident_app = typer.Typer(no_args_is_help=True, help="Manage incident records (summary-first).")
knowledge_app.add_typer(incident_app, name="incident")
pam_app = typer.Typer(no_args_is_help=True, help="Inspect optional PAM adapter status.")
knowledge_app.add_typer(pam_app, name="pam")
app.add_typer(knowledge_app, name="knowledge")
obsidian_app = typer.Typer(
    no_args_is_help=True, help="One-way local Obsidian projection (SQLite authoritative)."
)
app.add_typer(obsidian_app, name="obsidian")
skill_app = typer.Typer(
    no_args_is_help=True, help="Validate and quarantine skill packages (never executes)."
)
app.add_typer(skill_app, name="skill")
plan_app = typer.Typer(no_args_is_help=True, help="Run and inspect bounded task plans.")
app.add_typer(consent_app, name="consent")
app.add_typer(audit_app, name="audit")
app.add_typer(anchor_app, name="anchor")
app.add_typer(approval_app, name="approval")
app.add_typer(session_app, name="session")
app.add_typer(task_app, name="task")
app.add_typer(project_app, name="project")
app.add_typer(plan_app, name="plan")
role_app = typer.Typer(
    no_args_is_help=True, help="Inspect specialist role definitions (never executes)."
)
app.add_typer(role_app, name="role")
integrity_app = typer.Typer(
    no_args_is_help=True, help="Bounded local database and audit-chain integrity checks."
)
app.add_typer(integrity_app, name="integrity")
egress_app = typer.Typer(
    no_args_is_help=True, help="Network egress default-deny status and ledger inspection."
)
app.add_typer(egress_app, name="egress")
backup_app = typer.Typer(
    no_args_is_help=True, help="Create, verify and restore local database backups."
)
app.add_typer(backup_app, name="backup")
delegation_app = typer.Typer(
    no_args_is_help=True, help="Run and inspect bounded specialist delegations."
)
app.add_typer(delegation_app, name="delegation")
synthesis_app = typer.Typer(
    no_args_is_help=True, help="Synthesize validated specialist results (never delegates)."
)
app.add_typer(synthesis_app, name="synthesis")


def _load_settings() -> Settings:
    try:
        return load_settings()
    except ConfigurationError as exc:
        typer.echo(f"configuration_error: {exc}", err=True)
        raise typer.Exit(1) from exc


@app.command()
def version() -> None:
    """Print the installed EIS version."""
    typer.echo(f"eis {__version__}")


@app.command()
def doctor() -> None:
    """Print resolved settings and fail if runtime data is inside the repository."""
    settings = _load_settings()
    policy = load_default_policy()
    runtime_outside_repository = not is_within(settings.data_dir, Path.cwd())

    typer.echo(f"python={platform.python_version()}")
    typer.echo(f"data_dir={settings.data_dir}")
    typer.echo(f"config_dir={settings.config_dir}")
    typer.echo(f"runtime_outside_repository={str(runtime_outside_repository).lower()}")
    typer.echo(f"project_roots={len(settings.project_roots)}")
    typer.echo(f"model_provider={settings.model_provider or 'none'}")
    typer.echo(f"model_configured={str(settings.model_configured).lower()}")
    typer.echo(f"allow_cloud={str(settings.allow_cloud).lower()}")
    if settings.provider_config is not None:
        typer.echo(f"model={settings.provider_config.model}")
        typer.echo(f"model_base_url={settings.provider_config.base_url}")
    typer.echo(
        "env_consent="
        + (
            ",".join(sorted(settings.consent.data_classes))
            if settings.consent is not None
            else "none"
        )
    )
    typer.echo(f"policy_default={policy.default}")
    typer.echo(f"policy_version={policy.version}")
    typer.echo(f"session_retention_days={settings.session_retention_days}")
    typer.echo(f"audit_retention_days={settings.audit_retention_days}")
    typer.echo(f"engineering_retention={settings.engineering_retention}")
    typer.echo(f"untrusted_execution={UNTRUSTED_EXECUTION_POLICY}")
    typer.echo(f"platform={os.name}")
    typer.echo(f"t1_windows_not_a_security_boundary={str(os.name == 'nt').lower()}")
    if os.name == "nt":
        typer.echo(
            "warning: T1 is not a security boundary on Windows; untrusted content "
            "requires T2, which is unavailable on this host"
        )

    if not runtime_outside_repository:
        typer.echo("error: runtime data directory is inside the repository", err=True)
        raise typer.Exit(1)


def _automation_store() -> AutomationStore:
    return AutomationStore(default_database(load_settings(require_provider=False)))


def _automation_executor(job: AutomationJob, run: AutomationRun) -> AutomationOutcome:
    """Read-only local evidence check; never launches scanners or writes project files."""

    runs = SqliteVerificationStore(
        default_database(load_settings(require_provider=False))
    ).list_runs(project_id=job.project_id, limit=50)
    completed = [
        r
        for r in runs
        if r.status == "completed"
        and r.scanner_id in {"gitleaks", "semgrep", "osv-scanner", "trivy"}
    ]
    evidence = hashlib.sha256(
        json.dumps(
            [(r.run_id, r.scanner_id, r.output_sha256) for r in completed], sort_keys=True
        ).encode("utf-8")
    ).hexdigest()
    if job.action == "report":
        return AutomationOutcome("completed", "local_report_check", evidence)
    return AutomationOutcome(
        "completed" if completed else "failed",
        "verification_evidence_present" if completed else "no_completed_verification",
        evidence,
    )


@app.command("completion")
def completion(
    shell: str = typer.Argument(...),
) -> None:
    """Print a deterministic shell completion script for bash, zsh, fish or powershell."""
    from typer._click.shell_completion import get_completion_class
    from typer.main import get_command

    if shell not in {"bash", "zsh", "fish", "powershell"}:
        typer.echo("completion_error: unsupported_shell", err=True)
        raise typer.Exit(1)
    cls = get_completion_class(shell)
    if cls is None:
        typer.echo("completion_error: unsupported_shell", err=True)
        raise typer.Exit(1)
    typer.echo(
        cls(
            cli=get_command(app),
            ctx_args={},
            prog_name="eis",
            complete_var="_EIS_COMPLETE",
        ).source()
    )


@app.command("integration-manifest")
def integration_manifest() -> None:
    """Print a metadata-only loopback API manifest for IDE/OpenCode integrations."""
    from eis.api import create_app

    spec = create_app().openapi()
    paths = sorted(str(path) for path in spec.get("paths", {}))
    typer.echo(
        json.dumps(
            {
                "name": "eis-loopback-integration",
                "version": __version__,
                "base_url": "http://127.0.0.1:8765",
                "auth": {"type": "bearer", "header": "Authorization", "token_cli": "eis api-token"},
                "cors": "disabled",
                "trusted_hosts": ["127.0.0.1", "localhost", "[::1]"],
                "openapi_path": "/api/v1/openapi.json",
                "paths": paths,
                "dashboard_path": "/dashboard",
                "cli_only": ["project.register", "knowledge.read", "verify.trigger"],
            },
            sort_keys=True,
        )
    )


@app.command("benchmark")
def benchmark(
    action: str = typer.Argument(...),
    out: Path | None = typer.Option(None, "--out"),  # noqa: B008
) -> None:
    """Run or display the deterministic synthetic benchmark (metadata only)."""
    import json
    from typing import cast

    from eis.core.benchmark import BenchmarkError, record_benchmark, run_benchmark

    root = Path(__file__).resolve().parents[2] / "benchmarks"
    try:
        if action == "run":
            result = run_benchmark(root)
            seq = record_benchmark(default_database(load_settings(require_provider=False)), result)
            text = json.dumps(result, sort_keys=True) + "\n"
            if out is not None:
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(text, encoding="utf-8", newline="")
            typer.echo(
                f"benchmark=ok dataset_digest={result['dataset_digest']} "
                f"result_hash={result['result_hash']} cases={result['cases']} "
                f"headline_variant={cast(dict[str, object], result['headline'])['variant']} "
                f"headline_f1={cast(dict[str, object], result['headline'])['f1']} audit_seq={seq}"
            )
        elif action == "report" and out is not None:
            result = json.loads(out.read_text(encoding="utf-8"))
            typer.echo(
                f"dataset_digest={result['dataset_digest']} result_hash={result['result_hash']} "
                f"headline_variant={cast(dict[str, object], result['headline'])['variant']} "
                f"headline_f1={cast(dict[str, object], result['headline'])['f1']} "
                f"wilson_low={cast(dict[str, object], result['headline'])['wilson_low']}"
            )
        else:
            typer.echo("benchmark_error: invalid_action", err=True)
            raise typer.Exit(1)
    except (BenchmarkError, AuditIntegrityError, OSError, ValueError) as exc:
        typer.echo(f"benchmark_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None


@app.command("release-check")
def release_check(
    strict: bool = typer.Option(False, "--strict"),
) -> None:
    """Verify locally checkable M11 release readiness (metadata only, no network)."""
    import json
    import subprocess
    import sys
    import tomllib

    from eis.privacy import find_violations

    root = Path(__file__).resolve().parents[2]
    required = (
        "README.md",
        "CHANGELOG.md",
        "LICENSE",
        "NOTICE",
        "uv.lock",
        "web/package-lock.json",
        "docs/INSTALL.md",
        "docs/CONTRIBUTING.md",
        "docs/SECURITY.md",
        "docs/RELEASE_CHECKLIST.md",
        "docs/EIS_INTEGRATION_GUIDE.md",
        "docs/SBOM.json",
        "docs/M7_ACCEPTANCE_MATRIX.md",
        "docs/M8_ACCEPTANCE_MATRIX.md",
        "docs/M9_ACCEPTANCE_MATRIX.md",
        "docs/M10_ACCEPTANCE_MATRIX.md",
        "scripts/generate_sbom.py",
        "scripts/verify_wheel.py",
        "src/eis/_resources/dashboard/index.html",
        ".github/CODEOWNERS",
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "samples/synthetic-python/pyproject.toml",
        "samples/synthetic-node/package.json",
    )
    failures: list[str] = []
    for rel in required:
        if not (root / rel).is_file():
            failures.append(f"missing:{rel}")
    tracked = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=False, cwd=root
    )
    if any(line.strip() == ".env" for line in tracked.stdout.splitlines()):
        failures.append("dotenv_tracked")
    sbom_path = root / "docs" / "SBOM.json"
    if sbom_path.is_file():
        try:
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            check = subprocess.run(
                [sys.executable, str(root / "scripts" / "generate_sbom.py"), "--check"],
                capture_output=True,
                text=True,
                check=False,
                cwd=root,
            )
            if check.returncode != 0:
                failures.append("stale_sbom")
            else:
                typer.echo(f"sbom_digest={sbom.get('digest')}")
        except (ValueError, OSError):
            failures.append("invalid_sbom")
    try:
        tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
        json.loads((root / "web" / "package-lock.json").read_text(encoding="utf-8"))
    except (ValueError, OSError, tomllib.TOMLDecodeError):
        failures.append("invalid_lockfiles")
    violations = find_violations(root / "samples", use_git=False)
    if violations:
        failures.append("sample_privacy_violations")
    typer.echo(
        f"release_check={'pass' if not failures else 'fail'} "
        f"failures={','.join(failures) or 'none'}"
    )
    if failures and strict:
        raise typer.Exit(1)


@app.command("worker")
def worker(
    continuous: bool = typer.Option(False, "--continuous", help="Unsupported continuous mode."),
    worker_id: str = typer.Option("worker-local", min=1, max=64),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Run one bounded local automation pass (default-deny without --policy-file)."""
    if continuous:
        typer.echo("worker_error: continuous_mode_unsupported", err=True)
        raise typer.Exit(1)
    store = _automation_store()
    automation = AutomationWorker(
        store,
        worker_id=worker_id,
        policy=_skill_policy(policy_file)[0],
        executor=_automation_executor,
    )
    try:
        counts = automation.run_once()
    except (AutomationError, AuditIntegrityError) as exc:
        typer.echo(f"worker_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"automation_version={AUTOMATION_VERSION} worker_id={worker_id} "
        f"scheduled={counts['scheduled']} event_runs={counts['event_runs']} "
        f"retried={counts['retried']} "
        f"paused={counts['paused']} dead_letter={counts['dead_letter']}"
    )


@app.command("job")
def job(
    action: str = typer.Argument(...),
    name: str | None = typer.Argument(None),
    project: str | None = typer.Option(None, "--project"),
    job_action: str | None = typer.Option(None, "--action"),
    interval: int | None = typer.Option(None, "--interval", min=1, max=1440),
    cron: str | None = typer.Option(None, "--cron"),
    max_attempts: int = typer.Option(3, min=1, max=5),
    event_key: str | None = typer.Option(None, "--event"),
    template_name: str | None = typer.Option(None, "--template"),
) -> None:
    """Define, inspect and control durable automation jobs."""
    store = _automation_store()
    try:
        if action == "define":
            if not name or not project or not job_action or (interval is None) == (cron is None):
                typer.echo("job_error: invalid_definition", err=True)
                raise typer.Exit(1)
            kind, expr = (
                ("interval", str(interval)) if interval is not None else ("cron", cron or "")
            )
            record = store.define_job(
                name, project, job_action, kind, expr, max_attempts=max_attempts
            )
            typer.echo(
                f"job_id={record.job_id} name={record.name} project={record.project_id} "
                f"action={record.action} schedule={record.schedule_kind}:{record.schedule_expr} "
                f"max_attempts={record.max_attempts}"
            )
        elif action == "list":
            for record in store.active_jobs():
                typer.echo(
                    f"job_id={record.job_id} name={record.name} project={record.project_id} "
                    f"action={record.action} schedule={record.schedule_kind}:{record.schedule_expr}"
                )
            typer.echo(f"jobs={len(store.active_jobs())}")
        elif action in {"pause", "resume"}:
            if not name:
                typer.echo("job_error: invalid_name", err=True)
                raise typer.Exit(1)
            state_id = store.set_enabled(name, action == "resume")
            state = "enabled" if action == "resume" else "disabled"
            typer.echo(f"state_id={state_id} name={name} state={state}")
        elif action == "runs":
            for run in store.list_runs(name=name):
                typer.echo(
                    f"run_id={run.run_id} job_id={run.job_id} status={run.status} "
                    f"attempt={run.attempt}/{run.max_attempts} reason={run.reason_code or 'none'} "
                    f"evidence={run.evidence_hash or 'none'}"
                )
            typer.echo(f"runs={len(store.list_runs(name=name))}")
        elif action == "notifications":
            for note in store.notifications():
                typer.echo(
                    f"notif_id={note['notif_id']} run_id={note['run_id']} "
                    f"kind={note['kind']} audit_seq={note['audit_seq']}"
                )
        elif action == "templates":
            from eis.core.automation import AUTOMATION_TEMPLATES

            for tname, spec in AUTOMATION_TEMPLATES.items():
                typer.echo(f"template={tname} spec={json.dumps(spec, sort_keys=True)}")
        elif action == "apply":
            from eis.core.automation import AUTOMATION_TEMPLATES

            tpl = template_name or name
            if not tpl or not project or tpl not in AUTOMATION_TEMPLATES:
                typer.echo("job_error: unknown_template", err=True)
                raise typer.Exit(1)
            spec = AUTOMATION_TEMPLATES[tpl]
            record = store.define_job(
                name or tpl,
                project,
                str(spec["action"]),
                str(spec["schedule_kind"]),
                str(spec["schedule_expr"]),
                max_attempts=max_attempts,
            )
            typer.echo(
                f"job_id={record.job_id} name={record.name} project={record.project_id} "
                f"action={record.action} schedule={record.schedule_kind}:{record.schedule_expr}"
            )
        elif action == "trigger":
            if not name or not event_key:
                typer.echo("job_error: invalid_event", err=True)
                raise typer.Exit(1)
            run = store.trigger_event(name, event_key)
            typer.echo(f"run_id={run.run_id} job_id={run.job_id} status={run.status}")
        elif action == "resume-run":
            if not name:
                typer.echo("job_error: invalid_run", err=True)
                raise typer.Exit(1)
            run = store.resume_paused(name)
            typer.echo(f"run_id={run.run_id} status={run.status} reason={run.reason_code}")
        else:
            typer.echo("job_error: unsupported_action", err=True)
            raise typer.Exit(1)
    except (AutomationError, AuditIntegrityError) as exc:
        typer.echo(f"job_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None


@app.command("provider-check")
def provider_check() -> None:
    """Validate provider configuration without making a network request."""
    settings = _load_settings()
    if settings.provider_config is None:
        typer.echo(f"provider={settings.model_provider or 'none'} configured=false")
        return
    config = settings.provider_config
    consent = (
        ",".join(sorted(settings.consent.data_classes)) if settings.consent is not None else "none"
    )
    typer.echo(
        f"provider={config.provider} configured=true "
        f"model={config.model} "
        f"base_url={config.base_url} "
        f"api_key=set env_consent={consent}"
    )


@consent_app.command("grant")
def consent_grant(
    provider: str = typer.Option(..., help="External provider name."),
    classes: str = typer.Option(..., help="Comma-separated C0, C1 or C2."),
    purpose: str = typer.Option("model completion", help="Purpose label."),
    expires_days: int | None = typer.Option(
        None, help="Optional expiry in days; omit for no expiry."
    ),
) -> None:
    """Persist explicit provider consent; never prints or stores a key."""
    if provider not in EXTERNAL_PROVIDERS and provider != "pam":
        typer.echo(f"error: unsupported provider: {provider}", err=True)
        raise typer.Exit(1)
    selected = {item.strip().upper() for item in classes.split(",") if item.strip()}
    if not selected or not selected <= {"C0", "C1", "C2"}:
        typer.echo("error: classes must contain only C0, C1 or C2", err=True)
        raise typer.Exit(1)
    if expires_days is not None and expires_days <= 0:
        typer.echo("error: expires-days must be positive", err=True)
        raise typer.Exit(1)
    now_ms = int(datetime.now(UTC).timestamp() * 1000)
    record = ConsentRecord(
        consent_id=f"cns_{uuid.uuid4().hex[:16]}",
        provider=cast(ModelProviderName, provider),
        data_classes=frozenset(cast(DataClass, item) for item in selected),
        purpose=purpose,
        expires_at_ms=(now_ms + expires_days * 86_400_000 if expires_days is not None else None),
    )
    _consent_store().grant(record, actor="cli")
    typer.echo(
        f"consent_id={record.consent_id} provider={record.provider} "
        f"classes={','.join(sorted(record.data_classes))} "
        f"expires_at_ms={record.expires_at_ms}"
    )


@consent_app.command("revoke")
def consent_revoke(consent_id: str = typer.Argument(...)) -> None:
    """Revoke a consent; the next model call must re-check and deny."""
    if not _consent_store().revoke(consent_id, actor="cli"):
        typer.echo(f"error: active consent not found: {consent_id}", err=True)
        raise typer.Exit(1)
    typer.echo(f"revoked={consent_id}")


@consent_app.command("list")
def consent_list() -> None:
    """List stored consent records without secrets."""
    for record in _consent_store().list_all():
        expires = (
            datetime.fromtimestamp(record.expires_at_ms / 1000, UTC).isoformat()
            if record.expires_at_ms is not None
            else "none"
        )
        revoked = (
            datetime.fromtimestamp(record.revoked_at_ms / 1000, UTC).isoformat()
            if record.revoked_at_ms is not None
            else "no"
        )
        typer.echo(
            f"{record.consent_id} provider={record.provider} "
            f"classes={','.join(sorted(record.data_classes))} "
            f"purpose={record.purpose!r} expires={expires} revoked={revoked}"
        )


@audit_app.command("verify")
def audit_verify() -> None:
    """Verify sequence, hashes and previous-hash links; print no payloads."""
    status = AuditChainStore(default_database(load_settings(require_provider=False))).status()
    if not status.ok:
        typer.echo(
            f"audit_chain=failed events={status.event_count} "
            f"failed_seq={status.failed_seq} reason={status.failure}",
            err=True,
        )
        raise typer.Exit(1)
    typer.echo(f"audit_chain=ok events={status.event_count}")


@anchor_app.command("status")
def anchor_status() -> None:
    """Show non-secret anchor settings and fail closed unless preflight passes."""
    try:
        config = load_s3_object_lock_config()
    except ConfigurationError as exc:
        typer.echo(f"anchor_backend=s3 configured=false error={exc}", err=True)
        raise typer.Exit(1) from exc
    if config is None:
        typer.echo("anchor_backend=none configured=false")
        raise typer.Exit(1)
    typer.echo("anchor_backend=s3 configured=true")
    typer.echo(f"bucket={config.bucket}")
    typer.echo(f"account_id={config.account_id}")
    typer.echo(f"region={config.region}")
    typer.echo(f"retention_mode={config.retention_mode}")
    typer.echo(f"retention_days={config.retention_days}")
    typer.echo(f"key_prefix={config.key_prefix}")
    typer.echo("compliance_mode=" + ("true" if config.retention_mode == "COMPLIANCE" else "false"))
    try:
        build_s3_object_lock_sink(config).preflight()
    except AnchorUnavailable as exc:
        typer.echo(f"preflight=failed reason={exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo("preflight=ok")


def _anchor_service() -> AuditAnchorService:
    config = load_s3_object_lock_config()
    if config is None:
        raise AnchorUnavailable("anchor_backend_unavailable")
    settings = load_settings(require_provider=False)
    try:
        events = AuditChainStore(default_database(settings))
    except Exception:
        raise AnchorUnavailable("anchor_store_unavailable") from None
    return AuditAnchorService(events=events, sink=build_s3_object_lock_sink(config))


def _anchor_failure(operation: str, exc: Exception) -> None:
    if isinstance(exc, AuditIntegrityError):
        typer.echo(f"{operation}=failed reason=audit_integrity failure={exc}", err=True)
    elif isinstance(exc, (AnchorUnavailable, AnchorVerificationError)):
        typer.echo(f"{operation}=failed reason={exc}", err=True)
    else:
        typer.echo(f"{operation}=failed reason=configuration_error detail={exc}", err=True)


@anchor_app.command("create")
def anchor_create() -> None:
    """Create and retain one content-free checkpoint; operator-triggered only."""
    try:
        submission = _anchor_service().create(actor="cli")
    except (
        AnchorUnavailable,
        AnchorVerificationError,
        AuditIntegrityError,
        ConfigurationError,
    ) as exc:
        _anchor_failure("anchor_create", exc)
        raise typer.Exit(1) from exc
    anchor, receipt = submission.anchor, submission.receipt
    typer.echo("anchor_create=ok")
    typer.echo(f"anchor_id={anchor.anchor_id}")
    typer.echo(f"up_to_seq={anchor.up_to_seq}")
    typer.echo(f"anchor_hash={anchor.anchor_hash}")
    typer.echo(f"created_at_ms={anchor.created_at_ms}")
    typer.echo(f"external_ref={receipt.external_ref}")
    typer.echo(f"external_version={receipt.external_version}")
    typer.echo(f"received_at_ms={receipt.received_at_ms}")
    typer.echo(f"receipt_hash={receipt.receipt_hash}")


@anchor_app.command("verify")
def anchor_verify(anchor_id: str = typer.Argument(..., help="Recorded anchor ID.")) -> None:
    """Verify a recorded checkpoint against the local chain and external object."""
    try:
        submission = _anchor_service().verify_recorded(anchor_id)
    except (
        AnchorUnavailable,
        AnchorVerificationError,
        AuditIntegrityError,
        ConfigurationError,
    ) as exc:
        _anchor_failure("anchor_verify", exc)
        raise typer.Exit(1) from exc
    anchor, receipt = submission.anchor, submission.receipt
    typer.echo("anchor_verify=ok")
    typer.echo(f"anchor_id={anchor.anchor_id}")
    typer.echo(f"up_to_seq={anchor.up_to_seq}")
    typer.echo(f"anchor_hash={anchor.anchor_hash}")
    typer.echo(f"external_ref={receipt.external_ref}")
    typer.echo(f"external_version={receipt.external_version}")
    typer.echo(f"receipt_hash={receipt.receipt_hash}")


def _consent_store() -> ConsentStore:
    settings = load_settings(require_provider=False)
    return ConsentStore(default_database(settings))


def _execution_gateway(
    root: Path, project_id: str, policy_file: Path | None = None
) -> ExecutionGateway:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    selected_policy = load_policy(policy_file) if policy_file is not None else load_default_policy()
    policy = PolicyService(PolicyEngine(selected_policy), SqlitePolicyDecisionSink(database))
    return ExecutionGateway(
        project_roots={project_id: root},
        trusted_projects=frozenset(),
        backup_dir=settings.data_dir / "backups",
        policy=policy,
        approvals=ApprovalStore(database),
        integrity=AuditChainStore(database),
    )


def _session_store() -> SessionTaskStore:
    settings = load_settings(require_provider=False)
    return SessionTaskStore(default_database(settings))


def _plan_store() -> PlanStore:
    settings = load_settings(require_provider=False)
    return PlanStore(default_database(settings))


def _session_runtime(
    policy_file: Path | None = None, *, fake_provider: bool = False
) -> SessionTaskRuntime:
    settings = load_settings(require_provider=not fake_provider)
    database = default_database(settings)
    selected_policy = load_policy(policy_file) if policy_file is not None else load_default_policy()
    policy = PolicyService(PolicyEngine(selected_policy), SqlitePolicyDecisionSink(database))
    roots = _project_root_store(settings)
    integrity = AuditChainStore(database)
    approvals = ApprovalStore(database)
    tools = ReadOnlyProjectTools(
        project_roots=roots,
        policy=policy,
        audit=integrity,
    )
    gateway = (
        _FakePlanGateway()
        if fake_provider
        else build_sqlite_gateway(settings, policy=policy)
        if settings.provider_config is not None
        else None
    )
    return SessionTaskRuntime(
        SessionTaskStore(database),
        policy,
        gateway,  # type: ignore[arg-type]
        project_tools=tools,
        plans=PlanStore(database),
        write_proposals=RegisteredProjectWriteProposer(
            roots=roots,
            policy=policy,
            approvals=approvals,
            integrity=integrity,
            backup_dir=settings.data_dir / "backups",
        ),
        specialist_review=SpecialistReviewConfig(
            delegations=SqliteDelegationStore(database),
            syntheses=SqliteSynthesisStore(database),
            links=SqliteTaskLinkStore(database),
            reviews=SqliteReviewRecordStore(database),
            evidence_for_task=local_evidence_factory(database),
        ),
    )


class _FakePlanGateway:
    """Deterministic local plan response for CLI/runtime smoke tests only."""

    async def complete(
        self, request: CompletionRequest, data_class: str = "C1"
    ) -> CompletionResponse:
        del request, data_class
        return CompletionResponse(
            text=(
                '{"kind":"plan","steps":[{"id":"review","tool":"human_review",'
                '"arguments":{},"depends_on":[]}]}'
            ),
            provider="fake",
            model="deterministic-fake",
            finish_reason="stop",
        )


def _project_root_store(settings: Settings) -> ProjectRootStore:
    return ProjectRootStore(
        default_database(settings),
        reserved_paths=(settings.data_dir, settings.config_dir),
    )


def _tool_runtime(
    session_id: str,
    policy_file: Path | None = None,
) -> SessionTaskRuntime:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    sessions = SessionTaskStore(database)
    session = sessions.get_session(session_id)
    if session is None or session.project_id is None:
        raise RuntimeStateError("session must exist and be bound to a project")
    roots = _project_root_store(settings)
    if roots.get(session.project_id) is None:
        raise RuntimeStateError("session project root is not registered")
    selected_policy = load_policy(policy_file) if policy_file is not None else load_default_policy()
    policy = PolicyService(PolicyEngine(selected_policy), SqlitePolicyDecisionSink(database))
    tools = ReadOnlyProjectTools(
        project_roots=roots,
        policy=policy,
        audit=AuditChainStore(database),
    )
    return SessionTaskRuntime(
        sessions,
        policy,
        None,
        project_tools=tools,
    )


def _path_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _task_summary(task: TaskRecord) -> str:
    return (
        f"task_id={task.task_id} state={task.state} "
        f"stop_reason={task.stop_reason or 'none'} "
        f"request_hash={task.request_hash or 'none'} "
        f"response_hash={task.response_hash or 'none'} "
        f"finish_reason={task.finish_reason or 'none'} "
        f"completions={task.usage.get('completions', 0)} "
        f"tool_calls={task.usage.get('tool_calls', 0)}"
    )


def _invocation_summary(record: SkillInvocationRecord) -> str:
    return (
        f"invocation_id={record.invocation_id} task_id={record.task_id} "
        f"session_id={record.session_id} skill_id={record.skill_id} "
        f"skill_name={record.skill_name} version={record.version} "
        f"package_hash={record.package_hash} status={record.status} "
        f"reason_code={record.reason_code or 'none'} "
        f"effective_capability_hash={record.effective_capability_hash} "
        f"input_sha256={record.input_sha256} input_bytes={record.input_bytes} "
        f"output_sha256={record.output_sha256 or 'none'} "
        f"output_bytes={record.output_bytes} "
        f"started_at_ms={record.started_at_ms} "
        f"ended_at_ms={record.ended_at_ms if record.ended_at_ms is not None else 'none'}"
    )


def _plan_summary(plan: PlanRecord, steps: Sequence[PlanStepRecord]) -> str:
    completed = sum(1 for step in steps if step.status == "completed")
    return (
        f"plan_id={plan.plan_id} task_id={plan.task_id} state={plan.state} "
        f"project={plan.project_id or 'none'} policy_version={plan.policy_version} "
        f"policy_hash={plan.policy_hash} plan_hash={plan.plan_hash} "
        f"stop_reason={plan.stop_reason or 'none'} steps={len(steps)} "
        f"completed={completed} created_at_ms={plan.created_at_ms}"
    )


def _timeline_line(entry: TimelineEntry) -> str:
    stamp = datetime.fromtimestamp(entry.at_ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    parts = [f"at={stamp}", f"kind={entry.kind}", f"status={entry.status}"]
    if entry.role is not None:
        parts.append(f"role={entry.role}")
    if entry.reason_code is not None:
        parts.append(f"reason={entry.reason_code}")
    if entry.delegation_id is not None:
        parts.append(f"delegation_id={entry.delegation_id}")
    if entry.synthesis_id is not None:
        parts.append(f"synthesis_id={entry.synthesis_id}")
    parts.append(f"linked={str(entry.linked).lower()}")
    parts.append(f"evidence={len(entry.evidence_refs)}")
    if entry.unauthorized_evidence:
        parts.append(f"unauthorized_evidence={entry.unauthorized_evidence}")
    if entry.aggregate_status is not None:
        parts.append(f"aggregate={entry.aggregate_status}")
    if entry.result_available is not None:
        parts.append(f"result_available={str(entry.result_available).lower()}")
    return " ".join(parts)


def _proposal_preview(text: str) -> str:
    cleaned = "".join(
        character if character.isprintable() or character in {"\n", "\t"} else "\ufffd"
        for character in text
    )
    return cleaned[:4000]


@session_app.command("create")
def session_create(
    title: str = typer.Option("Untitled", help="Short non-sensitive session label."),
    project: str | None = typer.Option(None, help="Validated project identifier."),
) -> None:
    """Create a durable active session."""
    try:
        record = _session_store().create_session(title=title, project_id=project, actor="user")
    except (RuntimeStateError, PolicyError, AuditIntegrityError) as exc:
        typer.echo(f"session_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"session_id={record.session_id} status={record.status} "
        f"project={record.project_id or 'none'}"
    )


@session_app.command("list")
def session_list(limit: int = typer.Option(50, min=1, max=1000)) -> None:
    """List recent sessions without task goals or model content."""
    for record in _session_store().list_sessions(limit=limit):
        typer.echo(
            f"{record.session_id} status={record.status} "
            f"project={record.project_id or 'none'} title={record.title!r} "
            f"updated_at_ms={record.updated_at_ms}"
        )


@session_app.command("show")
def session_show(session_id: str = typer.Argument(...)) -> None:
    """Show one session and its task states, without task goals."""
    store = _session_store()
    record = store.get_session(session_id)
    if record is None:
        typer.echo("session_error: not found", err=True)
        raise typer.Exit(1)
    typer.echo(
        f"session_id={record.session_id} status={record.status} "
        f"project={record.project_id or 'none'} title={record.title!r} "
        f"created_at_ms={record.created_at_ms} closed_at_ms={record.closed_at_ms or 'none'}"
    )
    for task in store.list_tasks(session_id):
        typer.echo(_task_summary(task))


@session_app.command("resume")
def session_resume(session_id: str = typer.Argument(...)) -> None:
    """Reopen an idle session; a closed session remains closed."""
    try:
        record = _session_store().resume_session(session_id, actor="user")
    except (RuntimeStateError, AuditIntegrityError) as exc:
        typer.echo(f"session_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"session_id={record.session_id} status={record.status}")


@session_app.command("close")
def session_close(session_id: str = typer.Argument(...)) -> None:
    """Close a session so no new tasks can be created."""
    try:
        record = _session_store().close_session(session_id, actor="user")
    except (RuntimeStateError, AuditIntegrityError) as exc:
        typer.echo(f"session_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"session_id={record.session_id} status={record.status}")


def _project_store() -> ProjectRootStore:
    return _project_root_store(load_settings(require_provider=False))


def _scan_store() -> ProjectScanStore:
    return ProjectScanStore(default_database(load_settings(require_provider=False)))


@project_app.command("register")
def project_register(
    project_id: str = typer.Argument(...),
    root: Path = typer.Argument(  # noqa: B008
        ..., help="Existing local directory; never supplied by a model."
    ),
) -> None:
    """Register one explicit local project root for read-only tool access."""
    try:
        record = _project_store().register(project_id, root, actor="user")
    except ProjectRootError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (AuditIntegrityError, OSError):
        typer.echo("project_error: registration_failed", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={record.project_id} status=registered "
        f"root_sha256={_path_sha256(record.root_path)} "
        f"root_identity={record.root_identity}"
    )


@project_app.command("list")
def project_list() -> None:
    """List registered roots without printing absolute paths."""
    for record in _project_store().list():
        typer.echo(
            f"{record.project_id} status={root_status(record)} "
            f"root_sha256={_path_sha256(record.root_path)} "
            f"root_identity={record.root_identity} "
            f"created_at_ms={record.created_at_ms}"
        )


@project_app.command("remove")
def project_remove(project_id: str = typer.Argument(...)) -> None:
    """Remove a registration; no files are deleted."""
    try:
        removed = _project_store().remove(project_id, actor="user")
    except (AuditIntegrityError, OSError):
        typer.echo("project_error: removal_failed", err=True)
        raise typer.Exit(1) from None
    if not removed:
        typer.echo(f"project_error: not_registered: {project_id}", err=True)
        raise typer.Exit(1)
    typer.echo(f"project_id={project_id} status=removed")


@project_app.command("git")
def project_git(project_id: str = typer.Argument(...)) -> None:
    """Show bounded, content-free Git metadata for one registered root."""
    try:
        metadata = read_git_metadata(_project_store(), project_id)
    except GitMetadataError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={metadata.project_id} "
        f"repository={metadata.repository_kind} "
        f"branch={metadata.branch or 'none'} "
        f"head_sha={metadata.head_sha or 'none'} "
        f"detached_head={str(metadata.detached_head).lower()} "
        f"working_tree={metadata.working_tree_state} "
        f"changed_files={metadata.changed_files} "
        f"staged_files={metadata.staged_files} "
        f"unstaged_files={metadata.unstaged_files} "
        f"untracked_files={metadata.untracked_files} "
        f"conflicted_files={metadata.conflicted_files}"
    )


@project_app.command("detect")
def project_detect(project_id: str = typer.Argument(...)) -> None:
    """Show bounded filename-based detection summaries for one registered root."""
    try:
        result = detect_project(_project_store(), project_id)
    except WalkError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={result.project_id} detector={DETECTOR_VERSION} "
        f"detections={len(result.detections)} "
        f"scan={'incomplete' if result.scan_truncated else 'complete'} "
        f"scan_limit_reason={result.scan_limit_reason or 'none'} "
        f"truncated={str(result.truncated).lower()} "
        f"limit_reason={result.limit_reason or 'none'} "
        f"unknown_files={result.unknown_files} "
        f"invalid_files={result.invalid_files} "
        f"case_collisions={len(result.case_collisions)}"
    )
    for detection in result.detections:
        typer.echo(
            f"kind={detection.kind} name={detection.name} "
            f"confidence={detection.confidence} rule={detection.rule_id} "
            f"evidence={detection.evidence_count} "
            f"truncated={str(detection.truncated).lower()}"
        )


@project_app.command("manifests")
def project_manifests(project_id: str = typer.Argument(...)) -> None:
    """Summarize allowlisted manifests for one registered root; no contents printed."""
    try:
        result = parse_project_manifests(_project_store(), project_id)
    except WalkError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={result.project_id} parser={PARSER_VERSION} "
        f"manifests={len(result.manifests)} errors={len(result.issues)} "
        f"scan={'incomplete' if result.scan_truncated else 'complete'} "
        f"scan_limit_reason={result.scan_limit_reason or 'none'} "
        f"truncated={str(result.truncated).lower()} "
        f"limit_reason={result.limit_reason or 'none'} "
        f"case_collisions={len(result.case_collisions)}"
    )
    for manifest in result.manifests:
        typer.echo(
            f"format={manifest.format} "
            f"dependencies={manifest.dependency_count} "
            f"fields={','.join(manifest.fields) or 'none'} "
            f"declared_version={manifest.declared_version or 'none'} "
            f"sha256={manifest.content_sha256} "
            f"truncated={str(manifest.dependencies_truncated).lower()}"
        )
    for issue in result.issues:
        typer.echo(f"issue code={issue.code}")


@project_app.command("scan")
def project_scan(
    project_id: str = typer.Argument(...),
    max_files: int = typer.Option(10_000, min=1, max=100_000),
    max_depth: int = typer.Option(32, min=0, max=128),
    max_bytes: int = typer.Option(256 * 1024 * 1024, min=0, max=8 * 1024 * 1024 * 1024),
    exclude: list[str] = typer.Option(  # noqa: B008
        [],
        "--exclude",
        help="Name or POSIX relative-path glob to exclude; repeatable.",
    ),
    incremental: bool = typer.Option(
        False,
        "--incremental",
        help=(
            "Rescan incrementally against the current snapshot; "
            "falls back to a full scan when uncertain."
        ),
    ),
    baseline_scan_id: str | None = typer.Option(
        None,
        "--baseline-scan-id",
        help="Baseline snapshot for --incremental; defaults to the current snapshot.",
    ),
) -> None:
    """Run and persist one bounded metadata scan of a registered root."""
    try:
        scan_config = WalkConfig(
            max_files=max_files,
            max_depth=max_depth,
            max_total_bytes=max_bytes,
            exclude_patterns=tuple(exclude),
        )
        if incremental or baseline_scan_id is not None:
            created = create_project_incremental_scan_snapshot(
                _project_store(),
                _scan_store(),
                project_id,
                walk_config=scan_config,
                baseline_scan_id=baseline_scan_id,
                actor="user",
            )
        else:
            created = create_project_scan_snapshot(
                _project_store(),
                _scan_store(),
                project_id,
                walk_config=scan_config,
                actor="user",
            )
    except WalkError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    except ValueError:
        typer.echo("project_error: invalid_scan_config", err=True)
        raise typer.Exit(1) from None
    result = created.walk_result
    snapshot = created.snapshot
    info = created.incremental
    typer.echo(
        f"project_id={result.project_id} "
        f"scan_id={snapshot.scan_id} status={snapshot.status} "
        f"scan={'incomplete' if result.truncated else 'complete'} "
        f"files={result.file_count} directories={result.directories} "
        f"total_bytes={result.total_bytes} excluded={result.excluded} "
        f"case_collisions={len(result.case_collisions)} "
        f"limit_reason={result.limit_reason or 'none'} "
        f"mode={info.mode if info else 'full'} "
        f"baseline_scan_id={info.baseline_scan_id if info and info.baseline_scan_id else 'none'} "
        f"reused_manifests={info.reused_manifests if info else 0} "
        f"reparsed_manifests={info.reparsed_manifests if info else 0} "
        f"fallback_reason={info.fallback_reason if info and info.fallback_reason else 'none'}"
    )


@project_app.command("labels")
def project_labels(
    project_id: str = typer.Argument(...),
    label: list[str] = typer.Option([], "--label"),  # noqa: B008
    clear: bool = typer.Option(False, "--clear"),
) -> None:
    """Show label counts or replace project labels; values are never printed."""
    if label and clear:
        typer.echo("project_error: invalid_project_settings", err=True)
        raise typer.Exit(1)
    try:
        store = _scan_store()
        if clear:
            settings = store.clear_settings(project_id, labels=True, actor="user")
        elif label:
            settings = store.update_settings(project_id, labels=tuple(label), actor="user")
        else:
            settings = store.get_settings(project_id)
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={settings.project_id} labels={len(settings.labels)} "
        f"exclusions={len(settings.exclusions)} version={settings.version}"
    )


@project_app.command("exclusions")
def project_exclusions(
    project_id: str = typer.Argument(...),
    exclude: list[str] = typer.Option([], "--exclude"),  # noqa: B008
    clear: bool = typer.Option(False, "--clear"),
) -> None:
    """Show exclusion counts or replace persisted exclusions; values are not printed."""
    if exclude and clear:
        typer.echo("project_error: invalid_project_settings", err=True)
        raise typer.Exit(1)
    try:
        store = _scan_store()
        if clear:
            settings = store.clear_settings(project_id, exclusions=True, actor="user")
        elif exclude:
            settings = store.update_settings(project_id, exclusions=tuple(exclude), actor="user")
        else:
            settings = store.get_settings(project_id)
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={settings.project_id} labels={len(settings.labels)} "
        f"exclusions={len(settings.exclusions)} version={settings.version}"
    )


@project_app.command("scans")
def project_scans(
    project_id: str = typer.Argument(...),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List persisted scan snapshots newest-first without roots or contents."""
    try:
        snapshots = _scan_store().list_snapshots(project_id, limit=limit, actor="user")
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    for snapshot in snapshots:
        typer.echo(
            f"scan_id={snapshot.scan_id} status={snapshot.status} "
            f"created_at_ms={snapshot.created_at_ms} "
            f"completed_at_ms={snapshot.completed_at_ms} "
            f"truncated={str(snapshot.truncated).lower()} "
            f"limit_reason={snapshot.limit_reason or 'none'} "
            f"stale_reason={snapshot.stale_reason or 'none'} "
            f"summary_hash={snapshot.summary_hash} "
            f"config_hash={snapshot.config_hash}"
        )


def _echo_profile(profile: ScanProfile, *, show_evidence: bool) -> None:
    detections = 0
    for key in ("build_systems", "frameworks", "languages"):
        value = profile.profile.get(key)
        if isinstance(value, list):
            detections += len(value)
    dependencies = profile.profile.get("dependencies")
    dependency_count = len(dependencies) if isinstance(dependencies, list) else 0
    typer.echo(
        f"project_id={profile.project_id} profile_id={profile.profile_id} "
        f"snapshot_id={profile.snapshot_id} status={profile.status} "
        f"completeness={profile.completeness} confidence={profile.confidence} "
        f"truncated={str(profile.truncated).lower()} "
        f"limit_reason={profile.limit_reason or 'none'} "
        f"stale_reason={profile.stale_reason or 'none'} "
        f"detections={detections} dependencies={dependency_count} "
        f"profile_hash={profile.profile_hash}"
    )
    if not show_evidence:
        return
    evidence: list[str] = []
    for key in ("build_systems", "frameworks", "languages"):
        items = profile.profile.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                raw_paths = item.get("evidence_paths")
                if isinstance(raw_paths, list):
                    evidence.extend(str(path) for path in raw_paths)
    if isinstance(dependencies, list):
        for dependency in dependencies:
            if isinstance(dependency, dict) and isinstance(dependency.get("manifest_path"), str):
                evidence.append(str(dependency["manifest_path"]))
    unique = sorted(set(evidence), key=lambda path: (path.casefold(), path))
    for path in unique[:100]:
        typer.echo(f"evidence path={path}")
    if len(unique) > 100:
        typer.echo("evidence_truncated=true")


@profile_app.command("derive")
def project_profile_derive(
    project_id: str = typer.Argument(...),
    snapshot_id: str | None = typer.Option(None, "--snapshot-id"),
    evidence: bool = typer.Option(False, "--evidence"),
) -> None:
    """Derive a durable profile from a completed snapshot without rescanning."""
    try:
        profile = derive_project_profile(
            _scan_store(),
            project_id,
            snapshot_id=snapshot_id,
            actor="user",
        )
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"profile_version={PROFILE_VERSION}")
    _echo_profile(profile, show_evidence=evidence)


@profile_app.command("show")
def project_profile_show(
    project_id: str = typer.Argument(...),
    profile_id: str | None = typer.Option(None, "--profile-id"),
    evidence: bool = typer.Option(False, "--evidence"),
) -> None:
    """Show the current profile or one profile by ID without rescanning."""
    try:
        store = _scan_store()
        profile = (
            store.get_profile(profile_id, actor="user")
            if profile_id is not None
            else store.get_current_profile(project_id, actor="user")
        )
        if profile.project_id != project_id:
            raise ProjectScanError("profile_not_found")
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"profile_version={PROFILE_VERSION}")
    _echo_profile(profile, show_evidence=evidence)


@profile_app.command("list")
def project_profile_list(
    project_id: str = typer.Argument(...),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List durable profiles newest-first without roots or contents."""
    try:
        profiles = _scan_store().list_profiles(project_id, limit=limit, actor="user")
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    for profile in profiles:
        typer.echo(
            f"profile_id={profile.profile_id} snapshot_id={profile.snapshot_id} "
            f"status={profile.status} completeness={profile.completeness} "
            f"confidence={profile.confidence} "
            f"created_at_ms={profile.created_at_ms} "
            f"stale_reason={profile.stale_reason or 'none'} "
            f"profile_hash={profile.profile_hash}"
        )


@retention_app.command("preview")
def project_retention_preview(
    project_id: str = typer.Argument(...),
    older_than_days: int = typer.Option(..., min=1, max=36_500),
) -> None:
    """Report purge eligibility counts only; makes no changes."""
    cutoff_ms = int(datetime.now(UTC).timestamp() * 1000) - older_than_days * 86_400_000
    try:
        preview = _scan_store().preview_retention(project_id, cutoff_ms)
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={preview.project_id} cutoff_ms={preview.cutoff_ms} "
        f"eligible_snapshots={preview.eligible_snapshots} "
        f"eligible_profiles={preview.eligible_profiles} "
        f"protected_snapshots={preview.protected_snapshots} "
        f"protected_profiles={preview.protected_profiles} "
        f"oldest_snapshot_completed_ms={preview.oldest_snapshot_completed_ms or 'none'} "
        f"newest_snapshot_completed_ms={preview.newest_snapshot_completed_ms or 'none'} "
        f"oldest_profile_created_ms={preview.oldest_profile_created_ms or 'none'} "
        f"newest_profile_created_ms={preview.newest_profile_created_ms or 'none'}"
    )


@retention_app.command("purge")
def project_retention_purge(
    project_id: str = typer.Argument(...),
    older_than_days: int = typer.Option(..., min=1, max=36_500),
    confirm_purge: bool = typer.Option(False, "--confirm-purge"),
) -> None:
    """Explicitly purge eligible superseded/stale records with tombstones."""
    if not confirm_purge:
        typer.echo("project_error: confirmation_required", err=True)
        raise typer.Exit(1)
    cutoff_ms = int(datetime.now(UTC).timestamp() * 1000) - older_than_days * 86_400_000
    try:
        result = _scan_store().purge_retention(project_id, cutoff_ms, actor="user")
    except ProjectScanError as exc:
        typer.echo(f"project_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("project_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"project_id={result.project_id} batch_id={result.batch_id} "
        f"cutoff_ms={result.cutoff_ms} purged_at_ms={result.purged_at_ms} "
        f"purged_snapshots={result.purged_snapshots} "
        f"purged_profiles={result.purged_profiles}"
    )


def _incident_store() -> IncidentStore:
    return IncidentStore(default_database(load_settings(require_provider=False)))


def _echo_incident(record: IncidentRecord, *, include_text: bool) -> None:
    typer.echo(
        f"incident_id={record.incident_id} state={record.state} "
        f"project_id={record.project_id or 'none'} "
        f"signature_hash={record.signature_hash} "
        f"signature_version={record.signature_version} "
        f"norm_version={record.norm_version} "
        f"created_at_ms={record.created_at_ms} "
        f"title_chars={len(record.title_norm)} "
        f"symptom_chars={len(record.symptom_norm)} "
        f"has_error={record.error_norm is not None} "
        f"has_root_cause={record.root_cause_norm is not None} "
        f"has_solution={record.solution_norm is not None}"
    )
    if not include_text:
        return
    typer.echo(f"title={record.title_norm}")
    typer.echo(f"symptoms={record.symptom_norm}")
    if record.error_norm is not None:
        typer.echo(f"error={record.error_norm}")
    if record.root_cause_norm is not None:
        typer.echo(f"root_cause={record.root_cause_norm}")
    if record.solution_norm is not None:
        typer.echo(f"solution={record.solution_norm}")


@incident_app.command("add")
def knowledge_incident_add(
    title: str = typer.Option(..., help="Short incident title (private local text)."),
    symptoms: str = typer.Option(..., help="Observed symptoms (private local text)."),
    error_text: str | None = typer.Option(None, "--error-text"),
    root_cause: str | None = typer.Option(None, "--root-cause"),
    solution: str | None = typer.Option(None, "--solution"),
    error_code: str | None = typer.Option(None, "--error-code"),
    project: str | None = typer.Option(None, help="Registered project ID only."),
) -> None:
    """Capture one incident locally; text is never printed or audited raw."""
    try:
        record = create_incident(
            _project_store(),
            _incident_store(),
            title=title,
            symptoms=symptoms,
            error_text=error_text,
            root_cause=root_cause,
            solution=solution,
            error_code=error_code,
            project_id=project,
            creator="user",
            actor="user",
        )
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("knowledge_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_incident(record, include_text=False)


@incident_app.command("show")
def knowledge_incident_show(
    incident_id: str = typer.Argument(...),
    include_text: bool = typer.Option(False, "--text"),
) -> None:
    """Show one incident summary; stored text only with explicit --text."""
    try:
        record = _incident_store().get_incident(incident_id)
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    _echo_incident(record, include_text=include_text)


@incident_app.command("list")
def knowledge_incident_list(
    project: str | None = typer.Option(None, help="Registered project ID filter."),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List incident summaries newest-first without incident text."""
    try:
        records = _incident_store().list_incidents(project_id=project, limit=limit)
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for record in records:
        _echo_incident(record, include_text=False)


@incident_app.command("verify")
def knowledge_incident_verify(
    incident_id: str = typer.Argument(...),
    method: str = typer.Option(..., help="manual_review, test_run or execution."),
    evidence_hash: str | None = typer.Option(None, "--evidence-hash"),
) -> None:
    """Record verification evidence; run-based methods require an evidence hash."""
    try:
        record = record_incident_verification(
            _incident_store(),
            incident_id,
            method=method,  # type: ignore[arg-type]
            evidence_hash=evidence_hash,
            verifier="user",
            actor="user",
        )
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("knowledge_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_incident(record, include_text=False)


@knowledge_app.command("search")
def knowledge_search(
    query: str = typer.Argument(..., help="Quoted local search text; never stored or audited."),
    project: str | None = typer.Option(None, help="Restrict to one registered project ID."),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """Search local incident text; prints safe metadata and rank only."""
    try:
        hits = search_incident_knowledge(_incident_store(), query, project_id=project, limit=limit)
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for hit in hits:
        record = hit.record
        typer.echo(
            f"incident_id={record.incident_id} state={record.state} "
            f"project_id={record.project_id or 'none'} "
            f"signature_hash={record.signature_hash} "
            f"created_at_ms={record.created_at_ms} rank={hit.rank:.6f}"
        )
    if not hits:
        typer.echo("results=0")


def _echo_score(score: IncidentScoreRecord) -> None:
    typer.echo(
        f"score_id={score.score_id} incident_id={score.incident_id} "
        f"ecs={score.ecs:.2f} v={score.v:.6f} e={score.e:.6f} "
        f"a={score.a:.6f} r={score.r:.6f} "
        f"formula={score.formula_version} basis={score.verification_basis} "
        f"evidence_kind={score.evidence_kind} applicability={score.applicability} "
        f"state_at_scoring={score.state_at_scoring} age_days={score.age_days:.6f} "
        f"calculated_at_ms={score.calculated_at_ms} "
        f"target_context_hash={score.target_context_hash}"
    )


@incident_app.command("score")
def knowledge_incident_score(
    incident_id: str = typer.Argument(...),
    applicability: str = typer.Option(
        "unknown", help="exact|same_stack_different_version|analogous|unknown."
    ),
    stack: str | None = typer.Option(None, help="Explicit target stack token."),
    version: str | None = typer.Option(None, help="Explicit target version token."),
    at_ms: int | None = typer.Option(
        None, "--at-ms", min=1, help="Calculation timestamp override."
    ),
) -> None:
    """Compute and persist one deterministic ECS score with its breakdown."""
    try:
        target = TargetApplicability(
            level=applicability,  # type: ignore[arg-type]
            stack=stack,
            version=version,
        )
        score = score_incident(
            _incident_store(),
            incident_id,
            applicability=target,
            calculated_at_ms=at_ms,
            actor="user",
        )
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("knowledge_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_score(score)


@incident_app.command("scores")
def knowledge_incident_scores(
    incident_id: str = typer.Argument(...),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List persisted ECS score history newest-first without incident text."""
    try:
        scores = _incident_store().list_scores(incident_id, limit=limit)
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for score in scores:
        _echo_score(score)


@knowledge_app.command("retrieve")
def knowledge_retrieve(
    query: str = typer.Argument(..., help="Quoted local search text; never stored or audited."),
    project: str | None = typer.Option(None, help="Restrict candidates to one project ID."),
    target_project: str | None = typer.Option(
        None, "--target-project", help="Derive target context from its current profile."
    ),
    applicability: str = typer.Option("unknown"),
    stack: str | None = typer.Option(None, help="Explicit target stack token."),
    version: str | None = typer.Option(None, help="Explicit target version token."),
    framework: str | None = typer.Option(None, help="Explicit target framework token."),
    framework_major: int | None = typer.Option(None, "--framework-major", min=0, max=999),
    signature: str | None = typer.Option(None, "--signature", help="Exact signature hash source."),
    error_code: str | None = typer.Option(None, "--error-code"),
    state: str | None = typer.Option(None, help="hypothesised|verified structured filter."),
    since_ms: int | None = typer.Option(None, "--since-ms", min=1),
    allow_analogous: bool = typer.Option(False, "--allow-analogous"),
    require_exact: bool = typer.Option(False, "--require-exact"),
    limit: int = typer.Option(10, min=1, max=50, help="Top-k results."),
    pool: int = typer.Option(50, min=1, max=200, help="Per-source candidate pool."),
    pam: bool = typer.Option(
        False, "--pam", help="Opt in to the configured PAM adapter (consent-gated)."
    ),
) -> None:
    """Retrieve incidents locally (RRF + ECS rerank); read-only, metadata only."""
    try:
        explicit = TargetApplicability(
            level=applicability,  # type: ignore[arg-type]
            stack=stack,
            version=version,
        )
        target: RetrievalTarget
        if target_project is not None:
            try:
                profile = _scan_store().get_current_profile(target_project, actor="user")
            except ProjectScanError:
                profile = None
            if profile is not None and profile.status == "current":
                target = derive_target_from_profile(
                    profile,
                    ecs=explicit,
                    framework=framework,
                    framework_major=framework_major,
                )
            else:
                target = RetrievalTarget(
                    ecs=explicit,
                    framework=framework,
                    framework_major=framework_major,
                    source="profile_unavailable",
                )
        elif explicit.level != "unknown" or stack or version or framework or framework_major:
            target = RetrievalTarget(
                ecs=explicit,
                framework=framework,
                framework_major=framework_major,
                source="explicit",
            )
        else:
            target = RetrievalTarget()
        pam_adapter: PamAdapter | None = None
        pam_notice_override: str | None = None
        if pam:
            try:
                pam_config = PamConfig.from_environ()
            except PamConfigError:
                pam_config = None
                pam_notice_override = "invalid_config"
            if pam_config is None and pam_notice_override is None:
                pam_notice_override = "not_configured"
            elif pam_config is not None:
                pam_adapter = _http_pam_adapter(pam_config)
        result = retrieve_incidents(
            _incident_store(),
            query,
            scope_project_id=project,
            target=target,
            signature_hash=signature,
            error_code=error_code,
            state_filter=state,
            since_ms=since_ms,
            top_k=limit,
            pool_size=pool,
            allow_analogous=allow_analogous,
            require_exact=require_exact,
            pam_adapter=pam_adapter,
        )
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("knowledge_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    counts = result.candidate_counts
    typer.echo(
        f"target_source={result.target_source} "
        f"target_context_hash={result.target_context_hash} "
        f"candidates_fts={counts.get('fts', 0)} "
        f"candidates_signature={counts.get('signature', 0)} "
        f"candidates_structured={counts.get('structured', 0)} "
        f"candidates_merged={counts.get('merged', 0)} "
        f"excluded_applicability_unknown={result.excluded_counts.get('applicability_unknown', 0)} "
        f"excluded_applicability_mismatch={result.excluded_counts.get('applicability_mismatch', 0)}"
    )
    for hit in result.hits:
        sources = ",".join(f"{name}:{rank}" for name, rank in hit.sources)
        typer.echo(
            f"incident_id={hit.incident_id} state={hit.state} "
            f"project_id={hit.project_id or 'none'} "
            f"signature_hash={hit.signature_hash} created_at_ms={hit.created_at_ms} "
            f"sources={sources} rrf={hit.rrf_score:.6f} text={hit.text_score:.6f} "
            f"ecs={hit.ecs.ecs:.2f} v={hit.ecs.v:.6f} e={hit.ecs.e:.6f} "
            f"a={hit.ecs.a:.6f} r={hit.ecs.r:.6f} basis={hit.ecs.basis} "
            f"ecs_source={hit.ecs.source}"
        )
    if pam:
        typer.echo(
            f"pam_notice={pam_notice_override or result.pam_notice or 'ok'} "
            f"pam_scope_excluded={result.pam_scope_excluded}"
        )
        for remote in result.pam_only:
            typer.echo(
                f"pam_only document_id={remote.document_id} kind={remote.kind} "
                f"score={remote.score:.6f} source={remote.source} trust={remote.trust}"
            )
    if not result.hits:
        typer.echo("results=0")


def _pam_authorize(data_class: str) -> None:
    gate = ConsentGate(lookup=_consent_store())
    gate.authorize(cast(ModelProviderName, "pam"), cast(DataClass, data_class))


def _egress_authorizer(policy_file: Path | None = None) -> EgressAuthorizer:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
    policy = PolicyService(PolicyEngine(selected), SqlitePolicyDecisionSink(database))
    return EgressAuthorizer(
        policy=policy,
        consent=ConsentGate(lookup=ConsentStore(database)),
        ledger=SqliteEgressLedger(database),
    )


def _http_pam_adapter(config: PamConfig) -> HttpPAMAdapter:
    return HttpPAMAdapter(config, authorize=_pam_authorize, egress=_egress_authorizer())


@egress_app.command("status")
def egress_status() -> None:
    """Show the default-deny egress posture and ledger size only."""
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    entries = SqliteEgressLedger(database).list_entries(limit=100)
    provider = "configured" if settings.provider_config is not None else "none"
    typer.echo(
        f"egress default=deny c3=forbidden non_loopback=https_required "
        f"loopback=allowed_with_policy provider={provider} ledger_entries={len(entries)}"
    )


@egress_app.command("ledger")
def egress_ledger(
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """Bounded, content-free egress ledger inspection."""
    entries = SqliteEgressLedger(
        default_database(load_settings(require_provider=False))
    ).list_entries(limit=limit)
    if not entries:
        typer.echo("egress_entries=none")
        return
    for entry in entries:
        status = "none" if entry.status_code is None else entry.status_code
        size = "none" if entry.response_bytes is None else entry.response_bytes
        duration = "none" if entry.duration_ms is None else entry.duration_ms
        typer.echo(
            f"egress_id={entry.egress_id} phase={entry.phase} decision={entry.decision} "
            f"reason={entry.reason_code} scope={entry.scope} "
            f"scheme={entry.scheme or 'none'} host={entry.host or 'none'} "
            f"port={entry.port or 0} data_class={entry.data_class} "
            f"addresses={len(entry.resolved_addresses)} status={status} bytes={size} "
            f"duration_ms={duration}"
        )


@pam_app.command("status")
def knowledge_pam_status() -> None:
    """Report PAM configured/consent state only; never the URL or token."""
    try:
        config = PamConfig.from_environ()
    except PamConfigError:
        typer.echo("pam_configured=false pam_consent=not_configured pam_notice=invalid_config")
        return
    if config is None:
        status = pam_status(None, consent_state="not_configured")
    else:
        try:
            _pam_authorize("C2")
            consent_state = "granted"
        except Exception:
            consent_state = "required"
        status = pam_status(config, consent_state=consent_state)
    typer.echo(
        f"pam_configured={str(status['configured']).lower()} "
        f"pam_consent={status['consent']} pam_notice={status['notice']}"
    )


def _echo_assessment(assessment: ReuseAssessmentRecord) -> None:
    typer.echo(
        f"assessment_id={assessment.assessment_id} incident_id={assessment.incident_id} "
        f"verdict={assessment.verdict} comparable={assessment.comparable_count} "
        f"differences={assessment.difference_count} "
        f"source_profile_id={assessment.source_profile_id or 'none'} "
        f"target_profile_id={assessment.target_profile_id or 'none'} "
        f"solution_status=hypothesis requires_new_verification=true "
        f"assessment_version={assessment.assessment_version} "
        f"facts_hash={assessment.facts_hash} created_at_ms={assessment.created_at_ms}"
    )
    for dimension in assessment.dimensions:
        typer.echo(
            f"dimension={dimension.dimension} outcome={dimension.outcome} "
            f"source={dimension.source_value or 'none'} "
            f"target={dimension.target_value or 'none'}"
        )


def _parse_dependency_tokens(raw: str | None) -> tuple[tuple[str, str | None], ...]:
    if raw is None:
        return ()
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if len(items) > 20:
        raise IncidentError("invalid_target_context")
    parsed: list[tuple[str, str | None]] = []
    for item in items:
        name, separator, version = item.partition("==")
        parsed.append((name.strip(), version.strip() or None if separator else None))
    return tuple(parsed)


def _explicit_side(
    *,
    language: str | None,
    framework: str | None,
    framework_major: int | None,
    build_system: str | None,
    dependencies: str | None,
) -> SideContext:
    return side_from_explicit(
        language=language,
        framework=framework,
        framework_major=framework_major,
        build_system=build_system,
        dependencies=_parse_dependency_tokens(dependencies),
    )


@incident_app.command("assess")
def knowledge_incident_assess(
    incident_id: str = typer.Argument(...),
    source_project: str | None = typer.Option(None, "--source-project"),
    source_profile_id: str | None = typer.Option(None, "--source-profile-id"),
    source_stack: str | None = typer.Option(None, "--source-stack"),
    source_framework: str | None = typer.Option(None, "--source-framework"),
    source_framework_major: int | None = typer.Option(None, "--source-framework-major"),
    source_build: str | None = typer.Option(None, "--source-build"),
    source_dependencies: str | None = typer.Option(None, "--source-dependencies"),
    target_project: str | None = typer.Option(None, "--target-project"),
    target_profile_id: str | None = typer.Option(None, "--target-profile-id"),
    target_stack: str | None = typer.Option(None, "--target-stack"),
    target_framework: str | None = typer.Option(None, "--target-framework"),
    target_framework_major: int | None = typer.Option(None, "--target-framework-major"),
    target_build: str | None = typer.Option(None, "--target-build"),
    target_dependencies: str | None = typer.Option(None, "--target-dependencies"),
) -> None:
    """Assess reuse of an incident solution in a target context (hypothesis only)."""
    try:
        store = _incident_store()
        incident = store.get_incident(incident_id)
        scans = _scan_store()
        source = resolve_side(
            scans,
            project_id=source_project or incident.project_id,
            profile_id=source_profile_id,
            explicit=_explicit_side(
                language=source_stack,
                framework=source_framework,
                framework_major=source_framework_major,
                build_system=source_build,
                dependencies=source_dependencies,
            ),
            actor="user",
        )
        target = resolve_side(
            scans,
            project_id=target_project,
            profile_id=target_profile_id,
            explicit=_explicit_side(
                language=target_stack,
                framework=target_framework,
                framework_major=target_framework_major,
                build_system=target_build,
                dependencies=target_dependencies,
            ),
            actor="user",
        )
        assessment = assess_reuse(
            store, scans, incident_id, source=source, target=target, actor="user"
        )
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("knowledge_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_assessment(assessment)


@incident_app.command("assessments")
def knowledge_incident_assessments(
    incident_id: str = typer.Argument(...),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List persisted reuse assessments newest-first without incident text."""
    try:
        assessments = _incident_store().list_assessments(incident_id, limit=limit)
    except IncidentError as exc:
        typer.echo(f"knowledge_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for assessment in assessments:
        _echo_assessment(assessment)


def _vault_path(vault: Path | None) -> Path:
    if vault is not None:
        return vault
    import os as _os

    configured = _os.environ.get("EIS_OBSIDIAN_VAULT", "").strip()
    if not configured:
        typer.echo("obsidian_error: vault_not_configured", err=True)
        raise typer.Exit(1)
    return Path(configured)


def _obsidian_stores() -> tuple[IncidentStore, ObsidianProjectionStore]:
    database = default_database(load_settings(require_provider=False))
    return IncidentStore(database), ObsidianProjectionStore(database)


def _echo_export_result(result: ExportResult, *, dry_run: bool) -> None:
    counts: dict[str, int] = {}
    for item in result.files:
        counts[item.outcome] = counts.get(item.outcome, 0) + 1
        typer.echo(
            f"file={item.filename} entity_kind={item.entity_kind} "
            f"entity_id={item.entity_id} outcome={item.outcome} "
            f"code={item.code or 'none'}"
        )
    typer.echo(
        f"dry_run={str(dry_run).lower()} "
        + " ".join(f"{name}={counts[name]}" for name in sorted(counts))
    )


@obsidian_app.command("preview")
def obsidian_preview(
    vault: Path | None = typer.Option(None, "--vault"),  # noqa: B008
    incident: list[str] = typer.Option([], "--incident"),  # noqa: B008
    assessment: list[str] = typer.Option([], "--assessment"),  # noqa: B008
) -> None:
    """Preview projection outcomes without writing files or state."""
    try:
        incidents, projections = _obsidian_stores()
        result = export_projections(
            incidents,
            projections,
            _vault_path(vault),
            incident_ids=tuple(incident),
            assessment_ids=tuple(assessment),
            dry_run=True,
        )
    except (IncidentError, ObsidianError) as exc:
        typer.echo(f"obsidian_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    _echo_export_result(result, dry_run=True)


@obsidian_app.command("export")
def obsidian_export(
    vault: Path | None = typer.Option(None, "--vault"),  # noqa: B008
    incident: list[str] = typer.Option([], "--incident"),  # noqa: B008
    assessment: list[str] = typer.Option([], "--assessment"),  # noqa: B008
    confirm: list[str] = typer.Option([], "--confirm"),  # noqa: B008
) -> None:
    """Export selected summaries into <vault>/EIS (one-way, atomic)."""
    try:
        incidents, projections = _obsidian_stores()
        result = export_projections(
            incidents,
            projections,
            _vault_path(vault),
            incident_ids=tuple(incident),
            assessment_ids=tuple(assessment),
            confirm_filenames=frozenset(confirm),
            actor="user",
        )
    except (IncidentError, ObsidianError) as exc:
        typer.echo(f"obsidian_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("obsidian_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_export_result(result, dry_run=False)


@obsidian_app.command("archive")
def obsidian_archive(
    vault: Path | None = typer.Option(None, "--vault"),  # noqa: B008
    incident: str | None = typer.Option(None, "--incident"),
    assessment: str | None = typer.Option(None, "--assessment"),
) -> None:
    """Archive one generated note into EIS/archive (never deletes it)."""
    if bool(incident) == bool(assessment):
        typer.echo("obsidian_error: invalid_selection", err=True)
        raise typer.Exit(1)
    try:
        _incidents, projections = _obsidian_stores()
        archived = archive_projection(
            projections,
            _vault_path(vault),
            entity_kind="incident" if incident else "reuse_assessment",
            entity_id=incident or assessment or "",
            actor="user",
        )
    except (IncidentError, ObsidianError) as exc:
        typer.echo(f"obsidian_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("obsidian_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"file={archived.filename} entity_kind={archived.entity_kind} "
        f"entity_id={archived.entity_id} outcome=archived"
    )


@obsidian_app.command("list")
def obsidian_list(
    vault: Path | None = typer.Option(None, "--vault"),  # noqa: B008
    limit: int = typer.Option(100, min=1, max=100),
) -> None:
    """List recorded projections for a vault fingerprint (no paths printed)."""
    try:
        _incidents, projections = _obsidian_stores()
        fingerprint = vault_fingerprint(_vault_path(vault).resolve())
        rows = projections.list_projections(vault_fingerprint=fingerprint, limit=limit)
    except (IncidentError, ObsidianError) as exc:
        typer.echo(f"obsidian_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for row in rows:
        typer.echo(
            f"projection_id={row.projection_id} entity_kind={row.entity_kind} "
            f"entity_id={row.entity_id} file={row.filename} status={row.status} "
            f"content_hash={row.content_hash}"
        )
    if not rows:
        typer.echo("results=0")


def _skill_package_store() -> SkillPackageStore:
    return SkillPackageStore(default_database(load_settings(require_provider=False)))


def _echo_skill_package(record: SkillPackageRecord) -> None:
    typer.echo(
        f"package_id={record.package_id} package_hash={record.package_hash} "
        f"name={record.name or 'none'} version={record.version or 'none'} "
        f"trust={record.trust_class} status={record.status} "
        f"entries={record.entry_count} bytes={record.total_bytes} "
        f"parser={record.parser_version} validator={record.validator_version} "
        f"report_hash={record.report_hash} created_at_ms={record.created_at_ms}"
    )
    for stage in record.stages:
        typer.echo(f"stage={stage.stage} status={stage.status} code={stage.code or 'none'}")


@skill_app.command("builtins")
def skill_builtins() -> None:
    """List pinned declarative built-in skills (safe metadata only)."""
    try:
        catalog = load_builtin_catalog()
    except BuiltinSkillError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for skill in catalog:
        typer.echo(
            f"skill_id={skill.skill_id} name={skill.name} version={skill.version} "
            f"package_hash={skill.package_hash} capabilities="
            f"{','.join(skill.capabilities) or 'none'}"
        )


@skill_app.command("invocations")
def skill_invocations(
    task_id: str | None = typer.Option(None, "--task", help="Filter by task ID."),
    limit: int = typer.Option(100, min=1, max=100),
) -> None:
    """List skill invocation records newest-first (hashes/counts only)."""
    try:
        records = _session_store().list_invocations(task_id=task_id, limit=limit)
    except RuntimeStateError as exc:
        typer.echo(f"skill_error: {exc}", err=True)
        raise typer.Exit(1) from None
    for record in records:
        typer.echo(_invocation_summary(record))
    if not records:
        typer.echo("results=0")


@skill_app.command("validate")
def skill_validate(
    package: Path = typer.Argument(..., help="Local skill package ZIP to quarantine."),  # noqa: B008
) -> None:
    """Quarantine and validate one package inertly; never executes it."""
    try:
        settings = load_settings(require_provider=False)
        record, _report = quarantine_and_validate(
            package,
            settings.data_dir / "skill-quarantine",
            _skill_package_store(),
            actor="user",
        )
    except SkillPackageError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_skill_package(record)


@skill_app.command("quarantine")
def skill_quarantine(
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """List quarantined skill packages newest-first (codes/counts only)."""
    try:
        records = _skill_package_store().list_packages(limit=limit)
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for record in records:
        _echo_skill_package(record)
    if not records:
        typer.echo("results=0")


@skill_app.command("status")
def skill_status(
    package_id: str = typer.Argument(...),
) -> None:
    """Show one quarantined package's validation provenance summary."""
    try:
        record = _skill_package_store().get_package(package_id)
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    _echo_skill_package(record)


def _echo_evaluation(record: EvaluationRecord) -> None:
    typer.echo(
        f"evaluation_id={record.evaluation_id} package_id={record.package_id} "
        f"package_hash={record.package_hash} skill_name={record.skill_name or 'none'} "
        f"version={record.version or 'none'} result={record.result} "
        f"reason={record.reason_code or 'none'} "
        f"exit_code={record.exit_code if record.exit_code is not None else 'none'} "
        f"timed_out={str(record.timed_out).lower()} truncated={str(record.truncated).lower()} "
        f"duration_ms={record.duration_ms} harness_version={record.harness_version} "
        f"validator_version={record.validator_version} "
        f"sandbox_profile_version={record.sandbox_profile_version} "
        f"image_digest={record.image_digest} "
        f"seccomp_profile_hash={record.seccomp_profile_hash} "
        f"entrypoint_sha256={record.entrypoint_sha256} "
        f"stdout_sha256={record.stdout_sha256} stderr_sha256={record.stderr_sha256} "
        f"stdout_bytes={record.stdout_bytes} stderr_bytes={record.stderr_bytes} "
        f"created_at_ms={record.created_at_ms}"
    )


@skill_app.command("evaluate")
def skill_evaluate(
    identifier: str = typer.Argument(..., help="Package ID or package hash."),
) -> None:
    """Run explicit T2 evaluation for an executable-trust package (evidence only)."""
    try:
        settings = load_settings(require_provider=False)
        store = _skill_package_store()
        resolve_package_record(store, identifier)
        config = load_t2_evaluation_config()
        if config is None:
            raise SkillEvaluationError("t2_unavailable")
        backend, profile = build_t2_evaluation_backend(config)
        record = evaluate_skill(
            store,
            settings.data_dir / "skill-quarantine",
            identifier,
            backend=backend,
            profile=profile,
            actor="user",
        )
    except SkillEvaluationError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_evaluation(record)


@skill_app.command("evaluation-status")
def skill_evaluation_status(
    identifier: str = typer.Argument(..., help="Package ID or package hash."),
    limit: int = typer.Option(20, min=1, max=100),
) -> None:
    """Show T2 evaluation evidence for one package (safe metadata only)."""
    try:
        store = _skill_package_store()
        package = resolve_package_record(store, identifier)
        records = store.list_evaluations(package_id=package.package_id, limit=limit)
    except SkillPackageError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for record in records:
        _echo_evaluation(record)
    if not records:
        typer.echo("results=0")


def _echo_pointer(pointer: ActiveVersionRecord) -> None:
    typer.echo(
        f"skill_name={pointer.skill_name} package_id={pointer.package_id} "
        f"package_hash={pointer.package_hash} version={pointer.version} "
        f"status={pointer.status} updated_at_ms={pointer.updated_at_ms}"
    )


@skill_app.command("activate")
def skill_activate(
    identifier: str = typer.Argument(..., help="Package ID or package hash."),
) -> None:
    """Point a skill name at one validated declarative package version."""
    try:
        pointer = activate_skill(_skill_package_store(), identifier, actor="user")
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_pointer(pointer)


@skill_app.command("deactivate")
def skill_deactivate(
    skill_name: str = typer.Argument(...),
) -> None:
    """Deactivate a skill pointer (effective on next lookup)."""
    try:
        pointer = deactivate_skill(_skill_package_store(), skill_name, actor="user")
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_pointer(pointer)


@skill_app.command("revoke")
def skill_revoke(
    skill_name: str = typer.Argument(...),
) -> None:
    """Revoke a skill pointer (effective on next lookup)."""
    try:
        pointer = revoke_skill(_skill_package_store(), skill_name, actor="user")
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_pointer(pointer)


@skill_app.command("pointers")
def skill_pointers(
    limit: int = typer.Option(100, min=1, max=100),
) -> None:
    """List skill version pointers (safe metadata only)."""
    try:
        pointers = _skill_package_store().list_pointers(limit=limit)
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for pointer in pointers:
        _echo_pointer(pointer)
    if not pointers:
        typer.echo("results=0")


def _skill_policy(policy_file: Path | None) -> tuple[PolicyService, PolicyEngine]:
    database = default_database(load_settings(require_provider=False))
    selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
    engine = PolicyEngine(selected)
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    return service, engine


def _skill_activation_context(
    policy_file: Path | None,
) -> tuple[SkillPackageStore, ApprovalStore, PolicyService, PolicyEngine]:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
    engine = PolicyEngine(selected)
    service = PolicyService(engine, SqlitePolicyDecisionSink(database))
    return SkillPackageStore(database), ApprovalStore(database), service, engine


def _echo_skill_activation_approval(record: ApprovalRecord) -> None:
    requested = ",".join(record.requested_capabilities) or "none"
    effective = ",".join(record.effective_capabilities) or "none"
    typer.echo(
        f"approval_id={record.approval_id} status={record.status} action={record.action} "
        f"risk_class={record.risk_class} resource={record.resource} "
        f"requester={record.on_behalf_of} "
        f"package_id={record.skill_package_id or 'none'} "
        f"package_hash={record.skill_package_hash or 'none'} "
        f"skill_name={record.skill_name or 'none'} version={record.skill_version or 'none'} "
        f"requested_capabilities={requested} effective_capabilities={effective} "
        f"grant_state_sha256={record.grant_state_sha256 or 'none'} "
        f"evaluation_id={record.evaluation_id or 'none'} "
        f"entrypoint_sha256={record.entrypoint_sha256 or 'none'} "
        f"harness_version={record.harness_version or 'none'} "
        f"validator_version={record.validator_version or 'none'} "
        f"image_digest={record.image_digest or 'none'} "
        f"seccomp_profile_hash={record.seccomp_profile_hash or 'none'} "
        f"sandbox_profile_version={record.sandbox_profile_version or 'none'} "
        f"policy_decision_id={record.policy_decision_id} "
        f"policy_version={record.policy_version} policy_hash={record.policy_hash} "
        f"expires_at_ms={record.expires_at_ms} digest={record.request_digest} "
        f"revoked_at_ms={record.revoked_at_ms or 0} "
        f"revoke_reason_code={record.revoke_reason_code or 'none'}"
    )


@skill_app.command("request-activation")
def skill_request_activation(
    identifier: str = typer.Argument(..., help="Executable package ID or hash."),
    capability: list[str] = typer.Option([], "--capability"),  # noqa: B008
    requester: str = typer.Option("agent:operator", "--requester"),
    ttl_seconds: int = typer.Option(600, "--ttl-seconds", min=1, max=600),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Propose a digest-bound A5 approval for executable skill activation."""
    try:
        packages, approvals, service, engine = _skill_activation_context(policy_file)
        record = request_executable_activation_approval(
            packages,
            approvals,
            service,
            engine,
            identifier,
            approved_capabilities=tuple(capability),
            requester=requester,
            ttl_seconds=ttl_seconds,
        )
    except (SkillActivationError, ApprovalError, IncidentError, SkillPackageError) as exc:
        code = getattr(exc, "code", None) or str(exc)
        typer.echo(f"skill_error: {code}", err=True)
        raise typer.Exit(1) from None
    except PolicyError:
        typer.echo("skill_error: policy_invalid", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_skill_activation_approval(record)


@skill_app.command("activate-approved")
def skill_activate_approved(
    approval_id: str = typer.Argument(..., help="Approved A5 skill activation approval ID."),
    digest: str = typer.Option(..., "--digest"),
    requester: str = typer.Option("agent:operator", "--requester"),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Consume a matching approved A5 gate and activate the executable version."""
    try:
        packages, approvals, service, engine = _skill_activation_context(policy_file)
        pointer = activate_executable_skill_approval(
            packages,
            approvals,
            service,
            engine,
            approval_id,
            digest,
            requester=requester,
            actor="user",
        )
    except (SkillActivationError, ApprovalError, IncidentError, SkillPackageError) as exc:
        code = getattr(exc, "code", None) or str(exc)
        typer.echo(f"skill_error: {code}", err=True)
        raise typer.Exit(1) from None
    except PolicyError:
        typer.echo("skill_error: policy_invalid", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_pointer(pointer)
    typer.echo(f"approval_id={approval_id} risk_class=A5 status=active")


@skill_app.command("revoke-activation-approval")
def skill_revoke_activation_approval(
    approval_id: str = typer.Argument(...),
    reason_code: str = typer.Option("operator_revoked", "--reason-code"),
) -> None:
    """Revoke a pending or approved A5 skill activation approval."""
    try:
        approvals = ApprovalStore(default_database(load_settings(require_provider=False)))
        record = revoke_executable_activation_approval(
            approvals, approval_id, reason_code=reason_code, actor="user"
        )
    except SkillActivationError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_skill_activation_approval(record)


def _echo_grant(grant: GrantRecord) -> None:
    typer.echo(
        f"grant_id={grant.grant_id} skill_name={grant.skill_name} "
        f"package_id={grant.package_id} package_hash={grant.package_hash} "
        f"version={grant.version} principal={grant.principal} "
        f"capabilities={','.join(grant.capabilities)} status={grant.status} "
        f"expires_at_ms={grant.expires_at_ms} policy_version={grant.policy_version}"
    )


@skill_app.command("grant")
def skill_grant(
    identifier: str = typer.Argument(..., help="Active package ID or hash."),
    principal: str = typer.Option(..., help="Explicit principal receiving the grant."),
    capability: list[str] = typer.Option([], "--capability"),  # noqa: B008
    ttl_days: int = typer.Option(30, "--ttl-days", min=1, max=3650),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Grant the capability intersection for the active declarative version."""
    try:
        service, engine = _skill_policy(policy_file)
        grant = grant_skill_capabilities(
            _skill_package_store(),
            service,
            engine,
            identifier,
            principal=principal,
            approved=tuple(capability),
            ttl_ms=ttl_days * 86_400_000,
            actor="user",
        )
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (AuditIntegrityError, PolicyError):
        typer.echo("skill_error: grant_failed", err=True)
        raise typer.Exit(1) from None
    _echo_grant(grant)


@skill_app.command("grants")
def skill_grants(
    skill: str | None = typer.Option(None, "--skill"),
    limit: int = typer.Option(100, min=1, max=100),
) -> None:
    """List skill capability grants newest-first (safe metadata only)."""
    try:
        grants = _skill_package_store().list_grants(skill_name=skill, limit=limit)
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for grant in grants:
        _echo_grant(grant)
    if not grants:
        typer.echo("results=0")


@skill_app.command("revoke-grant")
def skill_revoke_grant(
    grant_id: str = typer.Argument(...),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Revoke one grant through the policy gate (effective next check)."""
    try:
        service, _engine = _skill_policy(policy_file)
        grant = revoke_skill_grant(_skill_package_store(), service, grant_id, actor="user")
    except (SkillPackageError, IncidentError) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (AuditIntegrityError, PolicyError):
        typer.echo("skill_error: grant_failed", err=True)
        raise typer.Exit(1) from None
    _echo_grant(grant)


@skill_app.command("effective")
def skill_effective(
    skill_name: str = typer.Argument(...),
    principal: str = typer.Option(..., help="Principal to check."),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Print currently effective capabilities re-resolved for this check."""
    try:
        _service, engine = _skill_policy(policy_file)
        effective = effective_capabilities(_skill_package_store(), engine, skill_name, principal)
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"skill_name={skill_name} principal={principal} "
        f"capabilities={','.join(sorted(effective)) or 'none'}"
    )


def _echo_skill_execution(record: SkillExecutionRecord) -> None:
    typer.echo(
        f"run_id={record.invocation_id} skill_name={record.skill_name} "
        f"version={record.version} package_id={record.package_id} "
        f"package_hash={record.package_hash} evaluation_id={record.evaluation_id} "
        f"approval_id={record.approval_id} principal={record.principal} "
        f"project_id={record.project_id or 'none'} "
        f"effective_capability_hash={record.effective_capability_hash} "
        f"policy_decision_id={record.policy_decision_id} "
        f"policy_version={record.policy_version} policy_hash={record.policy_hash} "
        f"status={record.status} reason={record.reason_code or 'none'} "
        f"exit_code={record.exit_code if record.exit_code is not None else 'none'} "
        f"duration_ms={record.duration_ms if record.duration_ms is not None else 'none'} "
        f"stdout_sha256={record.stdout_sha256 or 'none'} stdout_bytes={record.stdout_bytes} "
        f"stderr_sha256={record.stderr_sha256 or 'none'} stderr_bytes={record.stderr_bytes} "
        f"started_at_ms={record.started_at_ms} "
        f"ended_at_ms={record.ended_at_ms if record.ended_at_ms is not None else 'none'} "
        f"harness_version={record.harness_version} validator_version={record.validator_version} "
        f"image_digest={record.image_digest} "
        f"seccomp_profile_hash={record.seccomp_profile_hash} "
        f"sandbox_profile_version={record.sandbox_profile_version} "
        f"entrypoint_sha256={record.entrypoint_sha256}"
    )


@skill_app.command("invoke")
def skill_invoke(
    identifier: str = typer.Argument(..., help="Active executable package ID or hash."),
    principal: str = typer.Option(..., "--principal", help="Explicit invoking principal."),
    project_id: str | None = typer.Option(
        None, "--project", "--project-id", help="Optional registered project ID."
    ),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Explicitly invoke one active executable-trust skill in T2; output is hash-only."""
    try:
        settings = load_settings(require_provider=False)
        database = default_database(settings)
        store = SkillPackageStore(database)
        roots = _project_root_store(settings)
        selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
        engine = PolicyEngine(selected)
        service = PolicyService(engine, SqlitePolicyDecisionSink(database))
        config = load_t2_evaluation_config()
        if config is None:
            raise SkillRuntimeError("t2_unavailable")
        backend, _profile = build_t2_evaluation_backend(config)
        record = invoke_executable_skill(
            store,
            service,
            engine,
            roots,
            settings.data_dir / "skill-quarantine",
            identifier,
            principal=principal,
            backend=backend,
            project_id=project_id,
            actor="user",
        )
    except (
        SkillRuntimeError,
        SkillEvaluationError,
        SkillPackageError,
        IncidentError,
    ) as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except ApprovalError:
        typer.echo("skill_error: approval_error", err=True)
        raise typer.Exit(1) from None
    except OSError:
        typer.echo("skill_error: execution_failed", err=True)
        raise typer.Exit(1) from None
    except PolicyError:
        typer.echo("skill_error: policy_invalid", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    _echo_skill_execution(record)
    if record.status != "completed":
        raise typer.Exit(1)


@skill_app.command("executions")
def skill_executions(
    limit: int = typer.Option(100, min=1, max=100),
) -> None:
    """List executable skill execution records; orphan starts become unverified."""
    try:
        store = _skill_package_store()
        store.reconcile_unverified_skill_executions(actor="user")
        records = store.list_skill_executions(limit=limit)
    except SkillRuntimeError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except IncidentError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except AuditIntegrityError:
        typer.echo("skill_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    for record in records:
        _echo_skill_execution(record)
    if not records:
        typer.echo("results=0")


def _skill_snapshot(directory: Path) -> PackageSnapshot:
    """Read a bounded local skill directory into a content-addressed snapshot."""
    root = Path(directory).resolve()
    if not root.is_dir():
        raise EvolutionError("invalid_skill_directory")
    entries: dict[str, str] = {}
    total = 0
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink() or path.is_dir():
            continue
        if not rel or ".." in rel.split("/") or len(rel) > 256 or len(entries) >= 200:
            raise EvolutionError("unsafe_skill_entry")
        try:
            data = path.read_bytes()
        except OSError:
            raise EvolutionError("skill_unreadable") from None
        total += len(data)
        if len(data) > 1024 * 1024 or total > 8 * 1024 * 1024:
            raise EvolutionError("skill_too_large")
        entries[rel] = hashlib.sha256(data).hexdigest()
    if "SKILL.md" not in entries or "eis-manifest.json" not in entries:
        raise EvolutionError("invalid_skill_package")
    try:
        manifest = json.loads((root / "eis-manifest.json").read_text(encoding="utf-8"))
        skill_text = (root / "SKILL.md").read_text(encoding="utf-8")
    except (OSError, ValueError, UnicodeDecodeError):
        raise EvolutionError("invalid_skill_package") from None
    if not isinstance(manifest, dict):
        raise EvolutionError("invalid_skill_package")
    frontmatter: dict[str, object] = {}
    if skill_text.startswith("---"):
        lines = skill_text.splitlines()[1:65]
        for line in lines:
            if line.strip() == "---":
                break
            if ":" in line:
                key, value = line.split(":", 1)
                frontmatter[key.strip()] = value.strip().strip('"').strip("'")
    return PackageSnapshot(entries, manifest, frontmatter)


def _evolution_store() -> SqliteEvolutionStore:
    return SqliteEvolutionStore(default_database(load_settings(require_provider=False)))


@skill_app.command("propose")
def skill_propose(
    skill_name: str = typer.Argument(...),
    base: Path = typer.Option(  # noqa: B008
        ..., "--base", exists=True, file_okay=False, resolve_path=True
    ),
    candidate: Path = typer.Option(  # noqa: B008
        ..., "--candidate", exists=True, file_okay=False, resolve_path=True
    ),
    trigger: str | None = typer.Option(None, "--trigger"),
) -> None:
    """Classify a bounded local skill diff and persist an append-only proposal."""
    before, after = _skill_snapshot(base), _skill_snapshot(candidate)
    try:
        classification = classify_change(before, after)
        proposal = _evolution_store().record_proposal(
            skill_name,
            base_version=str(before.manifest.get("version", "unknown")),
            candidate_hash=after.digest(),
            diff_hash=hashlib.sha256(
                (before.digest() + after.digest()).encode("ascii")
            ).hexdigest(),
            classification=classification,
            trigger_refs=(trigger,) if trigger else (),
            mutation_passed=bool(
                static_suite_passes(after) and mutation_check(after, static_suite_passes)
            ),
        )
    except (EvolutionError, AuditIntegrityError) as exc:
        typer.echo(f"skill_evolution_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"proposal_id={proposal.proposal_id} skill={proposal.skill_name} "
        f"class={proposal.classification} candidate_hash={proposal.candidate_hash} "
        f"permission_diff={proposal.permission_diff_json} audit_seq={proposal.audit_seq}"
    )


@skill_app.command("proposals")
def skill_proposals(skill_name: str | None = typer.Argument(None)) -> None:
    """List evolution proposals (metadata only)."""
    try:
        proposals = _evolution_store().list_proposals(skill_name)
    except EvolutionError as exc:
        typer.echo(f"skill_evolution_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    for proposal in proposals:
        typer.echo(
            f"proposal_id={proposal.proposal_id} skill={proposal.skill_name} "
            f"class={proposal.classification} status={proposal.status} "
            f"candidate_hash={proposal.candidate_hash} audit_seq={proposal.audit_seq}"
        )
    typer.echo(f"proposals={len(proposals)}")


@skill_app.command("decide")
def skill_decide(
    proposal_id: str = typer.Argument(...),
    active_successes: int = typer.Option(..., min=0),
    active_trials: int = typer.Option(..., min=1),
    candidate_successes: int = typer.Option(..., min=0),
    candidate_trials: int = typer.Option(..., min=0),
    critical_failures: int = typer.Option(0, min=0),
    unexpected_policy_denials: int = typer.Option(0, min=0),
    active_executions: int = typer.Option(0, min=0),
    allow_e2_auto: bool = typer.Option(False, "--allow-e2-auto"),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Apply hard M8 gates and persist an evidence-linked evolution decision."""
    from eis.core.skill_evolution import (
        WATCHDOG_EXECUTIONS,
        EvolutionClassification,
        EvolutionDecision,
        PermissionDiff,
    )
    from eis.policy import Action, PolicyContext, PolicyRequest, Principal, Resource

    store = _evolution_store()
    try:
        proposal = store.get_proposal(proposal_id)
        policy = _skill_policy(policy_file)[0]
        permitted = policy.evaluate(
            PolicyRequest(
                principal=Principal.parse("agent:eis.primary"),
                action=Action("skill.evolve"),
                resource=Resource(
                    "skill", identifier=f"{proposal.skill_name}@{proposal.base_version}"
                ),
                context=PolicyContext(source="cli"),
            )
        )
        diff_data = json.loads(proposal.permission_diff_json)
        classification = EvolutionClassification(
            change_class=proposal.classification,
            permission_diff=PermissionDiff(
                added_capabilities=tuple(diff_data.get("added_capabilities", ())),
                removed_capabilities=tuple(diff_data.get("removed_capabilities", ())),
                added_tools=tuple(diff_data.get("added_tools", ())),
                added_files=tuple(diff_data.get("added_files", ())),
                added_scripts=tuple(diff_data.get("added_scripts", ())),
                changed_security_fields=tuple(diff_data.get("changed_security_fields", ())),
            ),
            rationale_code="recorded_classification",
            watchdog_executions=WATCHDOG_EXECUTIONS[proposal.classification],
        )
        outcome = decide_evolution(
            classification,
            active_successes=active_successes,
            active_trials=active_trials,
            candidate_successes=candidate_successes,
            candidate_trials=candidate_trials,
            critical_failures=critical_failures,
            unexpected_policy_denials=unexpected_policy_denials,
            active_executions=active_executions,
            frozen=store.is_frozen(proposal.skill_name),
            kill_switch=store.kill_switch_active(),
            allow_e2_auto=allow_e2_auto,
            t2_evaluation_passed=False,
            suite_mutation_passed=proposal.mutation_passed,
        )
        if outcome.decision == "auto_activate" and permitted.effect != "allow":
            outcome = EvolutionDecision(
                "blocked",
                "policy_denied",
                outcome.change_class,
                outcome.active_rate,
                outcome.candidate_rate,
                outcome.wilson_low,
                outcome.wilson_high,
                True,
                True,
            )
        record = store.record_decision(
            proposal,
            outcome,
            metrics={
                "active_successes": active_successes,
                "active_trials": active_trials,
                "candidate_successes": candidate_successes,
                "candidate_trials": candidate_trials,
                "critical_failures": critical_failures,
            },
        )
    except (EvolutionError, AuditIntegrityError, ValueError) as exc:
        typer.echo(f"skill_evolution_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"decision_id={record.decision_id} proposal_id={record.proposal_id} "
        f"decision={record.decision} reason={record.reason_code} "
        f"wilson_low={record.wilson_low} wilson_high={record.wilson_high} "
        f"audit_seq={record.audit_seq}"
    )


@skill_app.command("freeze")
def skill_freeze(
    skill_name: str = typer.Argument(...),
    unfreeze: bool = typer.Option(False, "--unfreeze"),
) -> None:
    """Freeze or unfreeze automatic evolution for one skill."""
    try:
        state_id = _evolution_store().set_state(
            "active" if unfreeze else "frozen", skill_name=skill_name
        )
    except (EvolutionError, AuditIntegrityError) as exc:
        typer.echo(f"skill_evolution_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"state_id={state_id} skill={skill_name} state={'active' if unfreeze else 'frozen'}")


@skill_app.command("kill-switch")
def skill_kill_switch(
    on: bool = typer.Option(False, "--on"),
    off: bool = typer.Option(False, "--off"),
) -> None:
    """Enable or disable the global evolution kill switch."""
    if on == off:
        typer.echo("skill_evolution_error: invalid_switch", err=True)
        raise typer.Exit(1)
    try:
        state_id = _evolution_store().set_state("kill_switch_on" if on else "kill_switch_off")
    except (EvolutionError, AuditIntegrityError) as exc:
        typer.echo(f"skill_evolution_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"state_id={state_id} state={'kill_switch_on' if on else 'kill_switch_off'}")


@skill_app.command("evolution-status")
def skill_evolution_status(skill_name: str | None = typer.Argument(None)) -> None:
    """Metadata-only evolution posture and recent decisions."""
    store = _evolution_store()
    typer.echo(f"evolution_version={EVOLUTION_VERSION}")
    typer.echo(f"kill_switch={str(store.kill_switch_active()).lower()}")
    if skill_name is not None:
        typer.echo(f"skill={skill_name} frozen={str(store.is_frozen(skill_name)).lower()}")
    for state_id, target, state, _created, seq in store.state_events(skill_name)[:10]:
        typer.echo(f"state_id={state_id} target={target or 'global'} state={state} audit_seq={seq}")


@skill_app.command("evolution-dashboard")
def skill_evolution_dashboard(skill_name: str | None = typer.Argument(None)) -> None:
    """Metadata-only evolution dashboard data from append-only records."""
    from eis.core.skill_evolution import evolution_summary

    typer.echo(json.dumps(evolution_summary(_evolution_store(), skill_name), sort_keys=True))


@skill_app.command("watchdog")
def skill_watchdog(
    skill_name: str = typer.Argument(...),
    proposal_id: str = typer.Argument(...),
    baseline_pass: int = typer.Option(0, min=0),
    baseline_total: int = typer.Option(0, min=0),
    recent_pass: int = typer.Option(0, min=0),
    recent_total: int = typer.Option(0, min=0),
    critical_failure: bool = typer.Option(False, "--critical-failure"),
    integrity_alert: bool = typer.Option(False, "--integrity-alert"),
    base_package: str | None = typer.Option(None, "--base-package"),
    from_records: bool = typer.Option(False, "--from-records"),
) -> None:
    """Assess a simulated or recorded watchdog window and roll back on regression."""
    from eis.core.skill_evolution import observations_from_executions

    store = _evolution_store()
    try:
        proposal = store.get_proposal(proposal_id)
        if from_records:
            records = [
                record
                for record in _skill_package_store().list_skill_executions(limit=100)
                if record.skill_name == skill_name
            ]
            before = [r for r in records if r.started_at_ms <= proposal.created_at]
            after = [r for r in records if r.started_at_ms > proposal.created_at]
            baseline = observations_from_executions(before)
            recent = observations_from_executions(after)
        else:
            if baseline_pass > baseline_total or recent_pass > recent_total:
                raise EvolutionError("invalid_sample")
            if baseline_total < 1 or recent_total < 1:
                raise EvolutionError("invalid_sample")
            baseline = tuple(
                ExecutionObservation(verification_passed=i < baseline_pass)
                for i in range(baseline_total)
            )
            recent = tuple(
                ExecutionObservation(
                    verification_passed=i < recent_pass,
                    critical_failure=critical_failure and i == 0,
                    integrity_alert=integrity_alert and i == 0,
                )
                for i in range(recent_total)
            )
        result = assess_watchdog(
            baseline,
            recent,
            change_class=proposal.classification,
        )
        watchdog_id = None
        if result.outcome == "rolled_back":
            watchdog_id = execute_rollback(
                store,
                _skill_package_store(),
                skill_name,
                proposal_id,
                base_package_id=base_package,
                result=result,
            )
        else:
            watchdog_id = store.record_watchdog(skill_name, proposal_id, result)
    except (EvolutionError, AuditIntegrityError) as exc:
        typer.echo(f"skill_evolution_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"watchdog_id={watchdog_id} skill={skill_name} outcome={result.outcome} "
        f"reason={result.reason_code} evidence_hash={result.evidence_hash}"
    )


@task_app.command("submit")
def task_submit(
    session_id: str = typer.Argument(...),
    goal: str = typer.Option(..., help="Task objective; never printed or audited raw."),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
    principal: str = typer.Option("agent:eis.primary"),
    skill: str | None = typer.Option(
        None, "--skill", help="Pinned built-in declarative skill name (guidance only)."
    ),
    show_proposal: bool = typer.Option(
        False,
        help="Print the final model-generated answer or plan preview when available.",
    ),
) -> None:
    """Run a bounded task loop; proposed writes stop for explicit approval."""
    try:
        runtime = _session_runtime(policy_file)
        outcome = asyncio.run(
            runtime.submit_task(session_id, goal, principal=principal, skill=skill)
        )
    except BuiltinSkillError as exc:
        typer.echo(f"skill_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (
        ConfigurationError,
        PolicyError,
        RuntimeStateError,
        AuditIntegrityError,
    ) as exc:
        typer.echo(f"task_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if outcome.skill_invocation is not None:
        typer.echo(_invocation_summary(outcome.skill_invocation))
    if outcome.approval_id is not None:
        typer.echo(
            f"approval_required approval_id={outcome.approval_id} digest={outcome.approval_digest}"
        )
        typer.echo("review with `eis approval show`, then grant and execute the exact digest")
    if outcome.proposal_text is not None:
        typer.echo("answer=untrusted_model_generated_no_action_taken")
        if show_proposal:
            typer.echo("model_generated_answer_begin")
            typer.echo(_proposal_preview(outcome.proposal_text))
            typer.echo("model_generated_answer_end")
    if outcome.task.state == "failed":
        raise typer.Exit(1)


@task_app.command("cancel")
def task_cancel(
    task_id: str = typer.Argument(...),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Cancel unexecuted task/plan/steps; never undo successful writes."""
    try:
        store = _session_store()
        outcome = _session_runtime(policy_file).cancel_task(task_id, actor="cli")
        invocation = store.get_invocation_for_task(task_id)
    except (PolicyError, RuntimeStateError, AuditIntegrityError) as exc:
        typer.echo(f"task_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if invocation is not None:
        typer.echo(_invocation_summary(invocation))
    if outcome.plan is not None:
        typer.echo(_plan_summary(outcome.plan, outcome.steps))


@task_app.command("resume")
def task_resume(
    task_id: str = typer.Argument(...),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Resume a created task or explicitly continue a recoverable plan."""
    try:
        runtime = _session_runtime(policy_file)
        outcome = asyncio.run(runtime.resume_task(task_id))
    except (
        ConfigurationError,
        PolicyError,
        RuntimeStateError,
        AuditIntegrityError,
    ) as exc:
        typer.echo(f"task_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if outcome.skill_invocation is not None:
        typer.echo(_invocation_summary(outcome.skill_invocation))
    if outcome.task.state == "failed":
        raise typer.Exit(1)


@task_app.command("status")
def task_status(task_id: str = typer.Argument(...)) -> None:
    """Show task state and content-free hashes only."""
    task = _session_store().get_task(task_id)
    if task is None:
        typer.echo("task_error: not found", err=True)
        raise typer.Exit(1)
    typer.echo(_task_summary(task))
    try:
        delegations = _delegation_store().list_delegations(parent_task_id=task_id, limit=100)
        syntheses = _synthesis_store().list_syntheses(parent_task_id=task_id, limit=1)
        links = _task_link_store().list_links(task_id)
    except ValueError:
        return
    if delegations:
        typer.echo(f"delegations={len(delegations)}")
        typer.echo(delegation_summary(delegations[0]))
    if syntheses:
        typer.echo(synthesis_summary(syntheses[0]))
    if links:
        typer.echo(f"review_links={len(links)}")
        for link in links:
            typer.echo(f"link kind={link.kind} record_id={link.record_id}")


@task_app.command("timeline")
def task_timeline(
    task_id: str = typer.Argument(...),
    limit: int = typer.Option(20, min=1, max=50),
    after: str | None = typer.Option(None, "--after", help="Opaque cursor from a prior page."),
    show_details: bool = typer.Option(
        False, "--show-details", help="Print bounded hypotheses, conflicts and dissent."
    ),
) -> None:
    """Read-only review timeline; never runs specialists or mutates state."""
    try:
        database = default_database(load_settings(require_provider=False))
        tasks = SessionTaskStore(database)
        if not re.fullmatch(r"tsk_[0-9a-f]{32}", task_id):
            raise ValueError("invalid_task")
        task = tasks.get_task(task_id)
        if task is None:
            raise ValueError("task_not_found")
        session = tasks.get_session(task.session_id)
        page = build_timeline(
            task_id,
            tasks=tasks,
            links=SqliteTaskLinkStore(database),
            delegations=SqliteDelegationStore(database),
            syntheses=SqliteSynthesisStore(database),
            reviews=SqliteReviewRecordStore(database),
            resolver=LocalEvidenceResolver(
                database,
                session_id=task.session_id,
                project_id=session.project_id if session is not None else None,
                parent_task_id=task_id,
            ),
            limit=limit,
            after=after,
        )
    except (ValueError, TimelineError) as exc:
        code = getattr(exc, "code", None) or str(exc)
        typer.echo(f"timeline_error: {code}", err=True)
        raise typer.Exit(1) from None
    for entry in page.entries:
        typer.echo(_timeline_line(entry))
        if show_details:
            for hypothesis in entry.hypotheses:
                check = _proposal_preview(redact_text(hypothesis.discriminating_check))
                typer.echo(
                    f"  hypothesis rank={hypothesis.rank} "
                    f"confidence={hypothesis.confidence:.2f} check={check}"
                )
            for label, records in (("conflict", entry.conflicts), ("dissent", entry.dissent)):
                for conflict in records:
                    statement = _proposal_preview(redact_text(" | ".join(conflict.statements)))
                    typer.echo(
                        f"  {label} status={conflict.status} "
                        f"sources={','.join(conflict.sources)} statements={statement}"
                    )
    if page.next_cursor is not None:
        typer.echo(f"next_after={page.next_cursor}")


@task_app.command("list")
def task_list(
    session_id: str = typer.Argument(...),
    limit: int = typer.Option(50, min=1, max=1000),
) -> None:
    """List a session's tasks without goals or model text."""
    for task in _session_store().list_tasks(session_id, limit=limit):
        typer.echo(_task_summary(task))


@task_app.command("invoke-tool")
def task_invoke_tool(
    session_id: str = typer.Argument(...),
    call_json: str = typer.Option(
        ...,
        "--call-json",
        help="Strict JSON for one registered read-only tool call; never inferred from model text.",
    ),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Explicitly invoke one policy-gated read-only project tool."""
    try:
        call = parse_tool_call(call_json)
        runtime = _tool_runtime(session_id, policy_file)
        outcome = runtime.invoke_tool(session_id, call, actor="cli")
    except ToolRequestError:
        typer.echo("tool_error: invalid_or_unsafe_tool_call", err=True)
        raise typer.Exit(1) from None
    except (PolicyError, RuntimeStateError, AuditIntegrityError, OSError, ValueError) as exc:
        typer.echo(f"tool_error: {type(exc).__name__}", err=True)
        raise typer.Exit(1) from None

    result = outcome.tool
    typer.echo(
        f"task_id={outcome.task.task_id} state={outcome.task.state} "
        f"invocation_id={result.invocation_id} tool={result.tool} status={result.status} "
        f"output_sha256={result.output_sha256 or 'none'} output_bytes={result.output_bytes} "
        f"error_code={result.error_code or 'none'}"
    )
    if result.status != "success":
        raise typer.Exit(1)


@plan_app.command("run")
def plan_run(
    session_id: str = typer.Argument(...),
    goal: str = typer.Option(..., help="Task objective; never printed or audited raw."),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
    show_proposal: bool = typer.Option(
        False,
        help="Print the generated plan; it is untrusted and steps are policy-gated.",
    ),
) -> None:
    """Create a task, generate a strict plan and run its read-only steps."""
    try:
        runtime = _session_runtime(policy_file)
        task = runtime.create_task(session_id, goal, actor="cli")
        outcome = asyncio.run(runtime.run_plan(task.task_id))
    except (
        ConfigurationError,
        PolicyError,
        RuntimeStateError,
        AuditIntegrityError,
    ) as exc:
        typer.echo(f"plan_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if outcome.plan is not None:
        typer.echo(_plan_summary(outcome.plan, outcome.steps))
    if outcome.proposal_text is not None:
        typer.echo("plan=untrusted_model_generated_no_action_taken")
        if show_proposal:
            typer.echo("model_generated_plan_begin")
            typer.echo(_proposal_preview(outcome.proposal_text))
            typer.echo("model_generated_plan_end")
    if outcome.task.state == "failed":
        raise typer.Exit(1)


def _delegation_store() -> SqliteDelegationStore:
    return SqliteDelegationStore(default_database(load_settings(require_provider=False)))


def _task_link_store() -> SqliteTaskLinkStore:
    return SqliteTaskLinkStore(default_database(load_settings(require_provider=False)))


def _delegation_context(
    policy_file: Path | None,
) -> tuple[
    SqliteDelegationStore, SessionTaskStore, PolicyService, PolicyEngine, ModelGateway | None
]:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
    engine = PolicyEngine(selected)
    policy = PolicyService(engine, SqlitePolicyDecisionSink(database))
    gateway = (
        build_sqlite_gateway(settings, policy=policy)
        if settings.provider_config is not None
        else None
    )
    return SqliteDelegationStore(database), SessionTaskStore(database), policy, engine, gateway


def _echo_delegation(record: DelegationRecord) -> None:
    typer.echo(delegation_summary(record))


@delegation_app.command("run")
def delegation_run(
    parent_task_id: str = typer.Argument(...),
    role: str = typer.Option(..., "--role", help="One of the six specialist role names."),
    objective: str = typer.Option(..., "--objective", help="Bounded analysis objective."),
    project: list[str] = typer.Option([], "--project"),  # noqa: B008
    max_steps: int | None = typer.Option(None, min=1, max=40),
    max_tokens: int | None = typer.Option(None, min=1, max=200_000),
    deadline_seconds: int | None = typer.Option(None, min=1, max=3_600),
    skill: list[str] = typer.Option([], "--skill"),  # noqa: B008
    show_summary: bool = typer.Option(
        False, "--show-summary", help="Print the validated specialist summary (untrusted)."
    ),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Run one explicit, bounded specialist delegation for an existing parent task."""
    try:
        selected = get_role(role)
        constraints = DelegationConstraints(
            read_only=True,
            max_steps=max_steps if max_steps is not None else selected.limits.max_steps,
            max_tokens=max_tokens if max_tokens is not None else selected.limits.max_tokens,
            deadline_seconds=(
                deadline_seconds
                if deadline_seconds is not None
                else selected.limits.deadline_seconds
            ),
            allowed_skills=tuple(skill),
        )
        store, tasks, policy, engine, gateway = _delegation_context(policy_file)
        if gateway is None:
            raise DelegationError("provider_unavailable")
        outcome = asyncio.run(
            run_delegation(
                store,
                tasks,
                policy,
                engine,
                gateway,
                parent_task_id,
                role_name=role,
                objective=objective,
                project_scope=tuple(project),
                constraints=constraints,
            )
        )
    except (DelegationError, SpecialistError) as exc:
        typer.echo(f"delegation_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (
        ConfigurationError,
        PolicyError,
        AuditIntegrityError,
        RuntimeStateError,
    ) as exc:
        typer.echo(f"delegation_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    _echo_delegation(outcome.record)
    if show_summary and outcome.result is not None:
        typer.echo("specialist_summary_begin (untrusted model output)")
        typer.echo(_proposal_preview(redact_text(outcome.result.summary)))
        for item in outcome.result.hypotheses:
            check = _proposal_preview(redact_text(item.discriminating_check))
            typer.echo(
                f"hypothesis rank={item.rank} confidence={item.confidence:.2f} check={check}"
            )
        typer.echo("specialist_summary_end")


@delegation_app.command("status")
def delegation_status(delegation_id: str = typer.Argument(...)) -> None:
    """Show one delegation's safe lifecycle metadata."""
    try:
        _echo_delegation(_delegation_store().get_delegation(delegation_id))
    except ValueError as exc:
        typer.echo(f"delegation_error: {exc}", err=True)
        raise typer.Exit(1) from None


@delegation_app.command("list")
def delegation_list(
    parent_task: str | None = typer.Option(None, "--parent-task"),
    limit: int = typer.Option(50, min=1, max=100),
) -> None:
    """List delegation records without prompts or model output."""
    try:
        records = _delegation_store().list_delegations(parent_task_id=parent_task, limit=limit)
    except ValueError as exc:
        typer.echo(f"delegation_error: {exc}", err=True)
        raise typer.Exit(1) from None
    if not records:
        typer.echo("delegations=none")
        return
    for record in records:
        _echo_delegation(record)


@delegation_app.command("recover")
def delegation_recover(delegation_id: str = typer.Argument(...)) -> None:
    """Explicitly mark an orphaned run unverified; never resends the request."""
    try:
        _echo_delegation(recover_delegation(_delegation_store(), delegation_id))
    except ValueError as exc:
        typer.echo(f"delegation_error: {exc}", err=True)
        raise typer.Exit(1) from None


def _synthesis_store() -> SqliteSynthesisStore:
    return SqliteSynthesisStore(default_database(load_settings(require_provider=False)))


def _synthesis_context(
    policy_file: Path | None,
) -> tuple[
    SqliteSynthesisStore,
    SqliteDelegationStore,
    SessionTaskStore,
    PolicyService,
    ModelGateway | None,
]:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    selected = load_policy(policy_file) if policy_file is not None else load_default_policy()
    engine = PolicyEngine(selected)
    policy = PolicyService(engine, SqlitePolicyDecisionSink(database))
    gateway = (
        build_sqlite_gateway(settings, policy=policy)
        if settings.provider_config is not None
        else None
    )
    return (
        SqliteSynthesisStore(database),
        SqliteDelegationStore(database),
        SessionTaskStore(database),
        policy,
        gateway,
    )


def _echo_synthesis(record: SynthesisRecord) -> None:
    typer.echo(synthesis_summary(record))


@synthesis_app.command("run")
def synthesis_run(
    parent_task_id: str = typer.Argument(...),
    role: list[str] = typer.Option([], "--role"),  # noqa: B008
    summarize: bool = typer.Option(
        False, "--summarize", help="Add one bounded model overview through the gateway."
    ),
    summary_max_tokens: int = typer.Option(256, min=1, max=512),
    show_details: bool = typer.Option(
        False, "--show-details", help="Print bounded aggregated statements (untrusted)."
    ),
    show_summary: bool = typer.Option(False, "--show-summary"),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Explicitly synthesize one parent task's validated specialist results."""
    try:
        store, delegations, tasks, policy, gateway = _synthesis_context(policy_file)
        outcome = asyncio.run(
            synthesize_delegations(
                store,
                delegations,
                tasks,
                policy,
                parent_task_id,
                roles=tuple(role) if role else None,
                gateway=gateway,
                summarize=summarize,
                summary_max_tokens=summary_max_tokens,
            )
        )
    except (SynthesisError, ValueError) as exc:
        code = getattr(exc, "code", None) or str(exc)
        typer.echo(f"synthesis_error: {code}", err=True)
        raise typer.Exit(1) from None
    except (ConfigurationError, PolicyError, AuditIntegrityError) as exc:
        typer.echo(f"synthesis_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    _echo_synthesis(outcome.record)
    aggregate = outcome.aggregate
    if show_details and aggregate is not None:
        for evidence_item in aggregate.evidence:
            typer.echo(
                f"evidence ref={evidence_item.reference} "
                f"sources={','.join(evidence_item.sources)} "
                f"delegations={','.join(evidence_item.delegation_ids)}"
            )
        for hypothesis in aggregate.hypotheses:
            check = _proposal_preview(redact_text(hypothesis.discriminating_check))
            typer.echo(
                f"hypothesis rank={hypothesis.rank} confidence={hypothesis.confidence:.2f} "
                f"sources={','.join(hypothesis.sources)} check={check}"
            )
        for label, records in (("conflict", aggregate.conflicts), ("dissent", aggregate.dissent)):
            for conflict in records:
                statement = _proposal_preview(redact_text(" | ".join(conflict.statements)))
                typer.echo(
                    f"{label} kind={conflict.kind} sources={','.join(conflict.sources)} "
                    f"evidence={','.join(conflict.evidence_refs) or 'none'} "
                    f"statements={statement}"
                )
    if show_summary and outcome.summary is not None:
        typer.echo("synthesis_summary_begin (untrusted model output)")
        typer.echo(_proposal_preview(redact_text(outcome.summary)))
        typer.echo("synthesis_summary_end")


@synthesis_app.command("status")
def synthesis_status(synthesis_id: str = typer.Argument(...)) -> None:
    """Show one synthesis record's safe metadata."""
    try:
        _echo_synthesis(_synthesis_store().get_synthesis(synthesis_id))
    except ValueError as exc:
        typer.echo(f"synthesis_error: {exc}", err=True)
        raise typer.Exit(1) from None


@synthesis_app.command("list")
def synthesis_list(
    parent_task: str | None = typer.Option(None, "--parent-task"),
    limit: int = typer.Option(50, min=1, max=100),
) -> None:
    """List synthesis records without statements or model output."""
    try:
        records = _synthesis_store().list_syntheses(parent_task_id=parent_task, limit=limit)
    except ValueError as exc:
        typer.echo(f"synthesis_error: {exc}", err=True)
        raise typer.Exit(1) from None
    if not records:
        typer.echo("syntheses=none")
        return
    for record in records:
        _echo_synthesis(record)


@synthesis_app.command("recover")
def synthesis_recover(synthesis_id: str = typer.Argument(...)) -> None:
    """Explicitly mark an orphaned synthesis unverified; never resends a request."""
    try:
        _echo_synthesis(recover_synthesis(_synthesis_store(), synthesis_id))
    except ValueError as exc:
        typer.echo(f"synthesis_error: {exc}", err=True)
        raise typer.Exit(1) from None


def _integrity_gate(database: SqliteDatabase) -> None:
    try:
        require_integrity(database)
    except IntegrityError as exc:
        typer.echo(f"integrity_error: {exc.code}", err=True)
        raise typer.Exit(1) from None


@integrity_app.command("check")
def integrity_check(
    deep: bool = typer.Option(
        False, "--deep", help="Also run SQLite integrity and foreign-key checks."
    ),
    anchor: bool = typer.Option(
        False, "--anchor", help="Also verify the latest recorded external anchor."
    ),
) -> None:
    """Read-only integrity check; exits nonzero on failure and never repairs."""
    database = default_database(load_settings(require_provider=False))
    service = None
    if anchor:
        try:
            service = _anchor_service()
        except AnchorUnavailable:
            service = None
    report = check_integrity(database, deep=deep, anchor_service=service, anchor_requested=anchor)
    typer.echo(integrity_summary(report))
    for finding in report.findings:
        typer.echo(f"finding code={finding.code} severity={finding.severity}")
    if report.status == "failed":
        raise typer.Exit(1)


def _backup_failure(exc: Exception) -> None:
    code = getattr(exc, "code", None) or (
        "backup_io_error" if isinstance(exc, OSError) else "backup_failed"
    )
    typer.echo(f"backup_error: {code}", err=True)
    raise typer.Exit(1) from None


def _echo_verification(status: str, verification: object) -> None:
    typer.echo(
        f"backup status={status} "
        f"database_sha256={verification.database_sha256} "  # type: ignore[attr-defined]
        f"artifacts={verification.artifact_count} "  # type: ignore[attr-defined]
        f"audit_events={verification.audit_event_count} "  # type: ignore[attr-defined]
        f"migration_head={verification.migration_head}"  # type: ignore[attr-defined]
    )


@backup_app.command("create")
def backup_create(destination: Path = typer.Argument(...)) -> None:  # noqa: B008
    """Create one verified, private backup directory (never overwrites)."""
    settings = load_settings(require_provider=False)
    try:
        manifest = create_backup(default_database(settings), settings.data_dir, destination)
    except (BackupError, OSError) as exc:
        _backup_failure(exc)
    typer.echo(
        f"backup status=created database_sha256={manifest.database.sha256} "
        f"artifacts={len(manifest.artifacts)} audit_events={manifest.audit_event_count} "
        f"migration_head={manifest.migration_head}"
    )


@backup_app.command("verify")
def backup_verify(backup_dir: Path = typer.Argument(...)) -> None:  # noqa: B008
    """Verify manifest, hashes, SQLite integrity, foreign keys and audit continuity."""
    try:
        verification = verify_backup(backup_dir)
    except (BackupError, OSError) as exc:
        _backup_failure(exc)
    _echo_verification("verified", verification)


@backup_app.command("restore")
def backup_restore(
    backup_dir: Path = typer.Argument(...),  # noqa: B008
    destination: Path = typer.Argument(...),  # noqa: B008
    confirm: bool = typer.Option(
        False, "--confirm", help="Required explicit confirmation of the restore."
    ),
) -> None:
    """Restore into a new destination after full verification (never overwrites)."""
    if not confirm:
        typer.echo("backup_error: restore_confirmation_required", err=True)
        raise typer.Exit(1)
    settings = load_settings(require_provider=False)
    try:
        verification = restore_backup(backup_dir, destination, live_data_dir=settings.data_dir)
    except (BackupError, OSError) as exc:
        _backup_failure(exc)
    _echo_verification("restored", verification)


@backup_app.command("drill")
def backup_drill(
    backup_dir: Path = typer.Argument(...),  # noqa: B008
    report: Path | None = typer.Option(  # noqa: B008
        None, "--report", help="Optional private JSON report path (never overwrites)."
    ),
) -> None:
    """Isolated restore drill: never touches the live database or repairs evidence."""
    settings = load_settings(require_provider=False)
    try:
        result = run_restore_drill(backup_dir, live_data_dir=settings.data_dir)
        if report is not None:
            write_drill_report(report, result)
    except (BackupError, OSError) as exc:
        _backup_failure(exc)
    typer.echo(
        f"drill status={result.status} database_sha256={result.database_sha256} "
        f"artifacts={result.artifact_count} audit_events={result.audit_event_count} "
        f"migration_head={result.migration_head} duration_ms={result.duration_ms}"
    )


def _verification_run_line(record: VerificationRunRecord) -> str:
    coverage = record.coverage
    limitations = (
        ",".join(coverage.limitations) if coverage is not None and coverage.limitations else "none"
    )
    truncated = str(coverage.truncated).lower() if coverage is not None else "unknown"
    return " ".join(
        (
            f"run_id={record.run_id}",
            f"project_id={record.project_id}",
            f"scanner={record.scanner_id}",
            f"status={record.status}",
            f"reason={record.reason_code or 'none'}",
            f"findings={record.finding_count}",
            f"scanned_files={coverage.scanned_files if coverage is not None else 'unknown'}",
            f"skipped_files={coverage.skipped_files if coverage is not None else 'unknown'}",
            f"coverage_truncated={truncated}",
            f"limitations={limitations}",
        )
    )


@app.command("verify")
def verify(
    project_id: str = typer.Argument(...),
    scanner: str = typer.Option("gitleaks", "--scanner"),
    principal: str = typer.Option("agent:eis.primary", "--principal"),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
    timeout_seconds: int = typer.Option(300, min=1, max=3600),
) -> None:
    """Run one fixed, digest-verified scanner for a registered project only."""
    if scanner not in {
        "gitleaks",
        "semgrep",
        "osv-scanner",
        "trivy",
        "pytest",
        "node",
        "java",
        "flutter",
        "container",
    }:
        typer.echo("verification_error: scanner_unsupported", err=True)
        raise typer.Exit(1)
    rules_path: str | None = None
    rules_digest: str | None = None
    database_path: str | None = None
    database_digest: str | None = None
    dockerfile_path: str | None = None
    dockerfile_digest: str | None = None
    base_image: str | None = None
    if scanner == "semgrep":
        executable = os.environ.get("EIS_SEMGREP_PATH")
        approved = os.environ.get("EIS_SEMGREP_SHA256")
        rules_path = os.environ.get("EIS_SEMGREP_RULES")
        rules_digest = os.environ.get("EIS_SEMGREP_RULES_SHA256")
        if not executable or not approved or not rules_path or not rules_digest:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "osv-scanner":
        executable = os.environ.get("EIS_OSV_SCANNER_PATH")
        approved = os.environ.get("EIS_OSV_SCANNER_SHA256")
        database_path = os.environ.get("EIS_OSV_DATABASE")
        database_digest = os.environ.get("EIS_OSV_DATABASE_SHA256")
        if not executable or not approved or not database_path or not database_digest:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "trivy":
        executable = os.environ.get("EIS_TRIVY_PATH")
        approved = os.environ.get("EIS_TRIVY_SHA256")
        database_path = os.environ.get("EIS_TRIVY_DATABASE")
        database_digest = os.environ.get("EIS_TRIVY_DATABASE_SHA256")
        if not executable or not approved or not database_path or not database_digest:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "pytest":
        executable = os.environ.get("EIS_PYTEST_PYTHON")
        approved = os.environ.get("EIS_PYTEST_PYTHON_SHA256")
        if not executable or not approved:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "node":
        executable = os.environ.get("EIS_NODE_PATH")
        approved = os.environ.get("EIS_NODE_SHA256")
        if not executable or not approved:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "flutter":
        executable = os.environ.get("EIS_FLUTTER_PATH")
        approved = os.environ.get("EIS_FLUTTER_SHA256")
        if not executable or not approved:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "container":
        executable = os.environ.get("EIS_CONTAINER_PATH")
        approved = os.environ.get("EIS_CONTAINER_SHA256")
        dockerfile_path = os.environ.get("EIS_CONTAINER_DOCKERFILE")
        dockerfile_digest = os.environ.get("EIS_CONTAINER_DOCKERFILE_SHA256")
        base_image = os.environ.get("EIS_CONTAINER_BASE_IMAGE")
        if (
            not executable
            or not approved
            or not dockerfile_path
            or not dockerfile_digest
            or not base_image
        ):
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    elif scanner == "java":
        executable = os.environ.get("EIS_JAVA_PATH")
        approved = os.environ.get("EIS_JAVA_SHA256")
        rules_path = os.environ.get("EIS_JAVA_LAUNCHER_JAR")
        rules_digest = os.environ.get("EIS_JAVA_LAUNCHER_JAR_SHA256")
        if not executable or not approved or not rules_path or not rules_digest:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    else:
        executable = os.environ.get("EIS_GITLEAKS_PATH")
        approved = os.environ.get("EIS_GITLEAKS_SHA256")
        if not executable or not approved:
            typer.echo("verification_error: scanner_unavailable", err=True)
            raise typer.Exit(1)
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    roots = {
        record.project_id: Path(record.root_path) for record in _project_root_store(settings).list()
    }
    if project_id not in roots:
        typer.echo("verification_error: project_not_registered", err=True)
        raise typer.Exit(1)
    policy = _skill_policy(policy_file)[0]
    gateway = ExecutionGateway(
        project_roots=roots,
        trusted_projects=frozenset(),
        backup_dir=settings.data_dir / "backups",
        policy=policy,
        approvals=ApprovalStore(database),
        integrity=AuditChainStore(database),
    )
    config = GitleaksConfig(
        executable=Path(executable),
        approved_sha256=approved,
        timeout_seconds=timeout_seconds,
    )
    store = SqliteVerificationStore(database)
    try:
        if scanner == "semgrep":
            assert rules_path is not None and rules_digest is not None
            with VerifiedScanner(Path(rules_path), rules_digest) as verified_rules:
                staged_rules = verified_rules.stage()
                verifier = ScannerVerifier(
                    runner_factory=staged_semgrep_runner_factory(gateway, config, staged_rules),
                    policy=policy,
                    store=store,
                    config=config,
                    normalizer=semgrep_normalizer,
                    scanner_id="semgrep",
                    profile_id="semgrep",
                )
                record = verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "osv-scanner":
            assert database_path is not None and database_digest is not None
            with VerifiedDatabase(Path(database_path), database_digest) as staged_database:
                verifier = ScannerVerifier(
                    runner_factory=staged_osv_runner_factory(gateway, config, staged_database),
                    policy=policy,
                    store=store,
                    config=config,
                    normalizer=osv_normalizer(Path(database_path)),
                    scanner_id="osv-scanner",
                    profile_id="osv-scanner",
                )
                record = verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "trivy":
            assert database_path is not None and database_digest is not None
            with VerifiedDatabase(Path(database_path), database_digest) as staged_database:
                verifier = ScannerVerifier(
                    runner_factory=staged_trivy_runner_factory(gateway, config, staged_database),
                    policy=policy,
                    store=store,
                    config=config,
                    normalizer=trivy_normalizer(Path(database_path)),
                    scanner_id="trivy",
                    profile_id="trivy",
                )
                record = verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "pytest":
            assert executable is not None and approved is not None
            pytest_verifier = PytestVerifier(
                runner_factory=lambda exe, report_path: GatewayProfileRunner(
                    gateway,
                    pytest_profile(
                        PytestConfig(
                            executable=exe,
                            approved_sha256=approved,
                            timeout_seconds=timeout_seconds,
                        ),
                        report_path,
                    ),
                ),
                policy=policy,
                store=store,
                config=PytestConfig(
                    executable=Path(executable),
                    approved_sha256=approved,
                    timeout_seconds=timeout_seconds,
                ),
            )
            record = pytest_verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "node":
            assert executable is not None and approved is not None
            node_verifier = PytestVerifier(
                runner_factory=lambda exe, report_path: GatewayProfileRunner(
                    gateway,
                    node_test_profile(
                        NodeTestConfig(
                            executable=exe,
                            approved_sha256=approved,
                            timeout_seconds=timeout_seconds,
                        ),
                        report_path,
                    ),
                ),
                policy=policy,
                store=store,
                config=PytestConfig(
                    executable=Path(executable),
                    approved_sha256=approved,
                    timeout_seconds=timeout_seconds,
                ),
                runner_kind="node-test",
            )
            record = node_verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "java":
            assert executable is not None and approved is not None
            assert rules_path is not None and rules_digest is not None
            with VerifiedScanner(Path(rules_path), rules_digest) as verified_jar:
                staged_jar = verified_jar.stage()
                java_verifier = PytestVerifier(
                    runner_factory=lambda exe, reports_dir: GatewayProfileRunner(
                        gateway,
                        java_test_profile(
                            JavaTestConfig(
                                executable=exe,
                                approved_sha256=approved,
                                launcher_jar=staged_jar,
                                launcher_jar_sha256=rules_digest,
                                timeout_seconds=timeout_seconds,
                            ),
                            reports_dir,
                        ),
                    ),
                    policy=policy,
                    store=store,
                    config=PytestConfig(
                        executable=Path(executable),
                        approved_sha256=approved,
                        timeout_seconds=timeout_seconds,
                    ),
                    runner_kind="java-test",
                )
                record = java_verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "container":
            assert executable is not None and approved is not None
            assert dockerfile_path is not None and dockerfile_digest is not None
            assert base_image is not None
            dockerfile = Path(dockerfile_path)
            try:
                verified_dockerfile = verify_scanner_binary(dockerfile, dockerfile_digest)
            except VerificationError as exc:
                typer.echo(f"verification_error: {exc.code}", err=True)
                raise typer.Exit(1) from None
            if dockerfile.parent.resolve() != roots[project_id].resolve():
                typer.echo("verification_error: invalid_dockerfile_root", err=True)
                raise typer.Exit(1)
            container_config = ContainerBuildConfig(
                executable=Path(executable),
                approved_sha256=approved,
                dockerfile=dockerfile,
                dockerfile_sha256=verified_dockerfile,
                base_image=base_image,
                timeout_seconds=timeout_seconds,
            )
            container_verifier = PytestVerifier(
                runner_factory=lambda _exe, iidfile: GatewayProfileRunner(
                    gateway, container_build_profile(container_config, iidfile)
                ),
                policy=policy,
                store=store,
                config=PytestConfig(
                    executable=Path(executable),
                    approved_sha256=approved,
                    timeout_seconds=timeout_seconds,
                ),
                runner_kind="container-build",
            )
            record = container_verifier.run(project_id, principal=principal, actor="cli")
        elif scanner == "flutter":
            assert executable is not None and approved is not None
            flutter_verifier = PytestVerifier(
                runner_factory=lambda exe, _report: GatewayProfileRunner(
                    gateway,
                    flutter_test_profile(
                        GitleaksConfig(
                            executable=exe,
                            approved_sha256=approved,
                            timeout_seconds=timeout_seconds,
                        )
                    ),
                ),
                policy=policy,
                store=store,
                config=PytestConfig(
                    executable=Path(executable),
                    approved_sha256=approved,
                    timeout_seconds=timeout_seconds,
                ),
                runner_kind="flutter-test",
            )
            record = flutter_verifier.run(project_id, principal=principal, actor="cli")
        else:
            verifier = ScannerVerifier(
                runner_factory=staged_gitleaks_runner_factory(gateway, config),
                policy=policy,
                store=store,
                config=config,
            )
            record = verifier.run(project_id, principal=principal, actor="cli")
    except AuditIntegrityError:
        typer.echo("verification_error: audit_integrity_failure", err=True)
        raise typer.Exit(1) from None
    except VerificationError as exc:
        typer.echo(f"verification_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(_verification_run_line(record))
    if scanner in {"pytest", "node", "java", "flutter", "container"}:
        tests = store.get_test_results(record.run_id)
        if tests is not None:
            typer.echo(
                f"tests total={tests.total} passed={tests.passed} failed={tests.failed} "
                f"errors={tests.errors} skipped={tests.skipped} "
                f"duration_ms={tests.duration_ms}"
            )
        # Only real, complete passing test evidence counts as a pass.
        passed = record.status == "completed" and record.reason_code == "tests_passed"
    else:
        limitations = set(record.coverage.limitations) if record.coverage is not None else set()
        blocking = {
            "osv_database_stale",
            "osv_database_freshness_unknown",
            "osv_unsupported_ecosystem",
            "osv_no_manifests",
            "semgrep_errors",
            "scanner_output_truncated",
            "trivy_database_stale",
            "trivy_database_freshness_unknown",
            "trivy_unsupported_ecosystem",
            "trivy_no_targets",
        }
        passed = (
            record.status == "completed"
            and record.coverage is not None
            and not record.coverage.truncated
            and not (limitations & blocking)
        )
    typer.echo(f"pass={str(passed).lower()}")
    if not passed:
        raise typer.Exit(1)


@app.command("findings")
def findings(
    project_id: str | None = typer.Option(None, "--project-id"),
    limit: int = typer.Option(50, min=1, max=100),
) -> None:
    """Safe findings and run summaries; no raw scanner output or secrets."""
    store = SqliteVerificationStore(default_database(load_settings(require_provider=False)))
    try:
        runs = store.list_runs(project_id=project_id, limit=limit)
    except ValueError as exc:
        typer.echo(f"verification_error: {exc}", err=True)
        raise typer.Exit(1) from None
    if not runs:
        typer.echo("verification_runs=none")
        return
    shown = 0
    for run in runs:
        typer.echo(_verification_run_line(run))
        if run.status != "completed":
            continue
        for finding in store.list_findings(run.run_id, limit=20):
            shown += 1
            typer.echo(
                f"  finding fingerprint={finding.fingerprint} severity={finding.severity} "
                f"rule={finding.rule_id} file={finding.file_path} line={finding.line} "
                f"title={finding.title} evidence={finding.evidence_ref}"
            )
    typer.echo(f"verification_runs={len(runs)} findings_shown={shown}")


@app.command("run-status")
def run_status(
    run_id: str = typer.Argument(...),
    recover: bool = typer.Option(
        False, "--recover", help="Explicitly mark an interrupted run unverified (never reruns)."
    ),
) -> None:
    """One verification run's safe status; --recover never executes a scanner."""
    store = SqliteVerificationStore(default_database(load_settings(require_provider=False)))
    try:
        record = (
            store.recover_unverified(run_id, actor="user") if recover else store.get_run(run_id)
        )
    except ValueError as exc:
        typer.echo(f"verification_error: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(_verification_run_line(record))


def _verification_report(
    project_id: str, assessed_commit: str | None, *, include_findings: bool
) -> tuple[VerificationReport, AcceptedRiskStore]:
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    risks = AcceptedRiskStore(database)
    report = build_report(
        SqliteVerificationStore(database),
        risks,
        project_id,
        assessed_commit=assessed_commit,
        include_findings=include_findings,
    )
    return report, risks


@app.command("report")
def report(
    kind: str = typer.Argument(...),
    project_id: str = typer.Argument(...),
    commit: str | None = typer.Option(None, "--commit"),
) -> None:
    """Print an evidence-linked security or readiness report (metadata only)."""
    if kind not in {"security", "readiness"}:
        typer.echo("report_error: unsupported_kind", err=True)
        raise typer.Exit(1)
    try:
        built, _risks = _verification_report(
            project_id, commit, include_findings=kind == "security"
        )
    except (ReportError, AuditIntegrityError) as exc:
        typer.echo(f"report_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"project_id={built.project_id} report={kind}")
    typer.echo(
        f"assessed_commit={built.assessed_commit} "
        f"commit_disclosed={str(built.commit_disclosed).lower()}"
    )
    for item in built.items:
        typer.echo(f"item={item.key} state={item.state} run_id={item.run_id or 'none'}")
    typer.echo(f"coverage={','.join(built.coverage) or 'none'}")
    typer.echo(f"untested={','.join(built.untested) or 'none'}")
    typer.echo(f"limitations={','.join(built.limitations) or 'none'}")
    typer.echo(f"accepted_risk_count={built.accepted_risk_count}")
    typer.echo(
        "severity_counts="
        + ",".join(
            f"{name}={built.severity_counts[name]}" for name in sorted(built.severity_counts)
        )
    )
    typer.echo(f"finding_total={built.finding_total}")


@app.command("risk-accept")
def risk_accept(
    project_id: str = typer.Argument(...),
    item_key: str = typer.Argument(...),
    rationale: str = typer.Option(..., "--rationale"),
    approver: str = typer.Option(..., "--approver"),
    expires_in_hours: int = typer.Option(..., min=1, max=8760),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Record an explicit, expiring accepted risk under project.risk_accept policy."""
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    policy = _skill_policy(policy_file)[0]
    now = int(time.time() * 1000)
    try:
        risk = AcceptedRiskStore(database).accept(
            project_id,
            item_key,
            rationale=rationale,
            approver=approver,
            expires_at=now + expires_in_hours * 60 * 60 * 1000,
            policy=policy,
            now_ms=now,
        )
    except (ReportError, AuditIntegrityError) as exc:
        typer.echo(f"report_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"risk_id={risk.risk_id} project_id={risk.project_id} item={risk.item_key} "
        f"approver={risk.approver} expires_at={risk.expires_at} audit_seq={risk.audit_seq}"
    )


@app.command("risks")
def risks(project_id: str = typer.Argument(...)) -> None:
    """List accepted risks for one project (local operator view only)."""
    try:
        entries = AcceptedRiskStore(
            default_database(load_settings(require_provider=False))
        ).list_all(project_id)
    except ReportError as exc:
        typer.echo(f"report_error: {exc}", err=True)
        raise typer.Exit(1) from None
    for entry in entries:
        typer.echo(
            f"risk_id={entry.risk_id} item={entry.item_key} approver={entry.approver} "
            f"expires_at={entry.expires_at} rationale={entry.rationale}"
        )
    typer.echo(f"accepted_risks={len(entries)}")


@app.command("export")
def export(
    project_id: str = typer.Argument(...),
    preview: bool = typer.Option(False, "--preview"),
    commit: str | None = typer.Option(None, "--commit"),
) -> None:
    """Metadata-only C2 export preview; export itself requires explicit approval."""
    try:
        built, _risks = _verification_report(project_id, commit, include_findings=True)
    except (ReportError, AuditIntegrityError) as exc:
        typer.echo(f"report_error: {getattr(exc, 'code', str(exc))}", err=True)
        raise typer.Exit(1) from None
    if not preview:
        typer.echo("export_error: c2_approval_required", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(export_preview(built), sort_keys=True))


@app.command("readiness-items")
def readiness_items() -> None:
    """List the canonical readiness checker keys."""
    for key in READINESS_ITEMS:
        typer.echo(key)


@role_app.command("list")
def role_list() -> None:
    """List the six versioned specialist roles and their ceilings."""
    for role in list_roles():
        typer.echo(
            f"{role.name} version={role.version} principal={role.principal} "
            f"capabilities={','.join(role.permitted_capabilities)} "
            f"max_steps={role.limits.max_steps} max_tokens={role.limits.max_tokens} "
            f"deadline_seconds={role.limits.deadline_seconds} "
            f"max_child_tasks={role.limits.max_child_tasks}"
        )


@role_app.command("show")
def role_show(name: str = typer.Argument(...)) -> None:
    """Show one bounded role configuration."""
    try:
        role = get_role(name)
    except SpecialistError as exc:
        typer.echo(f"role_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"name={role.name} version={role.version} principal={role.principal}")
    typer.echo(f"purpose={role.purpose}")
    typer.echo(f"capabilities={','.join(role.permitted_capabilities)}")
    typer.echo(
        f"limits depth={role.limits.max_depth} children={role.limits.max_child_tasks} "
        f"steps={role.limits.max_steps} tokens={role.limits.max_tokens} "
        f"deadline_seconds={role.limits.deadline_seconds}"
    )


@role_app.command("validate")
def role_validate(name: str = typer.Argument(...)) -> None:
    """Validate one role configuration without printing instructions."""
    try:
        role = get_role(name)
    except SpecialistError as exc:
        typer.echo(f"role_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"role={role.name} version={role.version} valid=true")


@app.command("ask")
def ask(
    goal: str = typer.Argument(..., help="Task objective; it is stored locally."),
    session_id: str | None = typer.Option(None, help="Resume an existing session."),
    project_id: str | None = typer.Option(None, help="Registered project ID for a new session."),
    fake: bool = typer.Option(False, "--fake", help="Use a deterministic local smoke response."),
    role: str | None = typer.Option(
        None, "--role", help="Run as one of the six specialist roles (guidance only)."
    ),
    delegate: bool = typer.Option(
        False,
        "--delegate",
        help="Opt in to automatic specialist review at the human-review boundary.",
    ),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Submit one bounded task plan; --fake makes no model-provider request."""
    try:
        selected_role = get_role(role) if role is not None else None
        runtime = _session_runtime(policy_file, fake_provider=fake)
        if session_id is None:
            session = runtime.create_session(title="CLI ask", project_id=project_id, actor="cli")
            selected_session = session.session_id
        else:
            existing_session = runtime.get_session(session_id)
            if existing_session is None:
                raise RuntimeStateError("session not found")
            if project_id is not None and project_id != existing_session.project_id:
                raise RuntimeStateError("project ID does not match the selected session")
            selected_session = session_id
        task = runtime.create_task(
            selected_session,
            goal,
            actor="cli",
            principal=selected_role.principal if selected_role is not None else None,
        )
        outcome = asyncio.run(runtime.run_plan(task.task_id, delegate=delegate))
    except SpecialistError as exc:
        typer.echo(f"role_error: {exc.code}", err=True)
        raise typer.Exit(1) from None
    except (
        ConfigurationError,
        PolicyError,
        RuntimeStateError,
        AuditIntegrityError,
        typer.BadParameter,
    ) as exc:
        typer.echo(f"ask_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"session_id={selected_session}")
    if selected_role is not None:
        typer.echo(f"role={selected_role.name} principal={selected_role.principal}")
    if outcome.specialist_review is not None:
        review = outcome.specialist_review
        roles = ",".join(review.roles) or "none"
        typer.echo(f"specialist_review roles={roles}")
        if review.failed_roles:
            codes = ",".join(f"{name}:{code}" for name, code in review.failed_roles)
            typer.echo(f"specialist_review_failed {codes}")
        if review.synthesis is not None:
            typer.echo(synthesis_summary(review.synthesis.record))
    elif outcome.specialist_error is not None:
        typer.echo(f"specialist_review=failed code={outcome.specialist_error}")
    typer.echo(_task_summary(outcome.task))
    if outcome.approval_id is not None:
        typer.echo(
            f"approval_required approval_id={outcome.approval_id} digest={outcome.approval_digest}"
        )
    if outcome.task.state == "failed":
        raise typer.Exit(1)


@plan_app.command("resume")
def plan_resume(
    task_id: str = typer.Argument(...),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Explicitly resume an interrupted, bounded read-only task plan."""
    try:
        outcome = asyncio.run(_session_runtime(policy_file).resume_plan(task_id))
    except (ConfigurationError, PolicyError, RuntimeStateError, AuditIntegrityError) as exc:
        typer.echo(f"plan_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if outcome.plan is not None:
        typer.echo(
            f"plan_id={outcome.plan.plan_id} state={outcome.plan.state} "
            f"stop_reason={outcome.plan.stop_reason or 'none'}"
        )
    if outcome.task.state == "failed":
        raise typer.Exit(1)


@plan_app.command("continue-review")
def plan_continue_review(
    task_id: str = typer.Argument(...),
    step_ref: str = typer.Argument(..., help="Blocked human-review step reference."),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Continue a strictly validated human-review step; grants no permission."""
    try:
        outcome = asyncio.run(
            _session_runtime(policy_file).continue_plan_review(task_id, step_ref, actor="cli")
        )
    except (ConfigurationError, PolicyError, RuntimeStateError, AuditIntegrityError) as exc:
        typer.echo(f"plan_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(_task_summary(outcome.task))
    if outcome.plan is not None:
        typer.echo(_plan_summary(outcome.plan, outcome.steps))
    if outcome.task.state == "failed":
        raise typer.Exit(1)


@plan_app.command("show")
def plan_show(plan_id: str = typer.Argument(...)) -> None:
    """Show plan identity, state and hashes; no goals, arguments or results."""
    plan = _plan_store().get_plan(plan_id)
    if plan is None:
        typer.echo("plan_error: not found", err=True)
        raise typer.Exit(1)
    typer.echo(_plan_summary(plan, _plan_store().list_steps(plan_id)))


@plan_app.command("steps")
def plan_steps(plan_id: str = typer.Argument(...)) -> None:
    """List ordered step statuses without arguments, content or results."""
    store = _plan_store()
    if store.get_plan(plan_id) is None:
        typer.echo("plan_error: not found", err=True)
        raise typer.Exit(1)
    for step in store.list_steps(plan_id):
        typer.echo(
            f"{step.step_index} ref={step.step_ref} tool={step.tool} status={step.status} "
            f"depends_on={','.join(step.depends_on) or 'none'} "
            f"policy_decision_id={step.policy_decision_id or 'none'} "
            f"output_sha256={step.output_sha256 or 'none'} "
            f"error_code={step.error_code or 'none'}"
        )


@app.command("policy-decisions")
def policy_decisions(limit: int = typer.Option(50, min=1, max=1000)) -> None:
    """List content-free persisted policy decisions."""
    database = default_database(load_settings(require_provider=False))
    for item in PolicyDecisionStore(database).list(limit=limit):
        typer.echo(
            f"{item.decision_id} effect={item.effect} principal={item.principal} "
            f"action={item.action} resource={item.resource} reason={item.reason} "
            f"rule_id={item.rule_id} policy_version={item.policy_version}"
        )


@approval_app.command("propose-write")
def approval_propose_write(
    project_id: str = typer.Option(...),
    root: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True),  # noqa: B008
    path: str = typer.Option(..., help="Project relative POSIX file path."),
    content_file: Path = typer.Argument(..., exists=True, dir_okay=False, resolve_path=True),  # noqa: B008
    policy_file: Path | None = typer.Option(None, exists=True, dir_okay=False, resolve_path=True),  # noqa: B008
    on_behalf_of: str = typer.Option("agent:eis.primary"),
    summary: str = typer.Option(...),
) -> None:
    """Create a pending approval from a UTF-8 proposed content file."""
    try:
        content = content_file.read_text(encoding="utf-8")
        record = _execution_gateway(root, project_id, policy_file).propose_write(
            project_id=project_id,
            relative_path=path,
            new_content=content,
            on_behalf_of=on_behalf_of,
            summary=summary,
        )
    except (
        OSError,
        UnicodeError,
        PolicyError,
        ApprovalError,
        ExecutionDenied,
        AuditIntegrityError,
    ) as exc:
        typer.echo(f"approval_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"approval_id={record.approval_id} status={record.status} digest={record.request_digest}"
    )


@approval_app.command("list")
def approval_list() -> None:
    """List pending approvals without displaying proposed content."""
    database = default_database(load_settings(require_provider=False))
    for record in ApprovalStore(database).list_pending():
        typer.echo(
            f"{record.approval_id} status={record.status} resource={record.resource} "
            f"summary={record.summary!r} expires_at_ms={record.expires_at_ms} "
            f"digest={record.request_digest}"
        )


def _approval_record(approval_id: str) -> ApprovalRecord:
    record = ApprovalStore(default_database(load_settings(require_provider=False))).get(approval_id)
    if record is None:
        typer.echo("approval_error: not found", err=True)
        raise typer.Exit(1)
    return record


def _echo_review(review: ApprovalReview) -> None:
    typer.echo(review.summary_line())


@approval_app.command("show")
def approval_show(approval_id: str = typer.Argument(...)) -> None:
    """Private-by-default review summary; use `approval review` for target material."""
    record = _approval_record(approval_id)
    _echo_review(build_approval_review(record))
    if record.decision_note:
        typer.echo(f"decision_note={record.decision_note}")


@approval_app.command("review")
def approval_review(
    approval_id: str = typer.Argument(...),
    full_diff: bool = typer.Option(
        False, "--full-diff", help="Print the full stored diff instead of the bounded preview."
    ),
) -> None:
    """Explicit local review of the exact target and a bounded diff."""
    record = _approval_record(approval_id)
    review = build_approval_review(record)
    _echo_review(review)
    typer.echo(f"target={record.resource}")
    if record.action == "skill.install":
        _echo_skill_activation_approval(record)
        return
    diff, truncated = bounded_diff(record)
    typer.echo(f"diff_truncated={str(truncated and not full_diff).lower()}")
    typer.echo("--- diff ---")
    typer.echo((record.diff_text or "") if full_diff else diff)


@approval_app.command("grant")
def approval_grant(
    approval_id: str = typer.Argument(...),
    digest: str = typer.Option(...),
    reason: str = typer.Option("", "--reason"),
    policy_file: Path | None = typer.Option(  # noqa: B008
        None, "--policy-file", exists=True, dir_okay=False, resolve_path=True
    ),
) -> None:
    """Grant only after comparing the supplied digest with `approval show`."""
    database = default_database(load_settings(require_provider=False))
    _integrity_gate(database)
    record = ApprovalStore(database).get(approval_id)
    if record is None:
        typer.echo("approval_error: not found", err=True)
        raise typer.Exit(1)
    if digest != record.request_digest:
        typer.echo("approval_error: digest mismatch", err=True)
        raise typer.Exit(1)
    review = build_approval_review(record)
    try:
        require_review_ready(review)
    except ApprovalError as exc:
        typer.echo(f"approval_error: {exc}", err=True)
        raise typer.Exit(1) from None
    if record.action == "skill.install":
        _echo_skill_activation_approval(record)
        if not typer.confirm(
            f"Grant this exact A5 executable skill activation? digest={record.request_digest}"
        ):
            raise typer.Exit(1)
        try:
            packages, approvals, service, engine = _skill_activation_context(policy_file)
            updated = approve_skill_activation_approval(
                packages,
                approvals,
                service,
                engine,
                approval_id,
                digest,
                reason=reason,
            )
        except (SkillActivationError, ApprovalError, PolicyError, IncidentError, OSError) as exc:
            code = getattr(exc, "code", None) or (
                "policy_invalid" if isinstance(exc, PolicyError) else str(exc)
            )
            typer.echo(f"approval_error: {code}", err=True)
            raise typer.Exit(1) from None
        except AuditIntegrityError:
            typer.echo("approval_error: audit_integrity_failure", err=True)
            raise typer.Exit(1) from None
        typer.echo(f"approval_id={updated.approval_id} status={updated.status}")
        return
    _echo_review(review)
    typer.echo(f"target={record.resource}")
    diff, truncated = bounded_diff(record)
    typer.echo(f"diff_truncated={str(truncated).lower()}")
    typer.echo("--- diff ---")
    typer.echo(diff)
    if not typer.confirm(
        f"Grant this exact {record.risk_class} {record.action}? digest={record.request_digest}"
    ):
        raise typer.Exit(1)
    project_id, _ = _approval_project_path(record.resource)
    try:
        updated = _execution_gateway(_approval_root(record), project_id).grant(
            approval_id, confirmed_digest=digest
        )
    except (
        PolicyError,
        ApprovalError,
        ExecutionDenied,
        AuditIntegrityError,
        RuntimeStateError,
    ) as exc:
        typer.echo(f"approval_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"approval_id={updated.approval_id} status={updated.status}")


@approval_app.command("reject")
def approval_reject(
    approval_id: str = typer.Argument(...),
    digest: str = typer.Option(...),
    reason: str = typer.Option(""),
) -> None:
    """Reject a pending approval bound to its displayed digest."""
    database = default_database(load_settings(require_provider=False))
    _integrity_gate(database)
    store = ApprovalStore(database)
    record = store.get(approval_id)
    if record is None:
        typer.echo("approval_error: not found", err=True)
        raise typer.Exit(1)
    if record.action == "skill.install":
        try:
            updated = store.decide(approval_id, grant=False, confirmed_digest=digest, reason=reason)
        except (ApprovalError, AuditIntegrityError) as exc:
            typer.echo(f"approval_error: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(
            f"approval_id={updated.approval_id} status={updated.status} "
            "task_id=none task_state=none"
        )
        return
    project_id, _ = _approval_project_path(record.resource)
    try:
        updated = _execution_gateway(_approval_root(record), project_id).reject(
            approval_id, confirmed_digest=digest, reason=reason
        )
        failed_task = (
            _session_store().fail_task_after_approval_rejection(record.task_id, approval_id)
            if record.task_id is not None
            else None
        )
    except (PolicyError, ApprovalError, ExecutionDenied, AuditIntegrityError) as exc:
        typer.echo(f"approval_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    except RuntimeStateError as exc:
        typer.echo(f"approval_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"approval_id={updated.approval_id} status={updated.status} "
        f"task_id={failed_task.task_id if failed_task is not None else 'none'} "
        f"task_state={failed_task.state if failed_task is not None else 'none'}"
    )


@approval_app.command("execute")
def approval_execute(
    approval_id: str = typer.Argument(...),
    digest: str = typer.Option(...),
    root: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True),  # noqa: B008
    policy_file: Path | None = typer.Option(None, exists=True, dir_okay=False, resolve_path=True),  # noqa: B008
) -> None:
    """Apply one already approved write after rechecking policy and file hashes."""
    sessions = _session_store()
    database = default_database(load_settings(require_provider=False))
    _integrity_gate(database)
    approvals = ApprovalStore(database)
    record = approvals.get(approval_id)
    if record is None:
        typer.echo("approval_error: not found", err=True)
        raise typer.Exit(1)
    if record.action == "skill.install":
        typer.echo("execution_error: approval_is_skill_activation", err=True)
        raise typer.Exit(1)
    if record.status == "consumed":
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not hmac.compare_digest(
            digest, record.request_digest
        ):
            typer.echo("execution_error: digest_mismatch", err=True)
            raise typer.Exit(1)
        if record.task_id is None:
            typer.echo("execution_error: approval was already consumed", err=True)
            raise typer.Exit(1)
        if approvals.successful_execution(approval_id) is None:
            if record.task_id is not None:
                try:
                    sessions.fail_task_after_approval_without_evidence(
                        record.task_id, approval_id, actor="cli"
                    )
                except RuntimeStateError as exc:
                    typer.echo(f"execution_error: {exc}", err=True)
                    raise typer.Exit(1) from exc
            typer.echo("execution_error: approval_execution_unverified", err=True)
            raise typer.Exit(1)
        try:
            already_completed = sessions.complete_task_after_approval(record.task_id, approval_id)
        except RuntimeStateError as exc:
            typer.echo(f"execution_error: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(
            f"approval_id={approval_id} status=already_executed "
            f"task_id={already_completed.task_id} task_state={already_completed.state}"
        )
        return
    project_id, _ = _approval_project_path(record.resource)
    try:
        result = _execution_gateway(root, project_id, policy_file).execute_write(
            approval_id, confirmed_digest=digest
        )
        completed = (
            sessions.complete_task_after_approval(record.task_id, approval_id)
            if record.task_id is not None and result.status == "success"
            else None
        )
    except (
        PolicyError,
        ApprovalError,
        ExecutionDenied,
        AuditIntegrityError,
        RuntimeStateError,
    ) as exc:
        typer.echo(f"execution_error: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"run_id={result.run_id} status={result.status} backup_id={result.backup_id or 'none'} "
        f"task_id={completed.task_id if completed is not None else 'none'} "
        f"task_state={completed.state if completed is not None else 'none'}"
    )
    if os.name == "nt":
        typer.echo("warning=t1_not_a_security_boundary")


def _approval_project_path(resource: str) -> tuple[str, str]:
    kind, separator, value = resource.partition(":")
    project_id, path_separator, relative_path = value.partition("/")
    if kind != "path" or not separator or not path_separator:
        raise typer.BadParameter("approval resource is not a project path")
    return project_id, relative_path


def _approval_root(record: object) -> Path:
    # The approval binds the canonical root by digest, not by persisting an absolute path.
    # Users must run grant/reject from the registered project root in this CLI slice.
    del record
    return Path.cwd()


@app.command("policy-evaluate")
def policy_evaluate(
    principal: str = typer.Option(..., help="user, system or typed agent/skill/job identifier."),
    action: str = typer.Option(..., help="Validated action such as project.read."),
    resource: str = typer.Option(..., help="Validated resource such as project:example."),
    source: str = typer.Option("cli", help="Request source such as cli, api, agent or system."),
) -> None:
    """Evaluate one request and chain the decision before printing it."""
    try:
        request = PolicyRequest.from_mapping(
            {
                "principal": principal,
                "action": action,
                "resource": resource,
                "context": {"source": source},
            }
        )
    except PolicyError:
        typer.echo("policy_error=invalid_request", err=True)
        raise typer.Exit(1) from None

    service = PolicyService(
        PolicyEngine(load_default_policy()),
        SqlitePolicyDecisionSink(default_database(load_settings(require_provider=False))),
    )
    try:
        decision = service.evaluate(request)
    except AuditIntegrityError:
        typer.echo("audit_chain=failed action=blocked", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"policy_version={decision.policy_version} effect={decision.effect} "
        f"reason={decision.reason} rule_id={decision.rule_id} "
        f"decision_id={decision.decision_id} audit_event={decision.decision_id}"
    )


@app.command("policy-check")
def policy_check() -> None:
    """Verify that an unspecified action is denied by the default policy."""
    policy = load_default_policy()
    request = PolicyRequest.from_mapping(
        {
            "principal": "agent:eis.primary",
            "action": "project.write",
            "resource": "project:unregistered",
            "context": {"source": "cli"},
        }
    )
    decision = PolicyEngine(policy).evaluate(request)
    typer.echo(
        f"default={policy.default} rules={len(policy.rules)} "
        f"policy_version={policy.version} probe={decision.effect} "
        f"reason={decision.reason} decision_id={decision.decision_id}"
    )
    if decision.effect != "deny":
        raise typer.Exit(1)


@app.command("privacy-check")
def privacy_check() -> None:
    """Scan candidate repository files for private paths, runtime data and secrets."""
    violations = find_violations(Path.cwd())
    if not violations:
        typer.echo("privacy: ok")
        return
    for violation in violations:
        typer.echo(str(violation), err=True)
    raise typer.Exit(1)


@app.command("api-token")
def api_token(rotate: bool = typer.Option(False, "--rotate")) -> None:
    """Display or rotate the local bearer token for authenticated API access."""
    settings = load_settings(require_provider=False)
    token = (
        rotate_token(settings.config_dir) if rotate else load_or_create_token(settings.config_dir)
    )
    typer.echo(token)


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", help="Loopback interface only."),
    port: int = typer.Option(8765, min=1, max=65535),
) -> None:
    """Start the local authenticated HTTP API."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        typer.echo("server_error: only loopback hosts are allowed", err=True)
        raise typer.Exit(2)
    settings = load_settings(require_provider=False)
    load_or_create_token(settings.config_dir)
    try:
        uvicorn = importlib.import_module("uvicorn")
    except ImportError as exc:
        typer.echo("server_error: install the declared uvicorn dependency", err=True)
        raise typer.Exit(1) from exc
    uvicorn.run("eis.api:app", host=host, port=port, log_config=None)


def main() -> None:
    """Console entry point: load local .env, then dispatch the CLI."""
    load_local_env()
    app()


if __name__ == "__main__":
    main()
