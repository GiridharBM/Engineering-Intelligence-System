# Engineering Intelligence System (EIS)

**Status: M0.2 — foundation implemented locally. M0.2 acceptance is pending CI and clean-clone evidence. M1 is in progress.**

EIS is a local-first, privacy-preserving, open-source engineering agent. It helps a developer understand, maintain, secure, test and prepare multiple software projects for deployment, and it reuses **verified** engineering experience across projects instead of re-solving the same class of problem.

> Become more capable through verified experience, not more powerful through unrestricted permissions.

## How it works

[![EIS architecture: agents propose, the policy engine and a person decide, then the action runs](docs/media/architecture.png)](https://portfolio-nine-sepia-69.vercel.app/work/engineering-intelligence-system)

Agents propose an action, the policy engine and a person decide whether it is allowed, and only then does it run. Policy decisions are recorded in a tamper-evident audit chain.

[Read the case study](https://portfolio-nine-sepia-69.vercel.app/work/engineering-intelligence-system)

## What EIS is

- A hybrid multi-agent system: one primary agent plus six specialist roles (Debugging, Security, Testing, Architecture, Release, Knowledge).
- A cross-project engineering memory: incidents, root causes, solutions, findings and verification evidence, linked by provenance.
- A secure skill platform: built-in, private, community and experimental skills, with validation, versioning, evaluation and rollback.
- A deterministic security layer: capability-based policy, approval-bound modifications, sandboxed execution and a tamper-evident audit chain.
- Local-first: no provider enabled by default, five explicit external provider adapters, Ollama optional, no telemetry, runtime data outside the repository.

## What EIS is not

A chatbot, a project tracker, a scanner wrapper, a general computer-use agent, or a system that deploys to production without explicit approval.

## Repository status

This repository contains the M0 specification package, the M0.2 bootstrap foundation and the first M1 policy slice:

| Area | State |
|---|---|
| Product, architecture, security, privacy, data, API specs | Complete (`docs/`) |
| Governance files | Complete |
| Application code | M0.2 skeleton plus policy/provider/storage/audit, digest-bound approvals, bounded execution, durable session/task and project-root registry, strict read-only model loop and plans, explicit interrupted-plan recovery, fail-closed T2 Linux backend, task-bound model write proposals that stop for human approval and complete only with execution evidence, five pinned declarative built-in skills with append-only, audit-atomic invocation records, explicit local T2 executable skill invocation with hash-only records and A5-capped grants, bearer-authenticated read-only skill inspection, declarative pointer lifecycle and user capability grant/revoke APIs |
| Tests and CI | 854 tests passing locally on 30 December 2026 (12 skipped: POSIX-only, gated hosted serve smoke, gated hosted Linux T2 skill evaluation, gated hosted Linux T2 executable skill invocation, six case-sensitive-filesystem collision tests, two gated benchmarks); hosted NFR-01 benchmark runs nightly/manually (`.github/workflows/nfr01.yml`), never in PR CI; clean-copy install verified offline on Python 3.11 and 3.12; hosted CI is green (13/13 jobs); branch protection still needs GitHub admin |
| Licence | Apache-2.0 adopted; `LICENSE` and `NOTICE` present |
| Git repository | Initialised locally; no remote and no commits |

M0.2 is **not** marked complete: full hosted CI succeeded (`45958723773`) but branch protection remains unverified. `origin` is configured on `main`; a clean-copy install and fresh-wheel verification are recorded locally in [docs/M0.2_DECISIONS.md](docs/M0.2_DECISIONS.md). M1 **A1/A2 software acceptance is verified** in [docs/M1_ACCEPTANCE_MATRIX.md](docs/M1_ACCEPTANCE_MATRIX.md): the fake-provider plan, read-only tool, approval, execute and complete flow passes, and a real OS process kill followed by resume completes without a duplicate read. Real external S3 Object Lock retention and GitHub branch protection remain operator/admin verification items, not M1 software-acceptance failures. Delegation is M5; SSE/dashboard is M10; broader hardening remains. M2 is in progress: `eis project scan <project_id>` performs a bounded, read-only metadata walk of an explicitly registered root with default and per-invocation exclusions, symlink/junction skipping, deterministic file/depth/byte limits and file/directory case-collision reporting; `eis project git` returns bounded, read-only Git metadata (repository kind, validated branch, current commit and aggregate working-tree counts) without commit messages, remotes or filenames; `eis project detect` adds bounded filename-based language/framework/build-system heuristics with relative evidence, confidence and explicit truncation; `eis project manifests` parses only the narrow allowlist (`package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock`, `go.mod`) under strict size/count/time caps and returns validated dependency summaries without scripts, URLs or raw text; `eis project scan` now persists append-only content-free snapshots, and per-project labels/exclusions are managed with `eis project labels|exclusions|scans` (counts/hashes only; stale history preserved), while `eis project profile derive|show|list` derives durable, immutable profiles solely from stored snapshots with provenance hashes and explicit stale/partial states; `eis project retention preview|purge` adds explicit, tombstone-mediated retention (preview counts only; purge never touches current/referenced records, settings, roots or audit history, and purged bodies require a backup to recover); `eis project scan --incremental` adds a safe rescan against the current snapshot (fresh walker always; manifest parses reused only on exact content-hash/config/version match, otherwise exact full-scan fallback); the bearer-authenticated project API (`GET /api/v1/projects/{id}` plus scan/profile pages and an explicit scan POST) exposes the same safe summaries with signed cursors and no roots/dependency values/evidence by default; derived-profile freshness beyond snapshot/settings/root reconciliation remains pending. M3 has started with classified, versioned incident knowledge (`eis knowledge incident add|show|list|verify` plus local-only `eis knowledge search` over a synced FTS5 index): deterministic normalization/signatures, evidence-gated verification, bounded safe search grammar, persisted deterministic ECS scores from recorded facts only (`eis knowledge incident score|scores`), local RRF retrieval with ECS reranking and counted applicability exclusions (`eis knowledge retrieve`), persisted evidence-based reuse assessments that keep source fixes explicitly hypothetical (`eis knowledge incident assess|assessments`), an optional consent-gated PAM adapter (null by default; `eis knowledge pam status`, `retrieve --pam`) whose remote candidates stay untrusted and fall back locally on any failure, a one-way vault-confined Obsidian projection with drift detection and archive-not-delete (`eis obsidian preview|export|archive|list`), and summary-first local output with no provider calls by default. M4 has started with a non-executing skill package foundation (`eis skill validate|quarantine|status`): strict Agent Skills `SKILL.md`/EIS manifest schemas, hostile-archive quarantine inspection, reserved-capability rejection (including `project.write`), append-only validated provenance, atomic declarative activation pointers (`eis skill activate|deactivate|revoke|pointers`), least-privilege version-bound capability grants computed as requested ∩ approved ∩ policy-ceiling with immediate revocation (`eis skill grant|grants|revoke-grant|effective`), and fail-closed T2 evaluation evidence for executable-trust packages via the fixed digest-pinned Linux container and trusted harness (`eis skill evaluate|evaluation-status`) — evaluation never activates or grants, and packages can never self-grant. The built-in slice adds five pinned instructions-only declarative skills from the catalog (`eis skill builtins`), explicit `eis task submit --skill <name>` selection that only adds bounded redacted guidance through the existing task/gateway/policy/consent/approval boundaries, and append-only, audit-atomic invocation start/terminal records containing only safe IDs/hashes/counts/timestamps/status/reason codes (`eis skill invocations`), with interrupted/cancelled/failed runs never silently retried (ADR-072). The executable-trust activation slice adds a digest-bound A5 approval gate in the shared approvals table (ADR-073): `eis skill request-activation` requires current passed T2 evaluation evidence and explicit capability approvals, binds package/evaluation/profile/permission/grant-state/policy/requester/expiry by digest, and reuses the existing `eis approval show|grant|reject` and approval-decision API paths for the explicit human decision; `eis skill activate-approved` rechecks all bound context and atomically consumes the approval plus updates the global activation pointer with content-free audit events and audit-failure rollback, while `eis skill revoke-activation-approval` records explicit revocation. Stale/expired/revoked/mismatched approvals fail closed; declarative activation, A3 approvals and T2 evidence remain intact. The executable invocation slice (ADR-074) adds explicit local CLI `eis skill invoke|executions`: registry ID/hash plus current active pointer, current passed T2 evaluation, matching consumed A5 approval, unexpired A5-capped effective grants, intact audit chain and fresh recorded policy allows are rechecked immediately before one fixed-harness T2 run on a filtered disposable project copy with full protection checks and bounded limits/env; output is untrusted proposal data, only hash-only start/terminal records and audit events are stored, orphans/exceptions reconcile to `execution_unverified` without auto-retry, and no package output is printed/stored/dispatched, no executable activation/invocation API route, host write, reserved capability or automatic activation/granting is added. A bounded bearer-authenticated read-only skill API now exposes safe summaries for built-ins, package validation, pointers, T2 evaluations, invocations and execution records with strict cursors; declarative pointer activation/deactivation/revocation and user capability grant/revoke are also available through bearer-authenticated POST routes reusing the CLI services and policy/audit gates; executable activation/A5, grant listing, evaluation, invocation and upload remain CLI-only; M4 software acceptance is passed per [docs/M4_ACCEPTANCE_MATRIX.md](docs/M4_ACCEPTANCE_MATRIX.md), with optional API extensions and project-scoped activation as future work. M5 has started with the specialist role foundation (ADR-077): six immutable versioned role configurations with bounded advisory guidance, least-privilege capability ceilings and hard delegation limits, strict typed delegation request/result contracts that reject role overrides, wildcard or reserved capabilities, depth beyond 1 and over-budget usage while requiring evidence for facts and uncertainty labels for hypotheses, and `eis role list|show|validate` plus `eis ask --role <role>` through the existing gateway, consent, policy and approval boundary. The second M5 slice (ADR-078) adds durable append-only delegation lifecycle records and bounded specialist execution through the existing `ModelGateway`, consent, policy and audit path (`eis delegation run|status|list|recover`), re-resolving effective permissions per delegation, validating typed results (evidence-bearing facts, labeled hypotheses, preserved dissent) and never auto-retrying interrupted runs. The third M5 slice (ADR-079) adds primary synthesis of validated specialist results with deterministic evidence aggregation and preserved conflicts/dissent, restart-safe private result storage, append-only synthesis records and `eis synthesis run|status|list|recover`; the fourth M5 slice (ADR-080) adds opt-in specialist review to task execution (`eis ask --delegate`): deterministic debugging-first role selection, reused delegation/synthesis services at the human-review boundary with role budgets and rechecked policy/consent/capabilities, a real authorized local evidence resolver, ranked hypotheses/conflicts/dissent in the primary outcome, and idempotent recovery that never duplicates provider calls. The fifth M5 slice (ADR-081) extends automatic selection to all six specialist roles with documented precedence, ambiguity and a three-role cap, enforces one total review budget (roles, tokens, time, child tasks), and persists append-only audited task links to delegation and synthesis IDs that survive restart without provider calls; partial failures, skipped roles and cancellation stay explicit while completed work is preserved. The sixth M5 slice (ADR-082) adds a bounded read-only review timeline: append-only per-role review decisions with atomic audit, a chronological projection over existing review/link/delegation/synthesis records that presents ranked hypotheses, discriminating checks, confidence, uncertainty, conflicts and dissent as `unresolved`, distinguishes failed/skipped/cancelled/interrupted/unverified/missing-result work, hides unauthorized evidence references, and is exposed through a strictly validated authenticated API endpoint and `eis task timeline` without ever delegating, synthesizing, recovering or mutating audit. M5 software acceptance is passed per [docs/M5_ACCEPTANCE_MATRIX.md](docs/M5_ACCEPTANCE_MATRIX.md); dashboard and UI timeline work remains M10. M6 has started with a bounded read-only integrity monitor over the database and audit chain (reference checks, optional deep SQLite checks and optional external anchor verification), gating approval decision/execution before side effects and exposed through `eis integrity check`; a second M6 slice adds verified SQLite backup/restore (`eis backup create|verify|restore`) with a versioned SHA-256 manifest over the database and registered EIS-managed artifacts, acceptance only after SQLite integrity, foreign keys and audit-chain verification, explicit confirmed restore into a new destination with atomic staging, and no automatic chain repair; a third M6 slice centralizes network egress authorization for provider and PAM traffic (explicit destination, data-class consent, recorded policy allow, HTTPS for non-loopback, validated resolved addresses, pinned connections, bounded responses) and records content-free decisions/outcomes in an append-only audit-linked ledger exposed through `eis egress status|ledger`; a fourth M6 slice hardens T1 process-tree termination (POSIX process groups with bounded escalation; Windows kill-on-close Job Objects where available) with safe cleanup-failure codes, keeps T2 fail-closed, and surfaces the Windows T1 limitation in doctor and execution output; a fifth M6 slice adds a consistent private-by-default approval review summary for A3/A4/A5 across the CLI and authenticated API, with explicit local target/diff review, pre-decision validation of material, expiry and policy binding, and risk-aware digest-bound confirmation; a sixth M6 slice adds the incident-response runbook and an isolated, bounded `eis backup drill` that restores into a temporary destination, re-verifies hashes, database integrity, foreign keys and audit continuity, never touches the live database and never repairs evidence; M6 software acceptance is passed per [docs/M6_ACCEPTANCE_MATRIX.md](docs/M6_ACCEPTANCE_MATRIX.md), with the remaining operator requirements inventoried in [docs/M6_SECURITY_BASELINE.md](docs/M6_SECURITY_BASELINE.md). M7 has started with the Gitleaks verification adapter and run ledger (ADR-089): digest-pinned staged scanner execution through the existing execution gateway, strict normalization with secret-free stable fingerprints, and `eis verify|findings|run-status` over an append-only audited ledger where a pass requires completed untruncated coverage. Semgrep is the second adapter (ADR-090): its binary and approved local rules are digest-pinned and privately staged, fixed offline arguments disable telemetry/downloads/autofix, and bounded output is normalized with skipped files and scanner errors disclosed so an incomplete scan can never pass. OSV-Scanner adds offline dependency verification (ADR-091) with digest-pinned binary and local vulnerability database, private staging, and disclosed database freshness, unsupported ecosystems and incomplete coverage. Trivy adds offline filesystem dependency scanning (ADR-092) with a pinned binary and cache-layout database, private staging, and the same ledger and no-silent-pass rules. Python test verification is available through `eis verify --scanner pytest` with an operator-approved interpreter digest, bounded JUnit evidence and structured counts persisted append-only (ADR-093); Node.js verification uses the built-in `node --test` JUnit profile with an approved Node digest (ADR-094), Java verification runs an approved JUnit Console Launcher over aggregated, confined JUnit reports (ADR-095), Flutter verification pins an approved SDK, requires T2 isolation for fixed offline `--machine --no-pub` test execution and accepts only strictly validated count-only protocol evidence (ADR-096), container-build verification pins the engine/Dockerfile/base image and accepts only a bounded canonical image ID from an offline `--pull=false --network=none --no-cache` build (ADR-097), evidence-linked `eis report security|readiness`, policy-gated expiring accepted risks and a metadata-only `eis export --preview` close the M7 reporting workflow (ADR-098/099), controlled skill evolution gates candidates by content-derived change class, Wilson non-inferiority and an appending watchdog with rollback (ADR-100/101), durable automation jobs use idempotent leases, event triggers, templates, backoff/dead-letter and an approval pause before writes (ADR-102), M7-M10 software acceptance is recorded in their evidence-linked matrices, `eis release-check --strict` plus a deterministic SBOM support M11 release readiness, the authenticated loopback API exposes metadata-only verification, findings, security/readiness report, export preview, activity timeline and SSE event read paths (ADR-103), and a pinned React/Vite dashboard is served at `/dashboard` with strict CSP, axe checks and E2E verification (ADR-104). Provider egress and structured logs use expanded pattern-based credential redaction, which is defense in depth rather than complete detection. An optional S3 Object Lock audit-anchor adapter is implemented and tested with mocked AWS clients, but no real bucket is configured or verified, so external audit anchoring remains pending. The loopback API now supports authenticated sessions/tasks, approval review, and audit verification, and hosted CI starts the real `eis serve` process to verify public health plus an authenticated route over HTTP; `eis ask --fake` provides a deterministic local smoke run. T2 is available only where a Linux probe demonstrates every protection and is unavailable on this Windows host. See [docs/M0.2_DECISIONS.md](docs/M0.2_DECISIONS.md), [docs/EIS_POLICY_ENGINE.md](docs/EIS_POLICY_ENGINE.md) and [docs/EIS_MODEL_PROVIDER_CONFIGURATION.md](docs/EIS_MODEL_PROVIDER_CONFIGURATION.md).

The initial audit is at [docs/EIS_INITIAL_REPOSITORY_AUDIT.md](docs/EIS_INITIAL_REPOSITORY_AUDIT.md).

## Documentation

**Product and architecture**
- [Product specification](docs/EIS_PRODUCT_SPEC.md)
- [System architecture](docs/EIS_SYSTEM_ARCHITECTURE.md)
- [Technical design](docs/EIS_TECHNICAL_DESIGN.md)
- [Policy engine and decision contract](docs/EIS_POLICY_ENGINE.md)
- [Model provider configuration](docs/EIS_MODEL_PROVIDER_CONFIGURATION.md)
- [Architecture decisions](docs/EIS_ARCHITECTURE_DECISIONS.md)

**Agent and knowledge**
- [Agent architecture](docs/EIS_AGENT_ARCHITECTURE.md)
- [Agent runtime design](docs/EIS_AGENT_RUNTIME_DESIGN.md)
- [Memory architecture](docs/EIS_MEMORY_ARCHITECTURE.md)

**Skills**
- [Skill system](docs/EIS_SKILL_SYSTEM.md)
- [Skill evolution](docs/EIS_SKILL_EVOLUTION.md)

**Security and privacy**
- [Security architecture](docs/EIS_SECURITY_ARCHITECTURE.md)
- [Threat model](docs/EIS_THREAT_MODEL.md)
- [Execution and permission model](docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md)
- [Privacy and data governance](docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md)

**Contracts and delivery**
- [Database schema](docs/EIS_DATABASE_SCHEMA.md)
- [API specification](docs/EIS_API_SPECIFICATION.md)
- [Implementation roadmap](docs/EIS_IMPLEMENTATION_ROADMAP.md)
- [M1 acceptance matrix](docs/M1_ACCEPTANCE_MATRIX.md)
- [Research plan](docs/EIS_RESEARCH_PLAN.md)
- [Open source governance](docs/EIS_OPEN_SOURCE_GOVERNANCE.md)

**Project governance**
- [M0.2 bootstrap decisions](docs/M0.2_DECISIONS.md)
- [Repository audit](docs/EIS_INITIAL_REPOSITORY_AUDIT.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Support](SUPPORT.md)
- [Changelog](CHANGELOG.md)
- [Licence decision](LICENSE_RECOMMENDATION.md)
- [Public release checklist](PUBLIC_RELEASE_CHECKLIST.md)

## Learning

New to Python, FastAPI, SQLite or agent security? Start with [learning/README.md](learning/README.md). The guides separate M0.2 implemented behavior from M1+ specifications, and include component, request-flow, privacy and learning-roadmap diagrams.

## Privacy commitments

- EIS is its own repository. It is never initialised at a parent directory and never contains other projects as submodules or copies.
- Runtime data (database, artifacts, logs, tokens) lives in the platform application-data directory, never in the repository.
- No telemetry. External model providers require explicit, scoped consent.
- Provider requests and structured logs pass through narrow credential-pattern redaction for bearer/basic tokens, JWTs, PEM blocks, common API-key prefixes and credential-bearing URLs. This is defense in depth, not complete secret detection; novel or encoded secrets can pass, so C3 classification and consent remain primary controls.
- Private project source and engineering knowledge are not published by default.
- Privacy regression tests and public-release checks are mandatory, not advisory.

## Stack

Python 3.12 baseline (Python 3.11–3.12 supported) + FastAPI · SQLite (WAL, FTS5) in M1 · React + TypeScript + Vite in M10 · Typer · provider-neutral text gateway with OpenCode/OpenAI/Gemini/Anthropic/xAI adapters and optional Ollama · Docker/Podman for optional isolation · GitHub Actions.

## Getting started

Use Python 3.12 (Python 3.11 is also supported) and [uv](https://docs.astral.sh/uv/):

```powershell
uv sync --locked --all-extras
uv run eis version
uv run eis doctor
uv run eis provider-check
uv run eis policy-check
uv run eis policy-evaluate --principal user --action project.read --resource project:example
uv run eis policy-decisions
uv run eis session create --title "Example" --project example
uv run eis session list
uv run eis privacy-check
uv run eis audit verify
uv run pytest -q
uv run ruff check .
uv run mypy src
```

Local check results on 2026-11-22 (Python 3.12.13):

| Check | Result |
|---|---|
| `uv run pytest -q` | 189 passed, 1 skipped |
| `uv run ruff check .` | pass |
| `uv run ruff format --check .` | pass |
| `uv run mypy src` | pass |
| `uv run pip-audit` | no known vulnerabilities |
| `uv build` + wheel smoke test | pass |
| `uv run eis privacy-check` | `privacy: ok` |
| `uv run eis audit verify` | `audit_chain=ok` |

Python 3.11 also passed the same 189 tests (1 POSIX-only test skipped on Windows) from the freshly built wheel in an isolated uv environment. CI has **not** run on GitHub yet; no remote exists and no push has been authorised. Green CI is therefore not claimed.

## Model provider (optional)

EIS enables no model provider by default. Supported text protocols: OpenCode-compatible Chat Completions, OpenAI Chat Completions, Google Gemini `generateContent`, Anthropic Messages, and xAI Chat Completions.

1. Copy `.env.example` to `.env` locally and fill in the placeholders. Never commit `.env` or paste a key into chat.
2. The `eis` CLI loads `.env` from the current directory. Set `EIS_MODEL_PROVIDER`, `EIS_MODEL`, the provider key and, for external calls, `EIS_MODEL_CONSENT_CLASSES`.
3. Run `uv run eis provider-check` to validate settings without a network request.

External calls fail closed without provider-scoped consent; C3 is never allowed. Provider requests are redacted at the gateway before transport for common credential shapes, and adapter errors never echo response bodies; structural classification still blocks known C3 content. Consent, egress/model-call projections and the append-only hash-chained audit events are stored in SQLite; manage consent with `eis consent grant`, `eis consent list` and `eis consent revoke`, and verify integrity with `eis audit verify`. Official endpoints, protocol shapes, consent/audit behavior and deferred features are in [docs/EIS_MODEL_PROVIDER_CONFIGURATION.md](docs/EIS_MODEL_PROVIDER_CONFIGURATION.md). Ollama remains optional and is not required.

## Audit anchoring (optional)

EIS has no external anchor backend by default. The local `audit_anchor_submitted` event is only a receipt/reference; it is not independent retention.

An optional S3 Object Lock sink can retain content-free checkpoints in a pre-existing AWS S3 general purpose bucket. It is for operators who already control a bucket and want WORM retention; it does not create or configure a bucket, and it does not choose a retention period.

1. Install the optional extra: `uv sync --extra s3` (or `pip install 'eis[s3]'`).
2. Use a bucket with S3 Versioning and Object Lock enabled. AWS does not allow Object Lock or versioning to be disabled after Object Lock is enabled, and Object Lock is not supported on directory buckets or S3 on Outposts.
3. Configure the backend explicitly:

   ```powershell
   $env:EIS_ANCHOR_BACKEND="s3"
   $env:EIS_ANCHOR_S3_BUCKET="your-existing-bucket"
   $env:EIS_ANCHOR_S3_ACCOUNT_ID="123456789012"
   $env:EIS_ANCHOR_S3_REGION="us-east-1"
   $env:EIS_ANCHOR_S3_RETENTION_MODE="COMPLIANCE"   # or GOVERNANCE
   $env:EIS_ANCHOR_S3_RETENTION_DAYS="30"           # required; no default
   $env:EIS_ANCHOR_S3_KEY_PREFIX="eis/audit-anchors/"
   ```

   Credentials are resolved only through boto3's standard AWS provider chain. EIS never accepts, stores, prints or logs access keys.
4. Run `uv run eis anchor status`. It prints the non-secret settings and `preflight=ok` only when the expected account owns the bucket and both versioning and Object Lock are enabled. It exits non-zero otherwise.
5. Create and verify anchors explicitly:

   ```powershell
   uv run eis anchor create
   uv run eis anchor verify <anchor_id>
   ```

   Anchoring is operator-triggered only: no scheduler and no automatic network call is added. `create` verifies the local chain, submits the canonical content-free checkpoint through `AuditAnchorService`, and prints only safe checkpoint/receipt metadata. `verify` reconstructs the recorded anchor and receipt from the local content-free audit event, rechecks the local chain prefix, and verifies the exact external object version and retention. Missing configuration or SDK, an unknown/invalid anchor ID, a corrupted local chain, a tampered receipt/version, insufficient retention, or an unavailable S3 service exits nonzero without printing payloads or credentials.

**Retention choice is a commitment.** COMPLIANCE retention cannot be shortened or deleted before expiry by any user, including the AWS account root user; deleting the AWS account is the only early removal. GOVERNANCE retention can be bypassed by any principal holding `s3:BypassGovernanceRetention`, so it is materially weaker. Do not grant that permission to the sink principal or any role that can assume it.

The sink needs only `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration`, `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion` and `s3:GetObjectRetention` on the configured bucket/prefix. It does not need bucket-create, bucket-configuration, retention-change, delete or governance-bypass permissions. It writes one deterministic object per anchor (`<prefix><anchor_id>.json`), uses a conditional write to avoid overwriting, and verifies the exact object version, body digest, retention mode and retain-until date before accepting the receipt. See ADR-050 for the full contract.

The adapter's tests use injected fake AWS clients; they are not evidence of real independent retention. Real evidence requires a provisioned bucket, the permissions above, an explicit retention decision, and at least one anchor created and independently verified.

Runtime data belongs in the platform application-data directory, never in this repository. Registered project roots are empty by default; add one explicitly with `eis project register <project_id> <directory>`, then inspect it with `eis project scan <project_id>` (bounded metadata-only walk; file contents are not read or persisted), `eis project git <project_id>` (bounded read-only Git metadata; no remotes, commit messages, filenames or roots printed), `eis project detect <project_id>` (bounded filename heuristics; counts/rules only in the CLI, never contents or roots), and `eis project manifests <project_id>` (allowlisted manifest summaries; counts/fields/hash only, never raw text, scripts, URLs or roots), persisted labels/exclusions/scan history via `eis project labels|exclusions|scans` (counts/hashes/status only; root removal or settings changes mark snapshots stale without deleting history), durable profiles via `eis project profile derive|show|list` (summary-first; evidence paths only with `--evidence`), explicit retention via `eis project retention preview|purge` (preview counts/ages only; purge requires `--confirm-purge` and preserves tombstone/audit provenance), and incremental rescans via `eis project scan --incremental [--baseline-scan-id ID]` (counts/mode only; uncertainty falls back to a full scan). The M2 project registry extends this minimal registry. No hardware, model tag or Obsidian path is chosen here.

The original vision document remains in the workspace but is ignored by Git pending publication review.

## Licence

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Dependency licence review remains part of the release process.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Contributions must not contain private project data, credentials or personal paths.
