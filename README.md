# Engineering Intelligence System (EIS)

**Status: alpha (`0.1.0a0`). The software for milestones M1 to M12 is built, and it met its requirements in the project's own audit. There is no tagged release yet, and nobody outside the project has verified it.**

EIS is a local-first, privacy-preserving, open-source engineering agent. It helps a developer understand, maintain, secure, test and prepare multiple software projects for deployment, and it reuses **verified** engineering experience across projects instead of re-solving the same class of problem.

> Become more capable through verified experience, not more powerful through unrestricted permissions.

## Demo

https://github.com/user-attachments/assets/45e88df6-3f13-4419-b222-74e83109f86a

The console opens with a token, shows one proposed file change waiting for a person, the project it belongs to, and two scanner runs with the reason each one could not start.

*The project is made up and no AI model is connected. Neither scanner run executed tests: one was refused by policy, and the other needs a Linux sandbox that this Windows laptop does not have.*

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

## Project status

The [final audit of 25 December 2026](docs/PROJECT_COMPLETION_CHECKLIST.md) found every software requirement implemented, with evidence. It is a self-audit.

| Milestone | What it adds | Software requirements |
|---|---|---|
| M1 | Policy engine, human approvals, audit chain, resumable tasks | Met |
| M2 | Project registry, bounded scans, evidence-backed profiles | Met |
| M3 | Incident memory, and reuse of past fixes as hypotheses to test | Met |
| M4 | Skill packages with quarantine, grants and revocation | Met |
| M5 | Six specialist roles, with disagreements kept visible | Met |
| M6 | Linux container sandbox, backup and restore, integrity monitor | Met |
| M7 | Verification runs, security findings and readiness reports | Met |
| M8 | Controlled skill evolution with automatic rollback | Met |
| M9 | Scheduled jobs that pause for approval before any write | Met |
| M10 | Local web dashboard and authenticated API | Met |
| M11 | Install guides, samples, SBOM and release checks | Met |
| M12 | Reproducible benchmark harness on synthetic data | Met |

### Not done yet

- **Release:** there is no tagged or signed release, and no branch protection on `main`.
- **Outside checks:** no external developer has done the timed install, and nobody has replicated the results independently.
- **Real scanners:** scanner support is tested with synthetic data and fake runners, not yet with approved real tools.
- **Benchmark study:** the harness runs on synthetic data only. No real study has been done, so there is no claim about how much EIS helps.
- **Real audit retention:** the S3 Object Lock adapter has only been tested with fake AWS clients.
- **Accessibility:** automated axe checks pass, but there has been no manual screen-reader review.

The full list, with who needs to do what, is in the [completion checklist](docs/PROJECT_COMPLETION_CHECKLIST.md) and the [owner release runbook](docs/OWNER_RELEASE_RUNBOOK.md).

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
- [Completion checklist](docs/PROJECT_COMPLETION_CHECKLIST.md)
- Acceptance evidence: [M1](docs/M1_ACCEPTANCE_MATRIX.md), [M4](docs/M4_ACCEPTANCE_MATRIX.md), [M5](docs/M5_ACCEPTANCE_MATRIX.md), [M6](docs/M6_ACCEPTANCE_MATRIX.md), [M7](docs/M7_ACCEPTANCE_MATRIX.md), [M8](docs/M8_ACCEPTANCE_MATRIX.md), [M9](docs/M9_ACCEPTANCE_MATRIX.md), [M10](docs/M10_ACCEPTANCE_MATRIX.md), [M11](docs/M11_ACCEPTANCE_MATRIX.md), [M12](docs/M12_ACCEPTANCE_MATRIX.md)
- [Integration guide](docs/EIS_INTEGRATION_GUIDE.md)
- [Research plan](docs/EIS_RESEARCH_PLAN.md)
- [Open source governance](docs/EIS_OPEN_SOURCE_GOVERNANCE.md)

**Project governance**
- [Installation guides](docs/INSTALL.md)
- [Owner release runbook](docs/OWNER_RELEASE_RUNBOOK.md)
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

New to Python, FastAPI, SQLite or agent security? Start with [learning/README.md](learning/README.md). The guides include component, request-flow, privacy and learning-roadmap diagrams.

## Privacy commitments

- EIS is its own repository. It is never initialised at a parent directory and never contains other projects as submodules or copies.
- Runtime data (database, artifacts, logs, tokens) lives in the platform application-data directory, never in the repository.
- No telemetry. External model providers require explicit, scoped consent.
- Provider requests and structured logs pass through narrow credential-pattern redaction for bearer/basic tokens, JWTs, PEM blocks, common API-key prefixes and credential-bearing URLs. This is defense in depth, not complete secret detection; novel or encoded secrets can pass, so C3 classification and consent remain primary controls.
- Private project source and engineering knowledge are not published by default.
- Privacy regression tests and public-release checks are mandatory, not advisory.

## Stack

Python 3.12 baseline (Python 3.11–3.12 supported) + FastAPI · SQLite (WAL, FTS5) · React + TypeScript + Vite · Typer · provider-neutral text gateway with OpenCode/OpenAI/Gemini/Anthropic/xAI adapters and optional Ollama · Docker/Podman for optional isolation · GitHub Actions.

## Getting started

Use Python 3.12 (Python 3.11 is also supported) and [uv](https://docs.astral.sh/uv/):

```powershell
uv sync --locked --all-extras
uv run eis doctor
uv run eis policy-check
```

Profile the bundled sample project:

```powershell
uv run eis project register demo samples/synthetic-python
uv run eis project scan demo
uv run eis project detect demo
uv run eis report readiness demo
uv run eis audit verify
```

`eis verify` runs a real scanner or test runner. It stays unavailable (`scanner_unavailable`) until you set the path and SHA-256 of a tool you have approved. See the [installation guides](docs/INSTALL.md) for each operating system.

### Dashboard

```powershell
npm ci --prefix web
npm --prefix web run build
uv run eis api-token
uv run eis serve --host 127.0.0.1 --port 8765
```

Then open `http://127.0.0.1:8765/dashboard` and enter the token. Registering project folders and starting scanners stay in the command line on purpose.

### Checks

Results on 1 January 2027 (Windows 11, Python 3.12.13):

| Check | Result |
|---|---|
| `uv run pytest -q` | 855 passed, 12 skipped |
| `npm --prefix web test` | 3 passed |
| `uv run ruff check .` | pass |
| `uv run ruff format --check .` | pass |
| `uv run mypy src` | pass, 141 files |
| `uv run pip-audit` | pass, in the GitHub Actions security job |
| `uv run eis privacy-check` | `privacy: ok` |
| `uv run eis release-check --strict` | pass |

The skipped tests need Linux, a case-sensitive file system, or a hosted runner. GitHub Actions runs the suite on Windows, Linux and macOS with Python 3.11 and 3.12, plus the real Linux container sandbox. macOS jobs are sometimes cancelled while waiting for a free runner. A separate [performance benchmark](.github/workflows/nfr01.yml) runs nightly.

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

Runtime data belongs in the platform application-data directory, never in this repository. Registered project roots are empty by default; add one explicitly with `eis project register <project_id> <directory>`, then inspect it with `eis project scan <project_id>` (bounded metadata-only walk; file contents are not read or persisted), `eis project git <project_id>` (bounded read-only Git metadata; no remotes, commit messages, filenames or roots printed), `eis project detect <project_id>` (bounded filename heuristics; counts/rules only in the CLI, never contents or roots), and `eis project manifests <project_id>` (allowlisted manifest summaries; counts/fields/hash only, never raw text, scripts, URLs or roots), persisted labels/exclusions/scan history via `eis project labels|exclusions|scans` (counts/hashes/status only; root removal or settings changes mark snapshots stale without deleting history), durable profiles via `eis project profile derive|show|list` (summary-first; evidence paths only with `--evidence`), explicit retention via `eis project retention preview|purge` (preview counts/ages only; purge requires `--confirm-purge` and preserves tombstone/audit provenance), and incremental rescans via `eis project scan --incremental [--baseline-scan-id ID]` (counts/mode only; uncertainty falls back to a full scan).

The original vision document remains in the workspace but is ignored by Git pending publication review.

## Licence

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Dependency licence review remains part of the release process.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Contributions must not contain private project data, credentials or personal paths.
