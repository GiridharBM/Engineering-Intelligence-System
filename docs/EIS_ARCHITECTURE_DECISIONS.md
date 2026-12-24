# EIS Architecture Decisions

Status: Living record. Decisions below are binding for M0-M2 unless superseded by a later ADR.
Date: 2026-11-20
Owners: EIS maintainers
Related: [EIS_SYSTEM_ARCHITECTURE.md](EIS_SYSTEM_ARCHITECTURE.md), [EIS_TECHNICAL_DESIGN.md](EIS_TECHNICAL_DESIGN.md), [EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md)

An ADR is required for any change that alters a module boundary, a persisted schema, a capability, a trust level, a public API version or a privacy control. ADRs are append-only; superseding is recorded, never by rewriting history.

## Index

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Independent repository, no submodules, no parent repository | Accepted |
| ADR-002 | Modular monolith with `src/eis` layout | Accepted |
| ADR-003 | Python 3.12 baseline, uv, hatchling | Superseded for support range by ADR-032 |
| ADR-004 | FastAPI + Pydantic v2 as the contract layer | Accepted |
| ADR-005 | SQLite as authoritative metadata store, SQLAlchemy 2 + Alembic | Accepted |
| ADR-006 | Experience graph as typed edge table, not a graph database | Accepted |
| ADR-007 | Provider-independent model gateway, local-first | Superseded for provider default/list by ADR-033 |
| ADR-008 | Deterministic deny-by-default policy engine | Accepted |
| ADR-009 | Single execution gateway with tiered isolation | Accepted |
| ADR-010 | Typed tool contract; MCP adapted, never passed through | Accepted |
| ADR-011 | Specialist agents as roles in one runtime | Accepted |
| ADR-012 | Layered memory with explicit source-of-truth boundaries | Accepted |
| ADR-013 | Agent Skills-compatible packages plus EIS manifests | Accepted |
| ADR-014 | Bounded skill evolution without permission expansion | Accepted |
| ADR-015 | Hash-bound, single-use approvals | Accepted |
| ADR-016 | Hash-chained audit log (tamper-evident) | Accepted |
| ADR-017 | Loopback API with per-install bearer token | Accepted |
| ADR-018 | No telemetry; explicit egress consent | Accepted |
| ADR-019 | React + TypeScript + Vite dashboard | Accepted |
| ADR-020 | Native install first, containers optional | Accepted |
| ADR-021 | Apache-2.0 licence | Accepted (2026-11-20) |
| ADR-022 | Layered privacy boundary, not `.gitignore` alone | Accepted |
| ADR-023 | Reproducible research harness with synthetic/public data | Accepted |
| ADR-024 | Secret handling and redaction pipeline | Accepted |
| ADR-025 | In-process event bus with transactional outbox | Accepted |
| ADR-026 | SQLite-backed job queue, one worker process | Accepted |
| ADR-027 | TOML configuration with environment overrides | Accepted |
| ADR-028 | Additive `/api/v1` versioning | Accepted |
| ADR-029 | Test strategy with privacy and sandbox regression suites | Accepted |
| ADR-030 | Retention and deletion classes | Accepted |
| ADR-031 | Team mode and multi-user auth out of scope for v1 | Accepted |
| ADR-032 | Supported Python range narrowed to 3.11–3.12 | Accepted |
| ADR-033 | OpenCode Chat Completions provider; no default provider | Accepted; provider scope expanded by ADR-034 |
| ADR-034 | Provider-neutral text gateway with consent and audit | Accepted |
| ADR-035 | SQLite consent, egress and model-call persistence | Accepted |
| ADR-036 | Tamper-evident append-only audit chain | Accepted |
| ADR-037 | Chained policy-decision persistence | Accepted |
| ADR-038 | Queryable decisions and bounded delegated writes | Accepted |
| ADR-039 | Minimal durable session/task runtime | Accepted |
| ADR-040 | Explicit policy-gated read-only project tools | Accepted |
| ADR-041 | Durable project-root registry and race-resistant reads | Accepted |
| ADR-042 | Strict model envelope with a bounded read-only tool loop | Accepted |
| ADR-043 | Durable task plans with a bounded step lifecycle | Accepted |
| ADR-044 | Fail-closed T2 Linux-container backend for registered profiles | Accepted |
| ADR-045 | Explicit, bounded recovery for durable read-only plans | Accepted |
| ADR-046 | Bind model-proposed plan writes to human approval and execution evidence | Accepted |
| ADR-047 | Atomic task cancellation and human-review continuation | Accepted |
| ADR-048 | External audit-chain anchor interface | Accepted |
| ADR-049 | Fail-closed recovery for consumed approvals | Accepted |
| ADR-050 | Optional S3 Object Lock audit-anchor sink | Accepted |
| ADR-051 | Bounded read-only repository walker for M2 | Accepted |
| ADR-052 | Bounded read-only Git metadata adapter for M2 | Accepted |
| ADR-053 | Evidence-based M2 filename detector | Accepted |
| ADR-054 | Bounded M2 manifest parser allowlist | Accepted |
| ADR-055 | Persisted M2 scan settings and snapshot history | Accepted |
| ADR-056 | Durable M2 project profiles from snapshots | Accepted |
| ADR-057 | Explicit M2 retention with tombstone-mediated purge | Accepted |
| ADR-058 | Safe incremental M2 rescan with hash-verified manifest reuse | Accepted |
| ADR-059 | Bounded bearer-authenticated M2 project API | Accepted |
| ADR-060 | Hosted nightly NFR-01 benchmark (absolute 60 s threshold) | Accepted |
| ADR-061 | M3 incident knowledge v1: classified text, versioned signatures, evidence-gated verification | Accepted |
| ADR-062 | Local-only FTS5 incident index with safe query grammar | Accepted |
| ADR-063 | Persisted deterministic ECS scores from recorded facts only | Accepted |
| ADR-064 | Local lexical/structured retrieval: RRF fusion, ECS rerank, counted applicability exclusions | Accepted |
| ADR-065 | Evidence-backed reuse assessment: persisted, hypothesis-only, fail-closed on unusable profiles | Accepted |
| ADR-066 | Optional PAM adapter: EIS-defined contract, null default, consent-gated HTTP | Accepted |
| ADR-067 | One-way Obsidian projection: vault-confined, drift-guarded, archive-not-delete | Accepted |
| ADR-068 | Non-executing M4 skill packages: strict SKILL.md/manifest schemas, quarantine-first validation | Accepted |
| ADR-069 | Declarative skill activation pointers: atomic audited transitions, no grants | Accepted |
| ADR-070 | Least-privilege version-bound skill grants: triple intersection, policy-gated, immediately revocable | Accepted |
| ADR-071 | T2 evaluation evidence for executable skill packages: fixed harness, append-only, activation-neutral | Accepted |
| ADR-072 | Built-in declarative skills and append-only, audit-atomic invocation records through the task runtime | Accepted |
| ADR-073 | Digest-bound A5 approval gate for executable-trust skill activation (scope-consistent global pointer, invocation still disabled) | Accepted |
| ADR-074 | Explicit bounded executable-trust skill invocation in T2: rechecked A5/pointer/grants/policy, filtered disposable project copy, hash-only records, never auto-retry | Accepted |
| ADR-075 | Bearer-authenticated declarative skill activation and pointer lifecycle API reusing CLI services and existing policy/audit gates | Accepted |
| ADR-076 | Narrow bearer-authenticated user grant/revoke API reusing grant services and policy/audit gates | Accepted |
| ADR-077 | Specialist role registry, capability ceilings and typed delegation contracts (contracts only) | Accepted |
| ADR-078 | Durable append-only specialist delegation records and bounded execution through the existing gateway/policy/audit | Accepted |
| ADR-079 | Primary synthesis with deterministic evidence aggregation, preserved conflicts/dissent and restart-safe validated results | Accepted |
| ADR-080 | Opt-in specialist review in the task lifecycle with deterministic role selection and authorized local evidence | Accepted |
| ADR-081 | Six-role deterministic selection, total review budgets and durable task-specialist links | Accepted |
| ADR-082 | Bounded read-only review timeline with unresolved-conflict presentation and durable role-decision records | Accepted |
| ADR-083 | Bounded local integrity monitor and protected-path gating (no automatic repair) | Accepted |
| ADR-084 | Verified SQLite backup manifests and staged, non-overwriting restore | Accepted |
| ADR-085 | Centralized egress authorization with address pinning and a content-free audited ledger | Accepted |
| ADR-086 | Hardened T1 process-tree termination with bounded escalation and platform limitation reporting | Accepted |
| ADR-087 | Consistent private-by-default approval review summaries with pre-decision material validation | Accepted |
| ADR-088 | Incident-response runbook and bounded isolated restore drills | Accepted |
| ADR-089 | Gitleaks verification adapter: digest-pinned staged execution, normalized findings and append-only run ledger | Accepted |
| ADR-090 | Semgrep adapter: pinned binary and rules, offline fixed argv, shared ledger and normalization | Accepted |
| ADR-091 | OSV-Scanner adapter: pinned binary and database digests, offline execution, dependency findings | Accepted |
| ADR-092 | Trivy adapter: pinned binary and cache-layout database, offline filesystem scans, dependency findings | Accepted |
| ADR-093 | Bounded pytest verification: approved interpreter identity, confined JUnit evidence and structured test-result ledger | Accepted |
| ADR-094 | Bounded Node.js test verification through the built-in test runner and the shared structured ledger | Accepted |
| ADR-095 | Bounded Java JUnit verification: approved launcher JAR, aggregated confined reports and shared test ledger | Accepted |
| ADR-096 | Bounded Flutter machine-JSON test verification with strict protocol validation and T2-only offline isolation | Accepted |
| ADR-097 | Bounded offline container-build verification with pinned engine/Dockerfile/base image and safe image-ID evidence | Accepted |
| ADR-098 | Evidence-linked security/readiness reports and metadata-only C2 export preview | Accepted |
| ADR-099 | Append-only policy-gated accepted-risk workflow with expiry | Accepted |
| ADR-100 | Controlled skill evolution classification, hard gates and Wilson non-inferiority | Accepted |
| ADR-101 | Evolution watchdog, bounded rollback and append-only decision evidence | Accepted |
| ADR-102 | Durable automation jobs, idempotent leases, retries and approval pause | Accepted |
| ADR-103 | Authenticated metadata-only dashboard API parity, activity timeline and SSE | Accepted |
| ADR-104 | Pinned React/Vite static dashboard with CSP, accessibility and E2E checks | Accepted |
| ADR-105 | Locally verifiable public-release readiness: docs, samples, SBOM and digest-pinned container build | Accepted |
| ADR-106 | Deterministic digest-pinned synthetic benchmark harness for M12 pre-registration | Accepted |

---

## ADR-001 — Independent repository, no submodules, no parent repository

**Context.** EIS lives inside a directory that contains private projects and archives. Vision §28 forbids publishing the parent directory and forbids submodules.

**Decision.** EIS is its own Git repository rooted exactly at the EIS directory. `.gitmodules` is forbidden. The parent `<projects-root>` is never a Git work tree for EIS. Private projects are accessed only as external local paths at runtime.

**Consequences.** Project discovery reads registered roots; it never vendors, copies or checks out other repositories. A CI guard fails if the repository root resolves to a parent directory or if any submodule file exists.

**Alternatives rejected.** Monorepo over `<projects-root>` (catastrophic leak risk); Git submodules (would embed private repositories); subtree copies (forbidden by the brief).

## ADR-002 — Modular monolith with `src/eis` layout

**Context.** Vision §25 proposes `apps/` and `core/` top-level packages; the product is local-first and single-user.

**Decision.** One installable Python distribution named `eis`, using a `src/` layout. Modules communicate through typed interfaces and a shared event/evidence layer. Process entry points are thin: `eis.api`, `eis.cli`, `eis.worker`. Vision module names are preserved as subpackage names (`core.agent_runtime`, `modules.project_registry`, ...).

**Consequences.** One dependency graph, one version, one migration path, simple debugging. Module boundaries are enforced by import-linter contracts in CI, not by network boundaries.

**Alternatives rejected.** Microservices and separate packages per module (operational overhead with no demonstrated need); literal `apps/`+`core/` roots (two import roots, ambiguous packaging).

## ADR-003 — Python 3.12 baseline, uv, hatchling

**Status:** Accepted 2026-11-20; support range superseded by ADR-032.

**Context.** The host default is Python 3.14.6; ecosystem support for 3.14 is incomplete. The stack is FastAPI/Pydantic/SQLAlchemy.

**Decision.** `requires-python = ">=3.11,<3.14"`; CI matrix 3.11 and 3.12; developer baseline 3.12 (available via uv). Use `uv` for environment and lockfile, `hatchling` for builds. Runtime dependencies are pinned by a committed `uv.lock`.

**Consequences.** 3.13 is allowed but not the reference; 3.14 support is a tracked compatibility task, not an assumption. Users on 3.14 are told to install 3.12 rather than receiving an unexplained failure.

**Alternatives rejected.** Unpinned latest Python (non-reproducible); minimum 3.14 (excludes most users and CI images).

**Superseded support range:** ADR-032 narrows the supported range to 3.11–3.12.

## ADR-004 — FastAPI + Pydantic v2 as the contract layer

**Decision.** FastAPI serves `/api/v1`; Pydantic v2 models are the single source for request/response and internal DTO validation. OpenAPI is generated, never hand-maintained. JSON Schema exports feed tool argument validation and skill manifests.

**Consequences.** Contract drift is a test failure, not a documentation problem. Pydantic models do not replace domain entities: persistence models are separate.

**Alternatives rejected.** Flask (weaker typed contracts); GraphQL (overkill for a local single-user tool).

## ADR-005 — SQLite as authoritative metadata store

**Decision.** SQLite in WAL mode is authoritative for projects, incidents, findings, runs, approvals, jobs, skills and audit. Use SQLAlchemy 2.x for mapping and Alembic for migrations. Enable `foreign_keys=ON`, `busy_timeout=5000`, `journal_mode=WAL`, `synchronous=NORMAL`. Writes use `BEGIN IMMEDIATE` where read-modify-write occurs.

**Consequences.** Single-writer discipline is mandatory; only the worker performs long writes, and the API uses short transactions. FTS5 provides lexical retrieval. Backup is a consistent file copy after `wal_checkpoint(TRUNCATE)` or the SQLite backup API.

**Alternatives rejected.** PostgreSQL (server dependency, against local-first); document store (no relational integrity for evidence chains).

## ADR-006 — Experience graph as typed edge table

**Decision.** The cross-project experience graph is a `edges` table (`src_type`, `src_id`, `rel`, `dst_type`, `dst_id`, provenance, weight) plus entity tables. Recursive CTEs answer multi-hop queries.

**Consequences.** No Neo4j or graph service. Traversal depth is capped (default 3) and query time budgeted. If measured queries exceed the budget at realistic scale, an ADR may introduce a specialised index; a graph database remains a last resort.

**Alternatives rejected.** Graph database (operational and backup cost, no measured need); embedding-only similarity (no explainable provenance).

## ADR-007 — Provider-independent model gateway, local-first

**Status:** Accepted 2026-11-20; provider default/list superseded by ADR-033.

**Decision.** A `ModelProvider` protocol covers chat completion with structured tool calls. Providers: `ollama` (default), `openai_compatible` (explicit configuration), `fake` (deterministic, tests only). Every call passes the egress policy: provider consent record, data classification ceiling, redaction, and a recorded `model_call`. Without a configured provider the system runs in degraded deterministic mode.

**Consequences.** No provider SDK leaks into agent code. Cloud use is impossible until a consent record exists. Model output is untrusted input.

**Alternatives rejected.** Direct SDK calls from agents (couples runtime to vendors); mandatory cloud (violates privacy).

## ADR-008 — Deterministic deny-by-default policy engine

**Decision.** Authority is represented as capabilities over scoped resources, evaluated by a pure function of (principal, action, resource, context, policy version). The model may propose a tool call; it cannot authorise one. Default decision is DENY; unmatched rules never fall through to allow.

**Consequences.** Policy is unit-testable without an LLM. New capabilities require an ADR and a policy file change. The policy version is recorded on every decision.

**Alternatives rejected.** Instruction-only guardrails ("the prompt says don't"); allow-by-default with denylist (fails open).

## ADR-009 — Single execution gateway with tiered isolation

**Decision.** All side effects go through `ExecutionGateway`. Isolation tiers:
- **T0** in-process, pure computation, no filesystem or network.
- **T1** constrained subprocess: explicit `cwd` inside a registered project, scrubbed environment, timeout, output cap, no shell.
- **T2** container (Docker/Podman): read-only project mount by default, no network, CPU/memory/PID limits, non-root user.

On Windows, T1 is **not** a security boundary and is labelled as such; untrusted or executable community skills require T2 or are refused.

**Consequences.** Honest security claims. Scanner and test adapters declare a minimum tier. If no T2 backend is available, privileged execution is disabled rather than silently downgraded.

**Alternatives rejected.** Claiming subprocess isolation is a sandbox on Windows; mandatory containers for all operations (breaks the simple local install).

## ADR-010 — Typed tool contract; MCP adapted, never passed through

**Decision.** Every tool declares a name, version, JSON Schema input/output, required capabilities, side-effect class (`pure`, `read`, `write`, `execute`, `network`), timeout and isolation tier. MCP servers are wrapped by an EIS adapter that exposes only allowlisted tools, rewrites descriptions as untrusted text, and enforces EIS policy. MCP resources are ingested as untrusted data.

**Consequences.** MCP cannot widen authority. Tool output is schema-validated and size-capped before entering context.

**Alternatives rejected.** Direct MCP tool exposure (bypasses policy, trusts remote descriptions); free-form function calling without schemas.

## ADR-011 — Specialist agents as roles in one runtime

**Decision.** Six specialist roles (Debugging, Security, Testing, Architecture, Release, Knowledge) are configurations of one runtime: distinct system policies, allowed skills and output schemas; shared session, policy, gateway, evidence and model gateway. They are not processes or services.

**Consequences.** Delegation is a function call with a task record, not a network hop. A specialist cannot escalate privileges because it has no separate identity with broader rights. Concurrency is bounded by the orchestrator.

**Alternatives rejected.** Separate agent services (operational cost, inconsistent policy); single monolithic prompt (no specialisation or evidence separation).

## ADR-012 — Layered memory with explicit source-of-truth boundaries

**Decision.** Session memory is ephemeral and stored with the session record. Engineering and operational memory live in SQLite. PAM is an optional retrieval capability behind a versioned adapter; EIS never imports PAM code. Obsidian is a one-way projection into a managed folder. Git remains authoritative for source; artifacts are authoritative evidence.

**Consequences.** Deleting PAM does not destroy EIS knowledge. Obsidian edits do not silently mutate EIS state; conflicts are reported, not merged.

**Alternatives rejected.** PAM as primary store (couples lifecycles); Obsidian as database (no transactions or referential integrity).

## ADR-013 — Agent Skills-compatible packages plus EIS manifests

**Decision.** Every skill is a directory containing `SKILL.md` with Agent Skills-compatible frontmatter (`name`, `description`; optional `license`, `compatibility`, `metadata`, `allowed-tools`), plus EIS files: `manifest.yaml`, `permissions.yaml`, `tests/`, `evaluations/`, `changelog.md`. EIS-specific data lives in the manifest, never in non-standard top-level frontmatter keys. Skills are declarative-first; executable content is a separate, higher trust class.

**Consequences.** Skills remain portable to other agent tools while EIS carries provenance, permission and evaluation metadata. `allowed-tools` is advisory; the EIS policy engine remains authoritative.

**Alternatives rejected.** Proprietary skill format (no ecosystem reuse); raw prompt files (no permissions or evaluation).

## ADR-014 — Bounded skill evolution without permission expansion

**Decision.** Evolution may change instructions, examples, retrieval hints and evaluation cases. It may not add tools, capabilities, network access, dependencies or executable files. Candidate activation requires: static validation, no permission diff, evaluation pass ≥ active version, regression pass, and recorded evidence. Permission or code changes require human approval. Any activation is reversible by immutable version reference.

**Consequences.** Automatic improvement cannot become privilege escalation. Evaluation gaming is limited by held-out cases and by requiring verification-backed outcomes.

**Alternatives rejected.** Fully autonomous self-modification (violates the guiding principle); no evolution (forfeits the product differentiator).

## ADR-015 — Hash-bound, single-use approvals

**Decision.** An approval binds `action_type`, canonicalised arguments, the target resource set and a diff hash (when a modification is proposed). Changing any bound input invalidates the approval. Approvals expire (default 30 minutes), are single-use, and are recorded with the deciding actor and policy version.

**Consequences.** "Approve once, apply anything" is impossible. Re-planning after approval requires re-approval.

**Alternatives rejected.** Session-level blanket approval; approval by natural-language description only.

## ADR-016 — Hash-chained audit log

**Decision.** `audit_events` is append-only with `seq`, `prev_hash`, `hash = SHA-256(prev_hash || canonical event JSON)`. ADR-036 specifies the exact canonicalization. A daily anchor digest is written to a separate file; the anchor is not implemented yet. Application roles cannot update or delete audit rows; enforcement is by triggers plus repository API.

**Consequences.** Tampering is detectable, not impossible. The threat model states this limitation explicitly. Verification tooling recomputes the chain.

**Alternatives rejected.** Plain logs (no tamper evidence); external append-only service (cloud dependency).

## ADR-017 — Loopback API with per-install bearer token

**Decision.** API binds `127.0.0.1` by default. A 256-bit token is generated at first run into the runtime directory with user-only permissions. Browser requests require the token via same-origin session bootstrap plus `Origin` and `Host` validation; CORS is disabled by default. No multi-user accounts in v1.

**Consequences.** Local malware running as the same user can still read the token; this is stated as a residual risk. The design blocks network peers and DNS-rebinding pages, not a compromised host.

**Alternatives rejected.** No auth on loopback (any local process or malicious page can act); full OAuth (disproportionate for v1).

## ADR-018 — No telemetry; explicit egress consent

**Decision.** EIS sends no telemetry, crash reports or usage data. Network egress occurs only for: a configured model provider with a consent record, a user-initiated Git remote operation, or a user-installed scanner that requires updates (explicitly triggered). Every egress is recorded with destination class, purpose and payload hash.

**Consequences.** Product analytics are unavailable by design. Debugging relies on local logs the user chooses to share.

**Alternatives rejected.** Opt-out telemetry (violates privacy-first positioning).

## ADR-019 — React + TypeScript + Vite dashboard

**Decision.** React 19 + TypeScript + Vite, TanStack Query for server state, React Router, Tailwind CSS with Radix primitives for accessible components. No SSR, no Next.js. The dashboard is a static build served by FastAPI or the Vite dev server.

**Consequences.** One deployable API, no Node runtime in production. Accessibility and keyboard navigation are acceptance criteria, not polish.

**Alternatives rejected.** Next.js (server runtime and complexity with no need); component megaframework (bundle and upgrade weight).

## ADR-020 — Native install first, containers optional

**Decision.** Primary install: `uv tool install eis` or `pipx install eis`, plus a Node build only for contributors. Docker/Podman images are provided for isolation and reproducibility, not required. No Kubernetes, no cloud dependencies.

**Consequences.** The tool works on a developer laptop with Ollama. Container users get stronger isolation for untrusted skills.

## ADR-021 — Apache-2.0 licence (accepted)

**Status:** Accepted 2026-11-20 by the project owner. `LICENSE` and `NOTICE` are present. Dependency-licence review remains a release gate.

**Decision.** Adopt Apache License 2.0 for the EIS codebase, with a `NOTICE` file and SPDX headers. Skill packages may carry their own compatible licences; the registry rejects unlicensed packages.

**Consequences.** Patent grant and trademark clause suit a security-oriented developer tool. GPL dependencies would be incompatible with the intended distribution model and must be excluded or isolated.

**Alternatives rejected.** MIT (simpler, no explicit patent grant); AGPL (stronger reciprocity but deters commercial adoption and complicates the registry).

## ADR-022 — Layered privacy boundary

**Decision.** Privacy is enforced by six independent layers: (1) separate repository root; (2) deny-by-default ignore rules; (3) runtime data outside the repository; (4) data classification with egress checks; (5) secret scanning/redaction; (6) automated privacy regression tests and release gates. No single layer is trusted.

**Consequences.** `.gitignore` is a convenience, not a control. Tests fail the build if a private path, secret-shaped string or runtime database appears in tracked files.

**Alternatives rejected.** Ignore-file-only protection (explicitly rejected by vision §28).

## ADR-023 — Reproducible research harness with synthetic/public data

**Decision.** Benchmarks use synthetic repositories generated from templates and permissively licensed public repositories pinned by commit. Private projects may be used only for internal evaluation with explicit approval, and never published. Every experiment records model, prompt hash, skill version, tool versions, seed and dataset digest.

**Consequences.** Published results are reproducible from the artifact package. Internal results on private data may be reported only in aggregate with approval.

## ADR-024 — Secret handling and redaction pipeline

**Decision.** Secrets are classified C3 and are never persisted in logs, artifacts, model prompts or the database. Detection uses pattern rules plus Gitleaks when available. Redaction happens before persistence and before egress; detected values are replaced with stable placeholders (`<SECRET:type:hash8>`), with the mapping held only in memory for the active operation. Environment variables are the default secret source; an OS keyring is optional.

**Consequences.** Some debugging context is lost; this is accepted. Redaction is best-effort, so C3 content is also blocked by policy from entering model context at all.

## ADR-025 — In-process event bus with transactional outbox

**Decision.** Domain events are written to an `outbox` table in the same transaction as state changes and dispatched in-process to subscribers. The worker polls the outbox. No message broker.

**Consequences.** At-least-once delivery; subscribers must be idempotent. Events survive crashes. Event schema is versioned.

## ADR-026 — SQLite-backed job queue, one worker process

**Decision.** Jobs are rows with status, attempts, `run_after` and a lease. One worker process claims jobs with `BEGIN IMMEDIATE` and a lease timeout. Scheduled jobs use a cron-like expression evaluated by the worker. Retries use exponential backoff with jitter and a dead-letter state.

**Consequences.** Simple and durable for a single machine. Multiple workers are not supported in v1; scaling requires an ADR.

## ADR-027 — TOML configuration with environment overrides

**Decision.** Configuration precedence: built-in defaults < user config TOML in the runtime directory < project-local `.eis/config.toml` (non-secret only) < environment variables (`EIS_*`) < CLI flags. Secrets are only from the environment or keyring, never TOML. Unknown keys are errors, not ignored.

**Consequences.** Misconfiguration fails loudly. Config is inspectable with `eis config show --redacted`.

## ADR-028 — Additive `/api/v1` versioning

**Decision.** Breaking changes require `/api/v2`; additive fields and endpoints are allowed within v1. Clients must ignore unknown fields. Deprecations are announced one minor release ahead and recorded in `CHANGELOG.md`.

## ADR-029 — Test strategy with privacy and sandbox regression suites

**Decision.** Required suites: unit, schema/contract, integration with a temporary SQLite database, golden tests for reports, policy decision tables, privacy regression, prompt-injection corpus, sandbox escape attempts, and end-to-end CLI/API smoke tests. Coverage is reported but thresholds apply to security-critical modules (policy, execution, redaction, approvals).

**Consequences.** Security tests are release blockers, not best-effort.

## ADR-030 — Retention and deletion classes

**Decision.** Classes: `ephemeral` (session scratch, 7 days), `operational` (audit, 1 year default), `engineering` (incidents, until deleted by user), `evidence` (artifacts, retained while referenced), `export` (user-managed). Deletion is a two-step soft-delete then purge, except C3 which is never stored. Audit rows are retained; payloads may be redacted but the chain remains.

## ADR-031 — Team mode and multi-user auth out of scope for v1

**Decision.** Schema includes `actor_id` for forward compatibility, but v1 has one local principal and no roles. Team mode requires a separate ADR covering identity, authorisation and shared-knowledge consent.

## ADR-032 — Supported Python range narrowed to 3.11–3.12

**Context.** ADR-003 allowed Python 3.13 and set an upper bound below 3.14. The M0.2 owner decision is a Python 3.12 baseline with support for 3.11–3.12. Python 3.13 and 3.14 are not tested against the M0.2 foundation.

**Decision.** Set `requires-python = ">=3.11,<3.13"`, pin the developer baseline to 3.12 via `.python-version`, and run the CI test matrix on 3.11 and 3.12 only. Ruff and mypy target 3.11 so code remains compatible with the lowest supported interpreter.

**Consequences.** Users on 3.13 or 3.14 receive an explicit install refusal instead of an untested environment. Re-adding either version requires an ADR with test evidence.

**Supersedes.** ADR-003 support range only; the 3.12 baseline, uv and hatchling decisions remain in force.

## ADR-033 — OpenCode Chat Completions provider; no default provider

**Status:** Accepted 2026-11-20.

**Context.** M0.2 recorded Ollama as the default provider class, but no provider client existed. The owner requested an explicitly configured OpenCode-compatible provider using a local API key and model access. Official OpenCode docs were checked on 2026-11-20.

**Decision.**
- No model provider is enabled by default. `EIS_MODEL_PROVIDER` selects `opencode` or `ollama`, or is unset for disabled mode.
- The first provider is an OpenCode-compatible OpenAI Chat Completions adapter. It requires an explicit base URL, direct model ID, and API key from environment variables.
- The request is `POST {base_url}/chat/completions` with `Authorization: Bearer <key>`, `Content-Type: application/json`, and a JSON body containing `model`, `messages`, `stream: false` and optional `temperature`/`max_tokens`.
- Only models documented for OpenAI-compatible Chat Completions are supported. Native `/responses`, `/messages`, image and system-one endpoints are future adapters.
- Ollama remains an optional provider label and is not required when OpenCode is configured.
- Secrets are read at request time from the environment; they are not written to configuration files, logs, errors, API responses or examples.
- The policy engine remains authoritative. Provider output is untrusted data and can never authorize an action.

**Sources.** `https://opencode.ai/docs/console/models/` and `https://opencode.ai/docs/zen` (checked 2026-11-20). They document the OpenAI-compatible base `https://opencode.ai/inference/openai/v1`, the `/chat/completions` path for compatible models, `OPENCODE_API_KEY`, and Bearer authentication. The Zen docs also document `https://opencode.ai/zen/v1/chat/completions`; the base URL is therefore configuration, not a hardcoded default.

**Consequences.** Users must configure a base URL and model; EIS does not guess them. Models that require another protocol fail clearly until an adapter exists. Egress consent and audit persistence remain later slices.

**Supersedes.** ADR-007's Ollama-default and provider-list portions only.

## ADR-034 — Provider-neutral text gateway with consent and audit

**Status:** Accepted 2026-11-20.

**Context.** The OpenCode-only adapter proved configuration and request mapping but did not cover the requested provider set. Providers differ in endpoints, authentication and response shapes, so a single assumed Chat Completions implementation would be incorrect.

**Decision.**
- Support OpenCode, OpenAI, Google Gemini, Anthropic Claude and xAI Grok behind one typed `ModelProvider` contract and an explicit `ProviderRegistry`.
- Use vendor-specific adapters: OpenAI-compatible Chat Completions for OpenCode/OpenAI/xAI; `generateContent` for Gemini; Messages for Anthropic.
- Keep OpenCode's base URL required configuration. Use fixed official endpoints for the other providers.
- Require a provider-neutral model ID via `EIS_MODEL`; keep `EIS_OPENCODE_MODEL` only as an OpenCode compatibility alias.
- Treat text-only, non-streaming completion as the supported slice. Defer streaming, tools, images and audio.
- Require explicit provider-scoped consent for the request data class. Default to no network call. C3 is never allowed.
- Emit an egress decision and a content-free model-call audit record. Never store request content, response text, secrets or raw bodies.
- Load a local ignored `.env` only in the CLI entry point. Tests disable this and use fake settings and mock transports.
- Keep the policy engine authoritative; model output cannot authorize actions.

**Sources.** OpenAI Chat Completions, Gemini `generateContent`, Anthropic Messages, xAI REST and OpenCode Console/Zen documentation, checked 2026-11-20. Links are recorded in [EIS_MODEL_PROVIDER_CONFIGURATION.md](EIS_MODEL_PROVIDER_CONFIGURATION.md).

**Consequences.** Models must match the supported protocol for their provider. OpenAI/xAI Responses, Gemini Interactions, native tool calls and streaming require later adapters. Consent is in-process until the SQLite consent store exists.

**Supersedes.** ADR-033's provider scope only.

## ADR-035 — SQLite consent, egress and model-call persistence

**Status:** Accepted 2026-11-21.

**Context.** The provider slice used an in-process consent gate and optional JSONL audit output. Consent must be revocable and auditable across restarts, and provider calls require durable evidence without storing prompts or secrets.

**Decision.**
- Add an Alembic-managed SQLite schema with `consents`, `egress_decisions` and `model_calls`.
- Use WAL, foreign keys, `busy_timeout=5000`, `synchronous=NORMAL`, `STRICT` tables and epoch-millisecond timestamps (ADR-005).
- `consents` stores a `model_provider` scope, provider subject, data classes, purpose, grant time, optional expiry, revocation time and evidence note. Revocation is a timestamp update, never a deletion.
- The environment consent (`EIS_MODEL_CONSENT_CLASSES`) is an insert-only bootstrap keyed by its deterministic consent ID. A revoked ID is not re-granted on restart.
- `egress_decisions` and `model_calls` store only metadata: provider, model, request hash, timestamps/latency, status, usage, finish reason, provider request ID and consent reference. No prompts, response text, keys or raw bodies.
- The durable gateway uses SQLite-backed consent and audit by default; in-memory/JSONL sinks remain for tests and diagnostics.
- Hash-chained `audit_events` and SQLite backup policy remain future work.

**Consequences.** Consent survives restarts and revocation takes effect on the next lookup. At the time of this ADR the audit tables were not hash-chained; ADR-036 now chains consent, egress and model-call events.

**Supersedes.** The in-process-only consent/audit portion of ADR-034. The hash-chain limitation is superseded by ADR-036.

## ADR-036 — Tamper-evident append-only audit chain

**Status:** Accepted 2026-11-21.

**Context.** Consent, egress and model-call projection rows were durable but mutable. ADR-016 requires a hash-linked audit log, and future approval-sensitive paths need a deterministic integrity check before acting.

**Decision.**
- Add a `0002_audit_chain` Alembic migration creating `audit_events` with `seq`, stable `id`, `occurred_at`, `actor`, `event_type`, `subject_type`, `subject_id`, `decision`, content-free `payload_json`, `prev_hash` and `hash`.
- Canonical event JSON is UTF-8 with sorted keys, `","`/`":"` separators and non-ASCII preserved. `hash = SHA-256(prev_hash ASCII || canonical_json(fields excluding hash and prev_hash))`. Genesis `prev_hash` is 64 zeros; `seq` starts at 1 and is contiguous in append order.
- Database triggers reject updates, deletes, sequence gaps and inserts whose previous hash does not match. Application code also recomputes the full chain before every append.
- Chain boundaries: consent grant/revoke, every egress allow/deny, and every model-call outcome. Each projection row and its chain event commit in one SQLite transaction.
- `AuditChainStore.status()` and `require_intact()` implement the `AuditIntegrityGate` interface. `eis audit verify` reports pass/failure without payloads. A broken chain blocks appends and therefore provider calls; future approval paths must call `require_intact` before granting.
- This provides tamper evidence, not tamper-proof storage. A direct database actor can drop triggers and rewrite or truncate the chain. External `integrity_anchors` checkpoints and tail-truncation detection remain future work.

**Consequences.** Audit rows cannot be corrected in place; corrections require a new event. Every append scans the chain, which is acceptable for M1 but needs checkpointing as volume grows. Integrity checks are local and do not prove that a remote copy is unchanged. Policy decisions are now chained through ADR-037; approvals remain outside the chain because they are not implemented.

**Supersedes.** ADR-035's statement that audit tables are not hash-chained; ADR-016 remains the governing requirement.

## ADR-037 — Chained policy-decision persistence

**Status:** Accepted 2026-11-21.

**Context.** The policy engine produced deterministic `PolicyAuditRecord` values, but they were not persisted or chained. Policy decisions must be auditable without making the pure evaluator write to storage or depend on a model.

**Decision.**
- Keep `PolicyEngine.evaluate` deterministic and side-effect free.
- Add `PolicyService`, which evaluates through the engine, calls a `DecisionSink`, and returns the decision only after the sink succeeds. Sink failure or uncertain chain integrity propagates and blocks the caller.
- Add `SqlitePolicyDecisionSink`, which appends one `policy_decision` event to `audit_events`. The event ID is the deterministic decision ID, so retrying the same request and policy returns the existing event instead of appending a duplicate. A different event under the same ID fails closed.
- The payload stores decision ID, effect, reason, rule ID, policy version/hash, inputs hash, principal, action, canonical resource and context source. Context attributes and task IDs are omitted; absolute POSIX paths and drive-letter paths are rejected, so only validated relative path references can be stored.
- Add `eis policy-evaluate` to exercise the service. `policy-check` remains a read-only diagnostic and does not record an event.
- At the time of ADR-037, a queryable `policy_decisions` projection remained planned; ADR-038 adds it while retaining the chain event as the integrity source.

**Consequences.** Only decisions evaluated through `PolicyService` are chained. Code that calls the engine directly stays pure and unaudited, so execution and approval paths must use the service. Retrying a request records one decision event with the first timestamp. Approvals and execution outcomes were future work at adoption and are bounded by ADR-038.

---

## ADR-038 — Queryable decisions and bounded delegated writes

**Status:** Accepted 2026-11-21.

**Context.** Policy decisions were chained but hard to query. The M1 permission model also requires exact-diff human approval before a delegated project write, plus audit visibility into execution outcomes.

**Decision.**
- Add an append-only `policy_decisions` projection populated in the same transaction as its authoritative `policy_decision` chain event; existing events are backfilled by migration 0003.
- Persist A3 file-write approvals with private local diff/content, immutable action/resource/root/content/policy binding, a short expiry, explicit grant/reject transitions and one-time consumption. Rejection notes stay in the local approval row; the audit chain stores hashes and content-free metadata only.
- Require project proposal permission for the agent and current user read/write allows through `PolicyService`. The approval digest binds the target, canonical project-root hash, original/new content hashes, diff, summary, policy decision/version and expiry.
- Permit execution only through `ExecutionGateway`: registered project root, relative path, reserved secret/config paths, no symlink/junction target, unchanged target hash, backup before atomic replacement, and rechecked policy and chain integrity.
- Support only fixed application-registered command profiles. They use argument arrays, no shell, explicit project cwd, a reduced environment, timeout, output cap and process termination. T1 on Windows is not a security boundary; untrusted projects and T2 profiles are refused until a container backend exists.
- Provide CLI review that displays the exact diff and requires the user to supply its digest and confirm before granting. A grant is bound to one proposal and is single-use.

**Consequences.** Approval content is private local SQLite data while chain events remain content-free. Expiry is enforced, but expired rows remain in `pending` and are hidden from the pending list until a future expiry transition exists. The implementation covers project-file writes and fixed-profile verification only; delete, Git mutations, network actions, generic obligations, T2 isolation, agent-loop integration and external audit anchors remain future work. Filesystem race resistance and Windows isolation need platform-specific hardening before stronger security claims.

## ADR-039 — Minimal durable session/task runtime

**Status:** Accepted 2026-11-21.

**Context.** M1 needed durable session/task identity and a single-agent path through the existing model gateway without creating a second policy, audit or execution authority. Model output is untrusted and no action parser exists yet.

**Decision.**
- Add migration `0004_sessions_tasks` with explicit session states (`active`, `idle`, `closed`) and task states (`created`, `running`, `blocked`, `completed`, `failed`, `cancelled`), timestamps and an optional validated project identifier.
- Persist session title and task goal as private local input data; audit only their SHA-256 hashes. Task goals are never placed in audit payloads or CLI output.
- Add `SessionTaskRuntime`. It creates/resumes sessions, creates tasks, evaluates `task.run` through `PolicyService`, requests exactly one completion through `ModelGateway`, and records task transitions through `SessionTaskStore`.
- A task completion does not execute anything. Successful model output leaves the task `blocked` with `stop_reason=human_review_required`; the response text is returned only in memory as an untrusted proposal and is not persisted or printed by default.
- Consent/egress/model-call checks remain in the existing gateway. Consent denial, policy denial and provider errors transition the task to `failed` with content-free reasons.
- Restart/resume loads SQLite state. A `created` task can run; a `running` task left by a crash becomes `failed` with `interrupted` and is not re-sent to the provider.
- CLI adds session create/list/show/resume/close and task submit/resume/status/list. `--show-proposal` is opt-in and sanitizes control characters; no action is taken.

**Consequences.** There are no persisted messages or conversation history, no plan/step loop, no model-originated tool dispatch and no approval expansion. Explicit read-only project tools are bounded by ADR-040. A blocked proposal cannot be recovered after restart. Task goals are private local data and require the existing retention/backup policy. This does not satisfy the M1 acceptance scenario for a full policy-governed tool loop; that remains future work.

---

## ADR-040 — Explicit policy-gated read-only project tools

**Status:** Accepted 2026-11-21.

**Context.** The minimal session/task runtime intentionally stops after one model completion. A bounded read-only tool slice can provide useful project inspection while preserving the rule that model output cannot autonomously select or execute actions.

**Decision.**
- Register only four built-ins: `project.list`, `project.list_files`, `project.read_text`, and `git.status`. Do not accept executable names, shell text, arbitrary arguments, writes, deletes, network actions or provider-native tool calls.
- Parse explicit tool requests with strict Pydantic schemas (`extra="forbid"`, strict types, duplicate JSON keys rejected) and exact registered names. Model response text is never fed to this parser; invocation is a separate explicit runtime/CLI operation.
- Inject the runtime principal and project-root registry from trusted application construction. Never accept principal or absolute root paths from a tool-call payload. The CLI binds its explicitly supplied root to the session's project ID for that invocation.
- Before reading the filesystem or invoking Git, evaluate the tool's typed action/resource through `PolicyService`. Persist a `tool_invocation_started` event after an allow decision and before work. Denials append `tool_invocation_denied`; outcomes append `tool_invocation_completed` or `tool_invocation_failed`. Any decision/start/outcome audit failure prevents work or withholds the result.
- Tool events contain invocation/task IDs, tool name, project ID, policy decision ID, argument/resource/output hashes, status, byte count and sanitized error codes only. File contents and raw Git output are never persisted.
- Normalize relative POSIX paths; reject absolute, traversal, drive-letter, secret-file and oversized paths. Reject symlink/junction components and enforce root containment. Exclude secret files and links from listings.
- Bound listings to 100 results and 5000 scanned entries; text reads to 32 KiB; Git status to a fixed no-shell command, 5-second timeout and 64 KiB output ceiling. Git output is reduced to branch and status counts, not file names.
- Keep the stop point at human review. Read results are returned only in memory to an explicit caller; default CLI output shows IDs, status, hashes and byte counts, not file content.

**Consequences.** The invocation-time root selection described here is superseded by ADR-041, which persists explicit registrations and resolves the session project ID through that registry. The tools are read-only but expose local content to the caller that explicitly invokes them. Windows filesystem races and T2 isolation are not solved by this slice. Model proposals remain unparsed and unexecuted.

---

## ADR-041 — Durable project-root registry and race-resistant reads

**Status:** Accepted 2026-11-22.

**Context.** ADR-040 bound a caller-supplied directory to the session project ID for one CLI invocation. That made the invocation itself the root authority, kept no durable root identity, and used path-based `stat`/`open` calls that could be redirected by a link or replacement between validation and access.

**Decision.**
- Add migration `0005_project_roots` with one row per project: `project_id` primary key, normalized canonical `root_path`, `root_identity` (SHA-256 of the platform `st_dev:st_ino` identity), `created_at` and `updated_at`. The canonical path is unique. No root is created or backfilled implicitly.
- Registration is an explicit local-user CLI action (`eis project register|list|remove`). Validation rejects missing paths, non-directories, filesystem roots, runtime data/config locations, overlapping or duplicate roots, and any path that resolves through a symlink or junction. A model cannot register, move or remove a root.
- `task invoke-tool` accepts only a session ID and a strict call JSON. The session's project ID is resolved through the registry at invocation time; a caller-supplied root path is no longer accepted. Missing, moved, renamed or replaced roots fail closed with a sanitized error code.
- POSIX reads and listings walk from a verified root descriptor with `O_NOFOLLOW` and `dir_fd`, so containment and the read refer to the same opened objects. Windows checks every component for links/reparse points, compares the opened handle identity with the pre-open identity, bounds the read, and re-checks the root and path after the read. A narrow path-swap window remains on Windows because the Python standard library has no `openat`/root-directory-relative handle API; this is documented rather than claimed as complete TOCTOU protection.
- Root registration/removal appends content-free `project_root_registered`/`project_root_removed` events containing the project ID, canonical-path SHA-256 and identity hash. No absolute path enters the chain or default CLI output.
- Existing policy, audit-before-work and content-free audit rules remain unchanged; the default policy still denies reads and Git unless an explicit policy file allows them.

**Consequences.** A moved or renamed root must be removed and re-registered; a replaced root is rejected by identity. Identity detection is only as strong as the filesystem's `st_dev`/`st_ino`; filesystems that report zero or unstable IDs weaken replacement detection. Windows retains a residual swap window and is not a security boundary against a local attacker with write access to the root. The M2 project-registry work must extend this minimal table through a new migration rather than assuming the planned `project_roots` shape. T2 isolation, model-to-tool bridging and external audit anchoring remain unimplemented.

---

## ADR-042 — Strict model envelope with a bounded read-only tool loop

**Status:** Accepted 2026-11-23.

**Context.** ADR-039 kept model output as an unparsed in-memory proposal and ADR-040/041 made tool invocation a separate explicit operator action. That left the runtime unable to use its read-only tools during a task run. This slice connects them while keeping the model untrusted: every response must be a strictly validated JSON envelope, authority stays derived from durable runtime state, and the loop is bounded in calls, completions and wall time. It supersedes the "no model-originated tool dispatch" consequence of ADR-039/040 for the four read-only tools only; plans, delegation, approvals and execution remain outside this loop.

**Decision.**
- `ModelGateway` stays text-only. Every response text is parsed by `eis.core.model_envelope.parse_model_response`, which accepts exactly two shapes: `{"kind": "answer", "content": str}` and `{"kind": "tool_call", "tool": str, "arguments": object}`. Key sets must match exactly; duplicate JSON keys, unknown keys, unknown kinds, non-object arguments, blank answers and responses over 8192 bytes are rejected with a content-free error code that stops the run.
- Model output can never carry authority or filesystem roots. Keys such as `project_id`, `principal`, `root`, `root_path`, `policy`, `session_id`, `task_id`, `capability` and `approval_id` are forbidden inside `arguments` and rejected as `unexpected_field`. The session, task, principal and project ID are injected from durable runtime state: the project ID comes from the session row and is resolved through the ADR-041 root registry.
- Tool requests go through the existing typed registry and `PolicyService` unchanged: schema/registration validation first, then a persisted policy decision and `tool_invocation_started` audit event before any filesystem or Git access. A policy or audit failure prevents execution and ends the run.
- The loop is bounded per task run: at most 3 model completions and 2 tool calls, a 60-second wall clock, a 32 KiB input cap and a 4000-character cap on tool feedback re-entering the prompt. It stops on malformed output, policy denial, consent/provider failure, a repeated identical tool call, or limit exhaustion. An interrupted `running` task is never auto-resumed; `run_task` refuses it and `resume_task` records `interrupted`.
- Prompts, responses, file contents and tool results stay in memory. Persisted state and audit payloads carry hashes, statuses, counts and sanitized error codes only; run counts merge into the existing `usage_json`/audit `usage` payload with no migration. The final answer reaches `TaskOutcome.proposal_text` for the explicit caller only; the CLI prints `answer=untrusted_model_generated_no_action_taken` by default and shows labeled `model_generated_answer_begin/end` content only with `--show-proposal`.
- No shell, write, delete, network, approval grant or model-controlled policy change exists in this loop. It is not T2 isolation.

**Consequences.** A malformed or hostile response now fails the task instead of being ignored, so provider formatting drift becomes an operational stop reason (`malformed_response`, `unexpected_field`, `unknown_kind`, `response_too_large`). The bounded loop can exhaust on long reads and must be re-run explicitly; there is no auto-resume. The envelope contract is enforced by code, not by prompt wording, but a model that cannot emit the envelope cannot complete tasks. T2 isolation, external audit anchoring, startup/scheduled integrity checks and broader approvals remain unimplemented; M1 is not complete.

---

## ADR-043 — Durable task plans with a bounded step lifecycle

**Status:** Accepted 2026-11-23.

**Context.** ADR-042 bounded model output to one answer or one read-only tool call per completion and persisted no plan state. That avoided authority leaks but left no durable, inspectable ordering: a multi-step read could not be reviewed, interrupted or audited as one unit. The full plan/act loop needs plans, but model-generated plans are untrusted text and must not become a capability expansion.

**Decision.**
- Migration `0006_task_plans` adds `task_plans` (one per task, bound to the task, session project ID, policy version, policy hash, plan hash and creation time) and `task_plan_steps` (ordered by `step_index`, with step reference, registered tool or `human_review`, dependency IDs, status, policy decision ID, output hash and error code). SQL triggers enforce the plan state graph `created -> running -> {blocked, completed, failed, cancelled}` and step graph `pending -> {running, blocked, skipped}`, `running -> {completed, failed, skipped}`; terminal states are immutable.
- `eis.core.model_plan.parse_plan_response` accepts only one JSON object with exact keys and 1–6 steps. Duplicate keys, unknown fields, oversized responses, invalid step IDs, missing or cyclic dependencies, duplicate step IDs, unregistered tool names, forbidden argument/identity keys and instruction tokens (identity, root, policy, command, write, delete, network, approval and similar) fail with a fixed, content-free code before anything is persisted.
- A plan may contain only the four registered read-only tools or a `human_review` marker. Arguments are validated through the existing typed tool registry with a placeholder project; the real project ID is injected from the durable session at execution. There is no parallel execution, no retry, no write/delete/network/shell tool and no model-controlled approval or policy field.
- `PlanStore` persists the plan, its steps and content-free `plan_created`/`plan_step_created` audit events in one transaction; every later state change persists the row update and its `plan_state_changed`/`plan_step_state_changed` event in the same transaction. Only hashes, statuses, counts and sanitized codes are stored. Goals, plan text, arguments, file contents and tool results are not stored in the plan tables or the audit payloads.
- `SessionTaskRuntime.run_plan` evaluates the same `task.run` policy decision as the ADR-042 loop, generates one plan completion, persists the plan, then runs only dependency-ready steps through `ReadOnlyProjectTools` and `PolicyService`. It stops on policy denial, audit failure, provider/consent failure, malformed output, repeated identical calls, a missing root or a `human_review` step. A `running` plan found after a restart is failed with `interrupted` by `resume_plan`; nothing auto-resumes.
- `eis plan run|show|steps` exposes IDs, states, hashes and sanitized statuses. Plan text appears only on explicit `--show-proposal`, inside `model_generated_plan_begin/end` labels; the default output states that the plan is untrusted and no action was taken from it.

**Consequences.** A task can be inspected after interruption, but a rejected plan is not repaired: the operator must submit a new task. A plan that needs human review stops permanently in this slice; approval/resume of blocked plans is future work. The step arguments are not retrievable from storage by design, so `plan show` cannot reconstruct what was proposed. T2 isolation, external audit anchoring and broader approvals remain unimplemented; M1 is not complete.

---

## ADR-044 — Fail-closed T2 Linux-container backend for registered profiles

**Status:** Accepted 2026-11-24.

**Context.** ADR-038 allowed only T1 fixed profiles and explicitly refused T2 until a container backend existed. Untrusted projects (Z3, assumed hostile) must not be verified by a same-user subprocess, especially on Windows where T1 is not a security boundary. Model output is untrusted and must never select an executable, image, mount, argument or isolation setting.

**Decision.**
- Add a narrow `SandboxBackend` protocol (`capabilities` plus one `run(request)`) and `LinuxContainerBackend`. `ExecutionGateway` accepts an optional backend; T2 is used only for application-registered profiles with `minimum_tier="T2"` and automatically for any profile run against a project not in the trusted set. If no backend can demonstrate the required protections, the run is refused with the sanitized code `isolation_unavailable` before execution and before an execution-start event.
- Profile identity, argv, timeout, output cap and environment allowlist are application-defined only. `CommandProfile` rejects secret-shaped or non-uppercase environment keys, more than 16 keys, and a writable workspace without T2. Model output has no field that can reach a container request.
- The backend requires an immutable application-supplied image digest (`name@sha256:<64 hex>`), an application-supplied seccomp profile path, and a capability probe. Every run uses a fixed argv: `--pull=never`, `--network=none`, `--read-only`, non-root UID/GID, `--cap-drop=ALL`, `no-new-privileges`, an explicit seccomp profile, CPU/memory/PID limits, a bounded output cap and a wall-clock timeout. No privileged flag, host network, Docker socket mount or environment passthrough is used.
- Each run copies only the registered project into a temporary disposable workspace, excluding `.git`, `.eis`, secret names/suffixes, credential directories, backups and runtime database files. Read-only profiles mount that copy `:ro`; writable profiles mount the disposable copy `:rw` and discard it when the run ends. A container with a unique name is force-removed in a `finally` path, including on timeout.
- Only declared non-secret environment keys are read from the host and capped in length, plus a fixed `PYTHONDONTWRITEBYTECODE=1`. Host credentials, API keys, SSH/cloud configuration, the EIS database, backups and other project roots are never mounted or passed.
- Capability detection is conservative. On non-Linux hosts the probe reports insufficient capabilities and T2 is refused; a Windows container engine is not claimed to provide Linux-container protections. On Linux the probe must actually run the full fixed flag set with `--pull=never` and confirm non-root, read-only root/workspace, zero effective capabilities, `no-new-privileges`, an active seccomp filter, a bounded PID cgroup and bounded CPU/memory cgroups, with only loopback networking. Any missing or refused protection means T2 stays unavailable.
- A dedicated Ubuntu-hosted CI job pulls digest-pinned `docker.io/library/alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` (network only for the pull), then runs `scripts/verify_t2_linux.py` against the real backend with checked-in `policies/t2-seccomp-probe.json`. It verifies read-only execution, disposable writable copy, output cap, timeout, cleanup, and fail-closed behavior when a capability or immutable image is missing. No credentials or project content are mounted.
- Existing policy (`project.verify` through `PolicyService`), audit-integrity and execution-run recording gates stay ahead of backend dispatch. Denials, audit failures, backend errors, timeouts and truncation yield sanitized statuses/errors; no container output, image path or host path is added to audit payloads or default output.

**Consequences.** T2 can be configured only on Linux with a verified engine, immutable image and seccomp profile; on this development host (Windows) T2 remains unavailable and untrusted projects are refused. The probe uses a fixed shell in the configured image, so a minimal image without `/bin/sh` fails closed. The hosted probe demonstrates these runner protections at a point in time for the pinned image and profile; it is not protection against a compromised runner, container daemon or kernel, and those remain residual risks. T1 on Windows remains explicitly not a security boundary. Delegation, broad resource resolution, redaction, external audit anchoring and M0.2 GitHub evidence remain outstanding.

---

## ADR-045 — Explicit, bounded recovery for durable read-only plans

**Status:** Accepted 2026-11-24.

**Context.** ADR-043 deliberately omitted step arguments from persistence, so a process interruption could only fail the plan. The M1 acceptance requires a plan to continue after restart without repeating non-idempotent side effects. Current plan steps are restricted to registered read-only tools or a terminal human-review marker; read-only calls may safely repeat if interruption occurs between tool completion and its durable completion record.

**Decision.**
- Add migration `0007_plan_recovery` with immutable `arguments_json` and a guarded `attempt_count` (0–2) per plan step. The arguments remain private local SQLite data and are excluded from the audit chain, plan display, and default CLI output. Existing `0006` rows retain `NULL` arguments and cannot be resumed.
- An explicit `eis plan resume <task_id>` / `eis task resume <task_id>` rechecks current policy version/hash, session state and registered project root. There is no automatic startup recovery.
- A running read-only step is returned to `pending` only with the content-free `interrupted_retry` marker. The step can start at most twice. Completed steps are skipped; an in-flight read-only step may be repeated because it has no write side effect. Audit events for recovery remain content-free and transactional with the status update.
- A changed policy, closed session, missing root, legacy plan without arguments, or exhausted retry limit fails closed and marks the task/plan failed.

**Consequences.** New read-only plans can continue explicitly after an interrupted process without regenerating a plan or replaying completed steps. The database now stores validated tool arguments locally, which requires normal local database access controls and backup retention. This does not recover human-review-blocked plans or write approvals, and it does not satisfy the end-to-end M1 approval/write acceptance by itself.

---

## ADR-046 — Bind model-proposed plan writes to human approval and execution evidence

**Status:** Accepted 2026-11-24.

**Context.** The bounded plan runtime could read registered project files but was disconnected from the existing digest-bound approval/execution path. M1 acceptance calls for a fake-provider task to read evidence, request approval for a write, wait for a human, execute the exact approved diff and complete with durable evidence.

**Decision.** A strict plan may contain at most one `project.propose_write` step, only as its final step. Its path/content/summary are validated as untrusted data and passed through the existing `ExecutionGateway` proposal path with the originating task ID bound into the approval digest. Model output cannot grant, execute, choose a root or change policy. Approval creation is idempotent by task. After the approval row exists, one `BEGIN IMMEDIATE` transaction verifies task/plan/step/approval binding and blocks the proposal step, plan and task while idling the session and appending content-free chained events. A crash before this transaction leaves a running plan and pending step; explicit resume rechecks policy/session/root and reuses the same approval. Existing CLI commands remain the only grant/reject/execute path. Successful execution evidence completes the blocked step/plan/task atomically; rejection fails them atomically. Migration `0008_task_approval_link` adds the task binding and transition guards.

**Consequences.** The fake-provider read→plan→approval→execute→complete flow is locally testable without a live provider. Proposal content and diffs remain private local approval data, excluded from audit payloads and default output. Authenticated runtime API/`eis serve`, delegation, human-review continuation, broader approval types, arbitrary tool execution and provider/model recovery are not implemented. Redaction remains pattern-based defense in depth; real Linux T2 host evidence is still required. M1 is not complete.

---

## ADR-047 — Atomic task cancellation and human-review continuation

**Status:** Accepted 2026-11-27.

**Context.** Blocked durable plans (ADR-043) could be created, recovered from interruption (ADR-045) and used for digest-bound writes (ADR-046), but a `human_review` step had no continuation path and there was no uniform cancellation semantics for tasks, plans and steps. Cancelling must not undo work or race a successful approval execution.

**Decision.**
- **Cancellation.** `SessionTaskRuntime.cancel_task` requires `task.cancel` through `PolicyService`, uses the existing audit sink and `AuditChainStore`, and `SessionTaskStore.cancel_task` performs task + plan + step updates + content-free chained events in one `BEGIN IMMEDIATE` transaction. Allowed sources are `created`, `running`, `blocked` `human_review_required`. Terminal tasks cannot be cancelled. A blocked `approval_required` task cannot be cancelled; use the digest-bound reject path instead. `cancelled` is terminal for tasks/plans.
- **Steps.** `pending` and blocked `human_review` steps become `skipped` with `error_code='cancelled'`; an in-flight `running` step becomes `failed` with `error_code='cancelled'`; `completed` steps are unchanged; `failed`/`blocked` `project.propose_write` approval state is not rewound. No automatic resume.
- **Successful evidence wins.** Cancellation is refused with `successful_execution_evidence_exists` whenever a linked `consumed` approval has `execution_runs.status='success'`. `ExecutionGateway.execute_write` refuses terminal tasks, and `SessionTaskStore.complete_task_after_approval` remains the only atomic completion path. A cancellation cannot mark a task `cancelled` when durable successful execution evidence exists; an already-`consumed` approval with successful evidence can still reconcile completion via existing retry recovery. No completed write is undone.
- **Approval race.** Cancellation uses `BEGIN IMMEDIATE`. `approval_required` is not cancellable, and `execute_write` rechecks task state plus `_approvals.consume`. If cancellation wins before consumption, execution fails; if execution has produced durable successful evidence, cancellation is refused.
- **Human-review continuation.** `SessionTaskRuntime.continue_plan_review` accepts only a strict `step_ref` (`[A-Za-z0-9_-]{1,24}`). The target must be the blocked `human_review` step in a blocked `human_review_required` plan on a running-recoverable task. It rechecks session, project identity/root, policy version/hash and `task.run` before `SessionTaskStore.continue_human_review`. That method completes the `human_review` step, moves plan/task `blocked -> running`, reopens session `idle -> active`, and appends content-free events atomically; then `_run_plan_steps` runs only unexecuted dependency-ready steps. No new model completion, no permission grant, no `approval.grant`, no project/root change, no policy bypass, no write approval. `project.propose_write` remains gated by ADR-046. Failed audit/policy checks leave state unchanged. `resume_plan` cannot resume `human_review`; use `continue_plan_review`.
- **Migration.** `0009_task_cancellation_review` (old migrations unchanged) recreates `tasks_state_transition`, `task_plans_state_transition`, `task_plan_steps_status_transition` to allow `cancelled`, `blocked -> running`, `human_review` `blocked -> completed`, `blocked -> skipped`, preserve ADR-046 evidence requirements, and add `NOT EXISTS` successful-evidence guards for `cancelled`.
- **Interfaces.** CLI `eis task cancel <task_id> [--policy-file ...]`, `eis plan continue-review <task_id> <step_ref> [--policy-file ...]`; API `POST /api/v1/tasks/{id}/cancel`, `POST /api/v1/tasks/{id}/review/continue` with strict body `{"step_ref":"..."}` and bearer auth. No request accepts project root, executable, policy, capability, approval digest bypass or model-controlled identity. Human continuation does not substitute for `POST /approvals/{id}/decision`.
- **Privacy.** Events contain IDs, states, tool names, `step_ref`, `error_code`, hashes; no goal, model text, plan arguments, file contents, tool results, note, root path, secret or digest exposure beyond existing approval digest fields.

**Consequences.** This closes the local cancellation and `human_review` continuation gaps without expanding capabilities. Policy `task.cancel` and `task.run` must explicitly allow; default deny applies. API policy configuration is deployment-specific. No `task.cancel` reserved capability is added. M1 remains incomplete: delegation, broader approvals, write-proposal cancellation semantics beyond existing `approval_required`, T2 real Linux evidence, external audit anchoring, broad redaction and full recovery remain outstanding.

---

## ADR-048 — External audit-chain anchor interface

**Status:** Accepted 2026-11-27.

**Context.** ADR-036/ADR-038 made the local `audit_events` chain tamper-evident, but a privileged actor can drop triggers, rewrite the chain or truncate its tail. A local SQLite row or separate local file is not independent evidence. The project has no external anchoring service or credentials, so deployment must remain explicitly unverified while the interface and checkpoint semantics are testable.

**Decision.**
- Add `eis.core.audit_anchor`: a content-free `AuditAnchor` (`anchor_id`, `up_to_seq`, `head_hash`, `created_at_ms`, `anchor_hash`, algorithm `eis-audit-anchor-v1`) and `AnchorReceipt` (`external_ref`, `received_at_ms`, `receipt_hash`). `anchor_id` and `anchor_hash` bind the checkpoint prefix; `receipt_hash` binds the anchor to the external acknowledgement. Bodies are canonical JSON, SHA-256, sorted keys, no non-ASCII escaping. No secret, credential, project content, prompt, payload text or raw path appears in an anchor or receipt.
- `AuditAnchorSink` is a narrow protocol for a separately controlled external system: `submit(anchor) -> AnchorReceipt` and `verify(anchor, receipt) -> bool`. No production backend is configured; `AuditAnchorService` fails closed with `anchor_backend_unavailable` when the sink is missing, on external submit/verify failure, on receipt mismatch or on any local chain defect.
- `AuditAnchorService.create` verifies the entire local chain, refuses an empty chain, builds a checkpoint from `event_count`/`head_hash`, submits it, validates the receipt hash, and appends one `audit_anchor_submitted` event with a deterministic `event_id`. The local event is only a reference/receipt; the authoritative checkpoint must be retained by the external system. A committed anchor is idempotent: an immediate retry returns the same submission without resubmitting or appending a second event. A failed append leaves no local event; retry may resubmit the same anchor and returns the same external receipt.
- `AuditAnchorService.verify` rechecks the whole local chain, verifies exactly the anchored prefix (`events_up_to(up_to_seq)`), compares its head hash to `head_hash`, recomputes `anchor_hash` and `receipt_hash`, requires the local reference event, and then requires the external sink to verify the receipt. Any mismatch raises `AuditIntegrityError`/`AnchorVerificationError`.
- Tests use only an in-memory fake external sink. They cover creation/verification, content-free events, idempotent replay, forged receipts, mismatched anchors, historical anchors after later events, tampered/truncated chains, external failure, audit append failure + restart/retry and no-backend refusal.
- No real external service is integrated or verified in this slice, and no local file or DB row is described as external anchoring. Deployment requires an independently controlled backend with its own retention and verification evidence.

**Consequences.** Local tail truncation after an anchored prefix is detectable if the external service retains the checkpoint; before the first anchor it remains undetectable. A sink that does not enforce independent retention or replay protection gives no security benefit. The anchor event changes the chain head, so anchors are prefixes, not the current tip. External audit anchoring remains an unverified external requirement; M1 is not complete.

**Amendment (ADR-050).** `AnchorReceipt` now also carries a required, opaque `external_version` (the exact external object version, for example an S3 version ID), and `receipt_hash` binds it. The local `audit_anchor_submitted` event records it. This lets the optional S3 Object Lock sink verify the retained version rather than only a key.

---

## ADR-049 — Fail-closed recovery for consumed approvals

**Status:** Accepted 2026-11-27.

**Context.** M1 acceptance requires a task interrupted mid-run to resume without duplicate side effects. Mapping the durable boundaries showed one stranded state that prior recovery rules did not close: `ExecutionGateway.execute_write` consumes a single-use approval before writing the project file and recording `execution_runs`. A crash between the file replacement and the success row leaves the approval `consumed`, the task/plan `blocked approval_required`, and no durable execution evidence. Repeating `execute_write` is unsafe because the approval is consumed; marking the task complete or cancelled would either hide a possible write or contradict the evidence rule.

**Decision.**
- Read-only boundaries remain safe to retry explicitly: ADR-045 requeues an in-flight registered read-only step at most once after policy/session/root rechecks, and no model completion is re-sent. A completed read-only step is never repeated.
- Write boundaries remain evidence-bound: the digest-bound approval is created before any write; the human grant/reject decision is single-use; `project.write` rechecks policy, root identity, target hash and audit integrity before consumption; completion requires `approvals.status='consumed'` plus `execution_runs.status='success'`. A successful execution is reconciled idempotently by `complete_task_after_approval` from CLI/API retry.
- Add `SessionTaskStore.fail_task_after_approval_without_evidence(task_id, approval_id)` for a consumed linked approval with **no** successful execution row. It atomically moves the write step, plan and task to `failed` with `error_code`/`stop_reason='execution_unverified'` and appends content-free chained events. No write is attempted, no target is changed, and the terminal result is idempotent on repeated calls. CLI and API retries invoke it when they encounter this state.
- Migration `0010_approval_execution_recovery` adds database transition guards for `execution_unverified` on task/plan/step; older migrations are unchanged. Terminal `completed` requires successful evidence; `cancelled` remains barred when successful evidence exists.
- Recovery never auto-runs after restart. Explicit resume still rechecks policy version/hash, session, registered project root, `task.run`, audit integrity and strict step-binding. Audit failures roll back and leave states unchanged. Stale policy/root and retry-limit breaches fail closed.
- No audit payload, CLI output or event contains file contents, approval diffs, prompts, credentials or project paths.

**Consequences.** A write whose success evidence was never persisted is treated as unverified and fails the task; it is never retried and never claimed complete. This closes the stranded consumed-approval boundary without weakening approval digest or execution-evidence rules. Recovery is not general: delegation, broader step/limit recovery, external anchor backend, real Linux T2 evidence and full M1 acceptance remain open.

---

## ADR-050 — Optional S3 Object Lock audit-anchor sink

**Status:** Accepted 2026-11-27.

**Context.** ADR-048 defined a narrow `AuditAnchorSink` but configured no real backend. The remaining external gap is independent retention of a content-free checkpoint. Amazon S3 Object Lock is a candidate because it provides WORM retention on individual object versions. AWS's current documentation (checked 2026-11-27) states that Object Lock requires S3 Versioning, applies to general purpose buckets (not directory buckets or Outposts), and cannot be disabled after it is enabled. It also states that COMPLIANCE-mode retention cannot be shortened or deleted before expiry by any user, including the root user; the only way to remove it early is to delete the AWS account. In GOVERNANCE mode, a principal with `s3:BypassGovernanceRetention` can delete the version, shorten retention or remove it by sending the bypass header. Uploading an object with a retention period requires a `Content-MD5` or `x-amz-sdk-checksum-algorithm` header.

**Decision.**
- Add an optional `eis[s3]` extra with `boto3`. `eis.core.audit_anchor_s3` accepts injected SDK clients for tests and builds the real client through `boto3.Session(region_name=...)` with **no explicit credentials**, so the standard AWS credential provider chain applies. Credentials are never accepted as arguments, stored or logged. AWS S3 general purpose buckets only; no endpoint override.
- Configuration is explicit and non-secret: `EIS_ANCHOR_BACKEND=s3`, `EIS_ANCHOR_S3_BUCKET`, `EIS_ANCHOR_S3_ACCOUNT_ID` (expected bucket owner), `EIS_ANCHOR_S3_REGION`, `EIS_ANCHOR_S3_RETENTION_MODE` (`COMPLIANCE` or `GOVERNANCE`) and `EIS_ANCHOR_S3_RETENTION_DAYS`. No bucket is created, no versioning or Object Lock configuration is changed, no retention period is chosen by the code, and no default retention duration exists.
- Preflight fails closed unless the caller's expected account owns the bucket and the bucket has versioning `Enabled` and `ObjectLockEnabled` `Enabled`. Every S3 call sends `ExpectedBucketOwner`.
- A checkpoint is the canonical content-free JSON body (`algorithm`, `anchor_id`, `anchor_hash`, `created_at_ms`, `head_hash`, `up_to_seq`) plus content-free metadata (`eis-*` fields including the body SHA-256). The deterministic key is `<prefix><anchor_id>.json`. Upload uses `ChecksumAlgorithm=SHA256` plus `ChecksumSHA256` (satisfying the Object Lock upload requirement), `ObjectLockMode` from configuration, `ObjectLockRetainUntilDate = now + configured days`, and `IfNoneMatch="*"`. A conditional-write conflict (412) retrieves the existing latest version and verifies it; an unexpected 409 or other service error fails closed.
- A receipt is accepted only after retrieving the exact `VersionId`, comparing the body and metadata digest, reading `GetObjectRetention` for that version, and confirming the configured mode and a retain-until date at least the configured duration after the object's `LastModified` (five-minute clock-skew tolerance) and still in the future. The receipt's `external_ref`, `external_version` and `receipt_hash` bind bucket, key, version and anchor hash. Repeated uploads of the same anchor reuse the single version and return the same receipt.
- `AnchorReceipt.external_version` and the receipt-hash binding extend ADR-048; the `audit_anchor_submitted` event stores the opaque version. No project content, prompt, payload text, credential, raw path or bucket secret is stored.
- COMPLIANCE is the only mode that guarantees no principal, including the account root user, can shorten or delete the version before expiry. GOVERNANCE is supported only as an explicit operator choice and is weaker: any principal with `s3:BypassGovernanceRetention` can break it. The adapter never sends a bypass request and should be granted no bypass permission. Operators must not grant that permission to the sink principal or any human role able to assume it.
- Required IAM actions: `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration`, `s3:PutObject` (with checksum and Object Lock headers), `s3:GetObject`, `s3:GetObjectVersion`, `s3:GetObjectRetention`. No `s3:CreateBucket`, `s3:PutBucketVersioning`, `s3:PutBucketObjectLockConfiguration`, `s3:PutObjectRetention`, `s3:DeleteObject`, `s3:DeleteObjectVersion` or `s3:BypassGovernanceRetention` is needed. A bucket policy may add retention limits but is outside this adapter.
- `eis anchor status` prints only non-secret configuration and the preflight result. It exits non-zero when no backend is configured or preflight fails, and never prints credentials.
- Operator-triggered `eis anchor create` loads the explicit S3 configuration, verifies the whole local chain, submits the checkpoint through `AuditAnchorService`, and prints only content-free checkpoint/receipt metadata. `eis anchor verify <anchor_id>` reconstructs the recorded anchor and receipt from the local `audit_anchor_submitted` event, rechecks the local chain prefix, and verifies the exact external object version and retention through the sink. Both commands exit non-zero on missing configuration/SDK, unknown or invalid anchor ID, corrupted chain, tampered receipt/version, insufficient retention or service failure. No scheduler, automatic network call or authenticated API route is added; anchoring remains an explicit operator action.
- Tests use injected fake clients and cover idempotent replay, altered bodies/metadata/mode/retention, a wrong receipt version, wrong/bucket-owner account, missing Object Lock or versioning, insufficient or missing retention, service errors with secret-shaped markers, config validation and CLI fail-closed output. There is no live AWS call, bucket or credential in the test suite.

**Consequences.** A mocked adapter test is not real independent-retention evidence. Real evidence requires an operator to provision an Object Lock bucket, grant the listed permissions without the governance bypass, configure an explicit retention mode and duration, run `eis anchor status`, and then run `eis anchor create` and `eis anchor verify` for at least one anchor and independently retain the result. COMPLIANCE retention is irreversible until expiry, so the duration choice is an operational commitment and cannot be shortened. GOVERNANCE is bypassable and therefore weaker. The adapter does not defend against a compromised AWS account, credential theft, a deleted AWS account, or loss of KMS keys used for encryption; Object Lock does not protect against account deletion or key loss. Object Lock is regional and incurs S3 storage and request charges. M1 remains incomplete until a real backend is provisioned and its independent retention is verified.

---

## ADR-051 — Bounded read-only repository walker for M2

**Status:** Accepted 2026-11-27.

**Context.** M2 needs safe project discovery and profiling, but the M1 registry only provides explicit root registration, canonical identity and race-resistant read-only access. There was no bounded tree walker, no configurable exclusion layer and no scan-incompleteness signal. The first M2 slice must add discovery without reading source contents, without accepting a caller/model root path and without a schema migration.

**Decision.**
- Add `eis.core.repo_walker.walk_project(repository, project_id, config)`. The only root input is a project ID resolved through `ProjectRootRepository`; no absolute path is accepted from a caller or model output.
- Walk metadata through `safe_access.list_directory` and verify the root identity with `safe_access.verify_root` before and after the scan. The safe-access layer skips symlinks and junctions and never follows a link outside the registered root. The walker never calls `read_file`; source contents are not read or returned.
- Always exclude `.git` internals, `.eis`, common secret directories/names, `.env*`, binary/secret suffixes and common cache/build-output directories. Callers may add case-insensitive name or POSIX-relative glob patterns per invocation. Unsafe entry names (separators, `.`/`..`, control characters) are skipped.
- Apply deterministic limits: `max_files` (default 10,000; cap 100,000), `max_depth` (default 32; cap 128), `max_total_bytes` (default 256 MiB; cap 8 GiB, measured as the sum of admitted file sizes) and a 5,000-entry per-directory cap. A result sets `truncated` and exactly one `limit_reason` (`file_count`, `depth`, `bytes` or `entry_limit`) when incomplete, so callers cannot mistake a partial scan for a complete one.
- Return content-free metadata only: project ID, sorted relative POSIX paths, kinds, sizes, directory count, total admitted bytes, excluded count, case-collision groups and limits. Case-fold collisions are detected across admitted file **and directory** relative paths and reported as sorted path groups, never silently merged. No source text, hashes of source text or absolute paths are returned.
- Expose `eis project scan <project_id>` with limit and repeatable `--exclude` options. The CLI prints only summary counters and the limit reason; it does not print absolute roots or file contents.
- Do not add a database migration in this slice. Limits and exclusions are per invocation. Persisted labels, exclusions, scan timestamps, snapshots and profiles remain later M2 work and must use a new migration without rewriting `0005_project_roots`.

**Consequences.** This closes the first M2 discovery slice without expanding M1 tools or M3/M5/M10 scope. The scan is metadata-only, so language/framework/build detection, manifest and lockfile parsing, the read-only Git adapter, incremental rescan, profile provenance and snapshot staleness remain M2 work. A removed or replaced root fails closed rather than returning partial data. The per-directory cap can mark a very wide flat directory incomplete. On Windows the documented `safe_access` identity/link swap window still applies. A local 50k-file fixture scan completed in 1.016 s (fixture creation excluded), well inside NFR-01's 60 s target; this is local benchmark evidence, not a hosted nightly benchmark. M2 is not complete.

---

## ADR-052 — Bounded read-only Git metadata adapter for M2

**Status:** Accepted 2026-11-27.

**Context.** M2 profiles need repository identity and working-tree state without exposing source content, commit messages, remote URLs, credentials or filenames. The existing M1 `git.status` tool runs one bounded status command, but returns a raw branch header and is a model-invoked tool path. M2 needs a dedicated adapter with an explicit registered-project contract, richer repository-kind handling, strict decoding and aggregate counts only.

**Decision.**
- Add `eis.core.git_metadata.read_git_metadata(repository, project_id, config)`. The only project input is a registered project ID resolved through `ProjectRootRepository`; no caller or model path, subcommand or Git argument is accepted. The CLI also exposes this as `eis project git <project_id>` and prints only summary fields.
- Verify the registered root before and after subprocess work. A missing or replaced root fails closed. A `.git` symlink, junction or non-regular/non-directory entry fails closed as `git_metadata_unsafe` before Git runs. A regular `.git` file (linked worktree/submodule) is allowed, with the boundary documented below.
- Invoke Git only with a fixed argument vector and `shell=False`, at the verified root, with stdin closed and stderr discarded. Global options disable optional locks, fsmonitor, untracked cache, submodule summaries, automatic maintenance and automatic GC. The environment is reduced to platform essentials plus fixed Git safety variables; inherited `GIT_*` values such as `GIT_DIR` are not passed through. No `remote`, `log`, `config`, `checkout` or other arbitrary command is run.
- Use only `rev-parse`, `symbolic-ref` and `status` in fixed forms. For non-bare roots, require `--show-toplevel` to equal the registered root, so a parent repository discovered above a subdir is reported as `git_root_mismatch`. Classify a normal repository, a linked worktree (absolute git dir differs from common dir) or a bare repository. Return `not_a_repository`, `git_unavailable`, `git_timeout`, `git_output_too_large`, `git_output_invalid`, `git_command_failed` or `git_metadata_unsafe` as stable content-free codes.
- Apply one overall timeout budget across all commands (default 5 s, maximum 30 s) and a per-command output cap (default 1 MiB). Kill the child on timeout or overflow. Decode scalar metadata as strict UTF-8; invalid output fails closed. Status output is parsed as bytes and filenames are discarded.
- Return only: project ID, repository kind, validated branch (or `none`), current commit SHA (40/64 lowercase hex, or `none` for an unborn HEAD), detached-HEAD flag, working-tree state (`clean`/`dirty`/`not_applicable`) and aggregate `changed`, `staged`, `unstaged`, `untracked` and `conflicted` counts. Never return commit messages, remote names/URLs, individual filenames, absolute paths or stderr. A credential-shaped branch is dropped rather than returned.
- For linked worktrees, Git itself resolves the regular `.git` file and common directory, which may point to the main repository's admin area. The adapter anchors execution at the verified registered root and does not walk that admin area with the repository scanner. This is a documented subprocess boundary, not a traversal performed by EIS. The documented Windows root/link identity swap window still applies.
- Do not add a migration. Git metadata is computed in memory per invocation and is not persisted in this slice. Snapshot/profile persistence remains later M2 work.

**Consequences.** M2 can distinguish a repository, linked worktree and bare repository and record HEAD/working-tree aggregates without reading source content or exposing remotes/messages/filenames. Callers must handle `not_a_repository` and root-mismatch as fail-closed profile outcomes rather than partial profiles. A very dirty repository can exceed the status output cap and fail instead of returning partial counts. Language/framework/build detection, manifest/lockfile parsing, persisted labels/exclusions/snapshots and incremental rescan remain M2 work. M2 is not complete.

---

## ADR-053 — Evidence-based M2 filename detector

**Status:** Accepted 2026-11-27.

**Context.** M2 profiles need language, framework and build-system signals with provenance, but this slice must not read source contents or parse manifests. The walker already returns bounded relative paths. Detection therefore has to be a deterministic heuristic over admitted filenames/extensions only, with explicit evidence and limits, and must not claim runtime truth.

**Decision.**
- Add `eis.core.repo_detector.detect_project(repository, project_id, walk_config, detection_config)`. It resolves only a registered project ID, runs the existing bounded walker, and applies rules to `WalkResult.files` only. It never calls `read_file`, never opens a manifest, never invokes Git or a package manager and never accepts a root path.
- Languages use bounded extension and specific filename rules. Frameworks/build systems use only recognized manifest/config filenames and narrow filename patterns (for example `next.config.*`, `angular.json`, `pom.xml`, `Cargo.toml`, `go.mod`, `package-lock.json`, `*.csproj`). Directory names and Git metadata are never evidence.
- Every detection carries `kind` (`language`, `framework`, `build_system`), `name`, deterministic `rule_id`, `confidence` (`low`/`medium`/`high`), sorted relative `evidence_paths`, pre-cap `evidence_count` and per-detection `truncated`. The detector version is `repo-detect-v1`. Language confidence is upgraded to high only at three or more evidence paths; ambiguous `.h` remains low-confidence `C/C++`.
- Mixed-language and monorepo repositories return every matching detection scoped by relative evidence path; no primary-language winner is chosen. Conflicting manifests are all reported. Unknown extensions create no detection. Case-collision groups from the walker are propagated and paths are never merged.
- Bounds are deterministic: at most 100 detections, 50 evidence paths per detection and 1,000 total evidence paths by default (with explicit supported maxima). Results distinguish scan truncation (`scan_truncated`/`scan_limit_reason` from the walker) from detector truncation (`truncated`/`limit_reason`). Unsafe absolute/traversal/oversized paths in a manually supplied walk are excluded and counted as invalid. Matching is case-insensitive; evidence paths retain their exact admitted spelling.
- Expose `eis project detect <project_id>`. The CLI prints only counts, rules, confidence and truncation flags; it does not print evidence paths, absolute roots or file contents. Core callers receive the bounded evidence model.
- Do not add a migration or persist detections in this slice. Detection results are in-memory heuristics, not guaranteed build/runtime truth: a manifest may be stale, unused, copied or declare an ecosystem whose code is absent.

**Consequences.** M2 gains an evidence-backed profile input without content reads, manifest parsing, network access or schema changes. Callers must treat confidence as heuristic and must not turn a detection into a build/runtime claim. Excluded, truncated, unknown-extension, empty and binary-only repositories can legitimately produce no detections. Persisted snapshots/profiles, incremental rescans and project APIs remain later M2 work. M2 is not complete.

---

## ADR-054 — Bounded M2 manifest parser allowlist

**Status:** Accepted 2026-11-27.

**Context.** The filename detector identifies likely ecosystems without opening files. The next profile step needs a small amount of normalized metadata from manifests/lockfiles, but arbitrary project-file access or manifest parsing would widen the trust boundary. The initial parser set must therefore be narrow, standard-library only and subordinate to the walker/safe-access limits.

**Decision.**
- Add `eis.core.repo_manifests.parse_project_manifests(repository, project_id, walk_config, parser_config)`. It accepts only a registered project ID, runs the existing bounded walker, and only opens walker-admitted entries whose basename is in this allowlist: `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock`, `go.mod`. Reads use `safe_access.read_file` with the registered record; no caller/model root path is accepted.
- Enforce limits before parsing: overall deadline (default 2 s, max 10 s), per-file bytes (default 256 KiB, max 1 MiB), total admitted bytes (default 1 MiB), manifest count (default 20) and dependencies per file (default 50). Oversized known-size files are not read. Results distinguish walker scan truncation from parser truncation (`manifest_count`, `total_bytes`, `time`, `dependencies`).
- Use standard parsers only: JSON with a duplicate-key-rejecting hook, `tomllib`, and strict line subsets for `go.mod`/`requirements.txt`. Reject invalid UTF-8, malformed syntax, duplicate keys, excessive nesting, unsupported lock/go versions and invalid dependency names/versions with stable content-free issue codes. Unknown fields are ignored; scripts and URLs are never extracted or returned.
- Return only bounded normalized provenance per file: format, parser version `manifest-parse-v1`, relative path, SHA-256 of the exact bytes read, safe fixed field names present, declared version where validated, and validated dependency name/version/kind entries (capped). `go.mod` dependency paths are counted but not returned.
- Preserve monorepo/conflicting evidence without choosing a primary project. Propagate walker case collisions. Deterministic sorting is used for candidates, manifests, issues and dependencies.
- Expose `eis project manifests <project_id>` with summary-only output (format, counts, fields, declared version, hash and truncation; issues as codes). It does not print evidence paths, raw text, scripts, roots or contents.
- Do not add a migration or persist parsed results in this slice.

**Consequences.** M2 can consume normalized dependency evidence without broadening file access or executing project tooling. A dependency appearing in a manifest does not prove it is installed, resolved or reproducible. Malformed or unsupported files produce per-file issues while other admitted manifests may still parse; a replaced root fails the whole operation through the walker/safe-access path. Additional formats require a new explicit allowlist decision and tests. M2 is not complete.

---

## ADR-055 — Persisted M2 scan settings and snapshot history

**Status:** Accepted 2026-11-27.

**Context.** The walker, Git adapter, detector and manifest parser return in-memory results. M2 profiles need durable per-project labels/exclusions, scan timestamps/provenance and append-only history without storing source contents, raw manifests or absolute paths. Registry rows are deleted on explicit root removal, so snapshot history must survive that lifecycle event as stale evidence rather than being cascade-deleted.

**Decision.**
- Add migration `0011_project_scan_history` with `project_scan_settings` and `project_snapshots`; never edit older migrations. Settings store validated labels/exclusions JSON, a monotonic version and timestamps per project ID. Snapshots store scan ID, project ID, root SHA/identity hashes, lifecycle status, creation/completion timestamps, walker/detector/parser versions, configuration hash, bounded content-free summary JSON, summary hash and truncation/limit state.
- Validate project IDs through the existing resource contract. Labels are capped (20 × 64 chars, safe character set); exclusions are capped (100 × 256 chars, relative POSIX globs without traversal/absolute/backslash/control characters). Values are deduplicated case-insensitively and stored sorted. Errors are stable codes and never echo values.
- `eis project scan` is now the explicit snapshot operation: it merges persisted exclusions with invocation patterns, runs one walker result through detector and parser, computes a configuration hash from settings/version and effective configs, and records one snapshot. No scheduler, background rescan or network activity is introduced.
- Snapshot writes are transactional with audit-chain events (`project_scan_snapshot_created` and, when applicable, `project_scan_snapshot_superseded`). Settings updates are transactional with `project_scan_settings_updated`. Audit failure rolls back the whole write.
- History is append-only at the DB level: snapshot content columns are immutable by trigger; deletes abort; the only updates allowed are `current -> superseded` (with `superseded_by`) and `current -> stale` (with a reason). A partial unique index permits at most one current snapshot per project.
- Stale semantics: changing labels/exclusions marks the current snapshot stale (`configuration_changed`); registry removal marks it stale (`root_removed`) in the same transaction as the removal audit event; listing/reading reconciles a missing, unavailable or replaced root (`root_removed`/`root_unavailable`/`root_replaced`) before returning history. Stale rows remain queryable history and are never rewritten to current or deleted.
- Summaries are bounded normalized outputs only (counts, detection/manifest summaries, relative manifest provenance and issue codes). They contain no source contents, raw manifest text, scripts, absolute roots, remote URLs or credentials. The CLI prints counts/versions/hashes and scan lifecycle fields, never setting values or absolute roots.
- Expose narrow CLI operations: `project labels`, `project exclusions`, `project scans`, and snapshot recording through `project scan`. No project API route is added in this slice.

**Consequences.** M2 can retain settings and scan provenance across restarts while preserving the append-only audit model. Root removal no longer erases scan history. Settings rows for a removed root remain stored but cannot be updated until the same project is registered again; snapshot listing still works and reconciles stale state. Incremental rescans, snapshot retention/purge policy, profile derivation and a project API remain later M2 work. M2 is not complete.

---

## ADR-056 — Durable M2 project profiles from snapshots

**Status:** Accepted 2026-11-27.

**Context.** Scan snapshots store bounded walker/detector/parser outputs, but M2 profiles need a durable, immutable interpretation of one snapshot with explicit provenance. Profile reads must not rescan or reread the project, and a profile must not silently stay current after its source snapshot, configuration or root stops matching.

**Decision.**
- Add migration `0012_project_profiles` with `project_profiles`: deterministic profile ID/hash, project/snapshot binding, root SHA/identity hashes, configuration and source-summary hashes, walker/detector/parser versions, bounded normalized `profile_json`, lifecycle status, completeness/confidence, truncation state and timestamps. Profile content is trigger-immutable and deletes abort; only `current -> superseded/stale` lifecycle transitions are allowed, with at most one current profile per project.
- Derive profiles only from a stored completed snapshot summary (`eis project profile derive`). No rescan or file read occurs during derivation or reads. A profile is bound to project ID, snapshot ID, root hashes, configuration hash, source summary hash and component versions; its deterministic `profile_hash` covers those bindings plus the normalized fields. Re-deriving the same snapshot returns the existing profile idempotently.
- Normalized fields are bounded and content-free: language/framework/build-system detections (name, rule, confidence, evidence count and bounded relative evidence paths from the snapshot), validated manifest dependencies with manifest provenance, scan counts and case-collision/unknown/invalid totals. No source contents, raw manifests, scripts, absolute roots, remotes or credentials are stored.
- Completeness reflects evidence quality: if the source scan or detector/parser output was truncated, the profile is `partial` with `low` confidence and an explicit limit reason; it is never presented as complete. A complete scan with detections/manifests is `high`; a complete empty scan is `medium`.
- Stale propagation is explicit and transactional: snapshot supersession marks its profile stale (`snapshot_superseded`); settings/configuration changes and root removal/replacement mark it stale with the corresponding reason; reads reconcile the current profile against its source snapshot/root/settings version. Historical profiles remain queryable and are never rewritten to current or deleted.
- Profile creation/supersession/stale transitions append content-free audit events in the same immediate transactions; audit failure rolls back. Expose narrow CLI operations `eis project profile derive|show|list`; default output is summary-only, and evidence paths print only with `--evidence`.

**Consequences.** M2 can retain derived profile history without rescanning and can distinguish current evidence from stale/superseded history. A profile derived from an already stale/superseded snapshot is born stale rather than masquerading as current. Retention/purge policy, derived-profile freshness beyond snapshot/settings/root reconciliation, incremental rescans and a project API remain later M2 work. M2 is not complete.

---

## ADR-057 — Explicit M2 retention with tombstone-mediated purge

**Status:** Accepted 2026-11-27.

**Context.** Snapshots and profiles are append-only, but retained history grows indefinitely. A retention operation must be opt-in and explicit, must never delete current evidence or records still referenced by retained provenance, and must preserve auditability after deletion. Simply dropping the append-only triggers would weaken the integrity model established in ADR-055/056.

**Decision.**
- Add migration `0013_project_retention` with a permanent `project_retention_tombstones` table (batch, project, record kind/ID/hash, status at purge, record timestamp, cutoff, purge time, actor code). Tombstone rows are themselves append-only (update/delete abort). The unconditional snapshot/profile delete triggers are replaced by conditional retention triggers: a row may be deleted only when it is not current, a matching tombstone exists in the same transaction, and (for snapshots) no profile still references it.
- Retention is explicit per project and cutoff: `preview` computes eligible superseded/stale snapshots/profiles strictly older than the cutoff (`completed_at`/`created_at < cutoff_ms`), protecting current records and any record referenced as `snapshot_id`/`superseded_by` by a retained snapshot/profile. Preview is read-only and reports counts plus oldest/newest eligible timestamps only.
- `purge` requires an explicit project ID, explicit cutoff and the CLI `--confirm-purge` flag. In one immediate transaction it inserts tombstones, deletes eligible profiles then snapshots, and appends one content-free `project_retention_purged` audit event. Audit failure rolls back tombstones and deletions together. Settings rows, project roots, audit-chain events and unrelated projects are never deleted. A purge after root removal may delete stale history while retaining settings/tombstones/audit provenance.
- Deletion is **not recoverable** from the database: tombstones plus audit events preserve IDs, hashes, statuses, timestamps and counts, but summary/profile bodies are gone. Operators must back up the database before an explicit purge if recovery is required. No scheduler or automatic purge is introduced.

**Consequences.** Operators can bound snapshot/profile growth without weakening current-evidence or reference integrity, and the audit trail remains verifiable after purge. Tombstones retain minimal provenance forever (until a future explicit tombstone-retention decision), which is intentional. Incremental rescans, a project API and any tombstone compaction remain later work. M2 is not complete.

---

## ADR-058 — Safe incremental M2 rescan with hash-verified manifest reuse

**Status:** Accepted 2026-11-27.

**Context.** Re-running every scan re-parses every allowlisted manifest even when nothing changed, but an incremental shortcut must never return a different result from a full scan: same-size edits, renames, removals, exclusion changes and root replacement must all be detected, and parser time/count/byte truncation must stay deterministic for a given root/configuration.

**Decision.**
- Incremental rescan is explicit (`eis project scan --incremental`, optional `--baseline-scan-id`) and operates only on a registered project ID. No schema change: no new migration is added; baseline binding lives in the snapshot summary's `incremental` block (baseline scan ID/summary hash, mode, reused/reparsed manifest counts, fallback reason, file counts), which is covered by the snapshot `summary_hash` and the existing audit transaction.
- A fresh bounded walker run always executes with the effective persisted+invocation configuration, so the admitted file set, sizes, exclusions, case collisions and root identity are ground truth from the walker. Timestamps are never trusted; no file list is persisted.
- Detection is recomputed from the fresh walk exactly as a full scan. For manifests, every admitted allowlisted candidate is read through `safe_access` under the same per-file caps and SHA-256 hashed; the baseline parse (validated dependency/field entries from the baseline summary) is reused only when the hash matches exactly, the candidate format matches, and the baseline is the current, non-truncated snapshot with identical walker/detector/parser versions, root SHA/identity and configuration hash. Changed, new, previously-failed or oversized candidates are reparsed or issued exactly as the full parser would (subset parse under identical caps).
- Any uncertainty — no/stale/superseded/invalid baseline, version or configuration change, root change, truncated baseline, candidates exceeding parser count/byte caps, or a file changing size during hash reads — falls back to the exact full-scan parse and records `mode=full_fallback` with a content-free reason. The resulting summary excluding the `incremental` block equals a clean full rescan for the same root/configuration. Partial/truncated new walks stay partial and are never presented as complete.
- Recording reuses the existing snapshot transaction: the baseline is superseded through lifecycle rules, bound profiles go stale with `snapshot_superseded`, history is preserved, and audit failure rolls back with no partial state. Retention tombstone protections are untouched. No scheduler is introduced.

**Consequences.** Unchanged manifests skip re-parsing but are still walked and hash-read, so incremental cost is lower-bounded by metadata walk + manifest reads; local gated measurements (40 manifests/120 sources) showed incremental ≈ full wall-clock, and no speedup is promised. Correctness is prioritised over savings: same-size edits are caught by content hash, removals/renames by the fresh walk, and every doubtful case degrades to the full path. A project API and the hosted 50k NFR-01 benchmark remain later M2 work. M2 is not complete.

---

## ADR-059 — Bounded bearer-authenticated M2 project API

**Status:** Accepted 2026-11-27.

**Context.** The CLI is the complete local M2 interface, but other local tooling needs the same safe summaries over the existing authenticated HTTP API. Project data is sensitive-adjacent (roots, evidence, dependencies), the API has a single local bearer token with no per-project ACLs, and reads must never trigger implicit scans or mutate state beyond existing store reconciliation.

**Decision.**
- Add five bearer-authenticated routes under `/api/v1/projects/{project_id}`: project summary, scan page, current scan, profile page, current profile, plus an explicit `POST .../scans`. No other project operations are exposed over HTTP; the CLI remains the complete local interface (register/remove/labels/exclusions/git/detect/manifests/retention stay CLI-only). No migration is added.
- Projects resolve only by registered project ID through the existing stores; request/response schemas are strict (`extra=forbid`), IDs are validated, limits are 1–100, unknown/duplicate query fields are rejected, and scan requests accept only bounded walker limits/exclusion patterns. Responses contain only IDs, statuses, timestamps, component versions, hashes, counts, completeness/confidence and content-free limit/stale/fallback codes — never absolute roots (only root SHA-256/identity), source or manifest contents, dependency values, settings values, remotes, credentials or audit payloads. Evidence paths are relative, returned only with explicit `include_evidence=true`, and capped at 100.
- History pagination uses opaque HMAC-signed cursors (keyed by the local token, like audit cursors) binding project ID, kind, `after_id` and the head item (`head_id`/`head_created_ms`); malformed/wrong-project/wrong-kind cursors are 422 and head changes or out-of-window positions are 409 `stale_cursor`. Pages are served from the newest ≤100 rows; no implicit scans occur on reads, and store reconciliation semantics are preserved (removed roots report `root_status=removed` with history, replaced roots report `replaced`).
- `POST .../scans` is explicit only and reuses the existing full/incremental scan services with persisted exclusions merged, the existing audit transactions (actor `api_user`) and bounded walker/parser caps; there are no background jobs. Broken audit chains fail closed with 503 and no partial scan/state change; root replacement is 409 and missing projects 404, with content-free error codes only.
- The generated OpenAPI document (served at `/api/v1/openapi.json`; no static file is committed) is the contract and is asserted in tests.

**Consequences.** Local tooling can read project/scan/profile summaries and trigger explicit scans without new credentials, paths or unbounded payloads, while the single-token model remains honestly documented (no per-project authorization boundary exists to bypass; isolation is by registered-ID scoping and bearer protection). The hosted 50k NFR-01 benchmark remains later M2 work. M2 is not complete.

---

## ADR-060 — Hosted nightly NFR-01 benchmark (absolute 60 s threshold)

**Status:** Accepted 2026-11-27.

**Context.** NFR-01 requires a cold scan of a 50k-file repository in ≤60 s on a 4-core laptop, excluding dependency downloads (docs/EIS_PRODUCT_SPEC.md). Local gated evidence exists (walker-only 1.719 s locally; full scan+profile 6.062 s locally), but timing assertions in pull-request CI are flaky and slow, and hosted runner hardware differs from the reference laptop.

**Decision.**
- Add `scripts/benchmark_nfr01.py`: it deterministically generates a synthetic 50,000-file fixture (100 directories × 500 files; 40 `.py` files; 5 allowlisted manifests; no secrets, `.env`, credentials or real contents), registers it, and times the real scan path — bounded walker + detector + manifest parsing + audit-atomic snapshot persist, plus durable profile derivation — in a fresh process, followed by one warm repeat that must produce identical summaries/hashes. Fixture creation is timed/reported separately and excluded from the asserted elapsed, matching the existing local benchmark convention; there are no dependency downloads or network calls.
- Assertions: exact admitted file/directory counts, no truncation/limit reason, zero manifest issues, exact manifest count, deterministic hashes across runs, and cold scan+profile elapsed ≤60.0 s (the unchanged NFR-01 threshold; walker safety limits are not altered). Violations write a `fail` result and exit non-zero.
- Publish only a small machine-readable JSON result (environment, fixture parameters, creation/scan/profile/warm timings, threshold, checks, hashes, counts; no absolute paths) as a workflow artifact (30-day retention) plus a concise step summary. The generated fixture is deleted and never uploaded.
- Run it in a dedicated `.github/workflows/nfr01.yml` on a nightly schedule and manual `workflow_dispatch` only — never on pull requests. Least privilege (`contents: read`), 20-minute timeout, non-cancelling concurrency per ref, full-SHA-pinned actions, no repository secrets, credentials not persisted.
- No regression-percentage baseline is stored: the nightly gate asserts the absolute NFR-01 threshold only. Hosted timing is evidence for that runner class (ubuntu-latest, 4 vCPU class), not a universal guarantee for the reference laptop.

**Consequences.** NFR-01 has reproducible hosted evidence without slowing or destabilising PR CI, and failure is a visible scheduled-job failure with an artifact. Runner variability remains a documented limitation; any future optimisation must be proposed with before/after hosted data rather than by weakening limits or the threshold. With this slice all M2 roadmap slices have implementation evidence; the milestone completion declaration and retrospective remain an owner decision. M2 is not declared complete by this ADR.

---

## ADR-061 — M3 incident knowledge v1: classified text, versioned signatures, evidence-gated verification

**Status:** Accepted 2026-11-27.

**Context.** M3 needs durable incident/root-cause/solution knowledge with deterministic signatures before any retrieval (FTS5), scoring (ECS), PAM or Obsidian work. Incident text is untrusted and may contain sensitive operational detail; it must be classified, bounded and never confused with M2 scan data or echoed into audit/provider channels. The aspirational schema in EIS_DATABASE_SCHEMA.md §6 splits root causes/solutions/verifications into several tables with confidence and environment JSON; this first slice deliberately implements the smallest foundation that preserves those semantics without pre-building later milestones.

**Decision.**
- Add migration `0014_incident_knowledge` only: one `incidents` table (registered `project_id` or null — validated against the project registry at capture, never a root path; normalized title/symptom/error/root-cause/solution text; validated `error_code` token; `signature_hash` + string `signature_version`/`norm_version` so historical rows coexist across rule versions; state `hypothesised|verified`; creator; timestamps) with content-immutable lifecycle triggers (only `hypothesised -> verified` plus `updated_at`), and an append-only `incident_verifications` table (method `manual_review|test_run|execution`, optional evidence SHA-256, verifier, timestamp). No FTS, scoring, PAM, Obsidian, retrieval or provider calls in this slice.
- Classification: metadata (IDs, project ID, state, versions, signature hash, timestamps, creator/verifier codes, field lengths/presence flags) is safe for default CLI output and audit payloads. Incident text after normalization is private local data stored only in SQLite: it is never written to audit events, never printed by default CLI output (`show --text` is the explicit local opt-in), and never sent to an external provider in this slice. Users must not paste secrets into incident text; no redaction completeness is claimed.
- Normalization `incident-norm-v1`: Unicode NFC, CRLF/CR→LF, per-line trailing-space/tab strip, 3+ newline runs collapse to 2, outer blank lines removed; control chars other than LF/TAB, DEL, lone surrogates, oversized or empty-after-normalization inputs are rejected with content-free codes. Signature `incident-sig-v1` hashes normalized title+symptom+error text and error code only (not root-cause/solution), so reformatting-stable matching survives different proposed fixes; unknown stored versions fail closed on verification.
- Provenance/verification: capture always starts `hypothesised` with creator + timestamps. State becomes `verified` only by appending a verification row in the same audit transaction; `test_run`/`execution` require a 64-hex evidence hash, `manual_review` records the human verifier. There is no path to label a fix verified without recorded verification evidence. Project removal does not delete incidents; their registered-ID provenance remains readable.
- Writes are transactional with content-free chained audit events (`knowledge_incident_created`, `knowledge_incident_verified`); broken chains/failing sinks roll back with no partial state, following existing store patterns. Incident text is untrusted data and is never executed.

**Consequences.** Later M3 slices can add FTS/ECS/retrieval over the normalized text and must handle `signature_version`/`norm_version` coexistence rather than rewriting history. Splitting root causes/solutions into their own tables (per the aspirational schema) is deferred until retrieval needs it. M3 is not complete: retrieval Recall@5, ECS invariants, reuse assessment, PAM and Obsidian remain future slices.

---

## ADR-062 — Local-only FTS5 incident index with safe query grammar

**Status:** Accepted 2026-11-27.

**Context.** Incident knowledge needs local full-text retrieval before ECS scoring/RRF reuse assessment, but indexed text is private incident data (A3/C2): queries and text must never reach providers, APIs, logs, audit payloads or telemetry, lifecycle/verification semantics must not change, and FTS5 availability varies by SQLite build.

**Decision.**
- Add migration `0015_incident_fts` only: an external-content FTS5 table `incidents_fts` over exactly the five approved private text columns (`title_norm`, `symptom_norm`, `error_norm`, `root_cause_norm`, `solution_norm`) with `tokenize='unicode61 remove_diacritics 1'`, a transactional `'rebuild'` backfill of existing rows, and insert/update/delete synchronization triggers. FTS5 is required: on a build without it the migration CREATE fails fail-closed rather than leaving a partial index. Incident immutability/verification semantics are unchanged (the update trigger only re-syncs identical text on the permitted state transition; the existing no-delete trigger means the delete path is inert until a future retention decision).
- Bounded local CLI `eis knowledge search "<terms>" [--project ID] [--limit N]` only. Safe grammar (`incident-search-v1`): 1–16 literal terms (≤64 chars each, ≤512-char query) of letters/digits/`_`/`-`, combined as quoted-phrase AND; FTS operators, quotes, colons, asterisks, parentheses and column filters are rejected with a content-free code, never passed through. SQL is parameterized; execution is bounded by a 5-second SQLite progress-handler deadline, result limit 1–100, and deterministic ordering (`rank`, `created_at DESC`, `id DESC`).
- Scoping is explicit: `--project` restricts to that registered ID (a filter, never a path; unknown IDs simply match nothing, malformed IDs are rejected); omitting it searches all local incidents — documented cross-project behavior for the single local user, with no scope ever widened silently.
- Results expose only safe metadata (incident ID, state, project ID, signature hash, timestamp, bounded rank). Private text remains available only through `incident show --text`. Search appends no audit event and persists no query; missing/corrupt indexes and unavailable FTS5 fail closed with `incident_index_unavailable`, timeouts with `search_timeout`, neither leaking SQL, text, paths or query content.
- Sensitivity note: FTS shadow tables contain the same private text/token data as the incidents table and backups of the database therefore carry the same classification; users must not store secrets in incident text (no secret detection is claimed).

**Consequences.** Local retrieval works over normalized incident text with deterministic, bounded, private behavior on verified SQLite builds (local 3.53.1; CI matrix exercises 0015 on Ubuntu/Windows/macOS). ECS scoring, RRF/applicability retrieval and reuse assessment remain later slices and must consume this bounded metadata/rank surface rather than raw queries to providers. M3 is not complete.

---

## ADR-063 — Persisted deterministic ECS scores from recorded facts only

**Status:** Accepted 2026-11-27.

**Context.** EIS_MEMORY_ARCHITECTURE.md §4 defines ECS = 100*(0.45V+0.25E+0.20*A+0.10R) with documented component scales, requires stored breakdowns, and rejects verified states with V<1.0. Today's persisted provenance is narrower than the formula's evidence/applicability vocabulary: there are verification rows (method + optional evidence hash) and normalized incident text, but no artifact/tool-output evidence records and no stack/version fields on incidents.

**Decision.**
- Persist scores (migration `0016_incident_scores`): append-only `incident_scores` rows bind incident ID, ECS + all four components, formula version `ecs-v1`, applicability level, evidence kind, verification basis, state at scoring, age days, a target-context hash, a facts hash, safe source-facts JSON (booleans/counts/state only — never incident text), and calculation timestamp. Unique `(incident_id, facts_hash)` enforces idempotency: recomputing with identical facts, context and calculation instant returns the existing row; new evidence or a new calculation instant appends history and never overwrites. Writes are atomic with a content-free `knowledge_incident_scored` audit event.
- Conservative persisted-fact mapping (no inference from hashes or missing fields): run verification *with* evidence hash → V=1.0 (`run`); manual review → V=0.9 (`manual`); captured error text without verification → V=0.5 (`observed`); otherwise V=0.2 (`hypothesised`); superseded → V=0.0 (supported by the pure function for future records; the current schema cannot produce superseded incidents). A `verified` state with V<1.0 is rejected (`ecs_inconsistent_verification`) — notably, a manual-review-only incident flipped to verified by the store is unscorable until run evidence exists; this strictness is intentional per §4.
- Evidence quality E: every record capturable today maps to `user_statement` 0.6 (creator-recorded). An evidence hash alone never implies tool-output (0.8) or artifact+tool-output (1.0) evidence; those kinds (and `model_reasoning` 0.3 / `none` 0.0) exist only as explicit pure-function inputs until an evidence table persists them.
- Applicability A: only from explicit caller-supplied target context (stack/version tokens + asserted level), bound by `target_context_hash`; `exact` requires stack+version, stack-levels require stack, default is `unknown` 0.2. The relationship is asserted, never inferred from incident text.
- Recency R = exp(-age_days/365) from incident creation to the calculation instant, age clamped at 0 for future timestamps. Rounding is stable: components half-even to 6dp, ECS half-even to 2dp from raw components. ECS is a documented heuristic, not a probability.
- CLI `eis knowledge incident score|scores` is summary-first (components/basis/versions/hash only, no incident text), computed-on-explicit-command only; no audit event is written for reads, and no RRF/retrieval/PAM/Obsidian/provider work is included.

**Consequences.** Scores stored today are reproducible from their recorded facts/context and remain valid explanations when evidence or rules change (new rows, `ecs-v1` coexistence via the version column). The E=1.0/0.8 tiers and non-unknown A tiers require future provenance (evidence records / stack fields) rather than inference. M3 is not complete: ECS invariants are table-tested at component level, but retrieval ranking consumption remains a later slice.

---

## ADR-064 — Local lexical/structured retrieval: RRF fusion, ECS rerank, counted applicability exclusions

**Status:** Accepted 2026-11-27.

**Context.** Memory §5 defines candidate generation (FTS5, structured filters, optional PAM), RRF merge (k=60), rerank 0.6*text+0.4*ECS, then hard applicability filtering with counted exclusions. This slice implements the local lexical/structured subset only: no PAM/semantic path, and the v1 incident schema has no stack/version fields, so applicability cannot be read from incident prose.

**Decision.**
- No migration. `eis.core.retrieval.retrieve_incidents` is read-only and writes nothing (no audit events, no persisted scores): missing/context-mismatched ECS values are computed ephemerally from recorded facts via the pure ECS computation and labelled `computed` (or `fallback` when the verified-state invariant would reject, recomputed without the verified claim); matching persisted scores (same target-context hash) are labelled `matched` and never substituted across contexts.
- Candidate sources, each capped at the pool size (default 50, max 200): `fts` via the existing bounded FTS5 grammar/deadline; `signature` via exact signature-hash and/or validated error-code lookup; `structured` via newest incidents honoring explicit project-scope/state/since filters. Sources are fused with Reciprocal Rank Fusion k=60 and deduplicated by incident ID with merged per-source ranks as provenance. text_score = min(1, RRF*61); final = 0.6*text_score + 0.4*(ECS/100); deterministic ordering (final, RRF, created_at DESC, id ASC); top-k default 10, max 50.
- Target context binds either explicit validated stack/version/framework tokens or a target project's current profile (derived stack = first profile language token, framework = first framework token, framework major = leading integer of the matching dependency version; explicit tokens win per field). Stale/missing profiles degrade to `profile_unavailable` with explicit tokens only. Applicability is never inferred from incident prose and no root paths or model authority are accepted.
- Hard applicability filtering runs after reranking and never drops silently: with a target context present, a candidate passes only with a persisted score for that exact context hash asserting `exact`/`same_stack_different_version` (or `analogous` with `--allow-analogous`; `exact` only under `--require-exact` or when a framework major is required), otherwise it is counted under `applicability_unknown` or `applicability_mismatch` in the result summary. Without target context nothing is filtered. `--project` scope is a hard SQL-level filter for every source; unscoped retrieval is the documented local cross-project mode.
- Output is metadata only (IDs, state, project, signature hash, timestamps, source ranks, RRF/text scores, full ECS breakdown) — no incident text, queries, roots or dependency values; queries are never persisted/audited/logged. Empty results are valid and no candidate is labelled a recommended fix. CLI: `eis knowledge retrieve`.

**Consequences.** Retrieval ranking is reproducible from recorded facts and respects the documented pipeline order, with the honest limitation that hard applicability currently keys off context-bound score assertions (incident stack fields do not exist yet) — candidates without such scores are counted exclusions, not silent drops or inferred passes. Reuse assessment, PAM and Obsidian remain later slices. M3 is not complete.

---

## ADR-065 — Evidence-backed reuse assessment: persisted, hypothesis-only, fail-closed on unusable profiles

**Status:** Accepted 2026-11-27.

**Context.** Memory §6 requires a ReuseAssessment comparing source and target across language, framework, dependencies, architecture, environment, error signature and fix preconditions, with concrete differences and required verification, never inheriting the source's verified state. Today's persisted evidence is asymmetric: project profiles carry primary language/framework/build-system detections and validated dependency names/versions, while incidents carry no stack fields and no snapshot link — so several §6 dimensions cannot be evidenced from stored facts and must not be inferred from incident prose.

**Decision.**
- Persist assessments (migration `0017_reuse_assessments`): append-only rows bind incident ID, source/target project and profile IDs, both context hashes, verdict, comparable/difference counts, per-dimension outcomes and provenance-linked differences (JSON), the source solution SHA-256 (never its text), incident state at assessment, assessment version `reuse-assess-v1`, and a facts hash. Unique `(incident_id, facts_hash)` makes identical inputs idempotent; changed inputs/rules create a new version. Writes are atomic with a content-free `knowledge_reuse_assessed` audit event; assessments are trigger-immutable.
- Comparable dimensions are exactly five, each decided only when both sides carry evidence: primary language, primary framework, framework major (leading integer of the matching dependency version), primary build system, and dependency sets (missing-name summaries capped at five per side). Everything else — runtime versions, architecture, environment, fix preconditions — is `unknown` in this slice because no persisted evidence supports it; such dimensions are reported as unknown, never invented.
- Verdicts: fewer than three comparable dimensions → `insufficient_evidence`; zero differences → `applicable`; one or two → `partially_applicable`; three or more → `not_applicable`. Every verdict is a hypothesis (`solution_status=hypothesis`, required new verification): the solution is hashed only, never executed, and the target/incident verification state never changes.
- Provenance is fail-closed: each side resolves from a current, complete (non-partial, non-truncated) profile — by explicit profile ID or the project's current profile — or from strictly validated explicit tokens. Missing (`profile_not_found`), stale (`profile_stale`) and partial (`profile_partial`) profiles abort with content-free codes and write nothing. Root paths and model-derived authority are never accepted.
- CLI `eis knowledge incident assess|assessments` is summary-first: verdict, counts, profile IDs, per-dimension outcomes and evidence-linked differences (tokens/names/versions from profiles), never incident or solution text (text stays behind the existing `incident show --text` path).

**Consequences.** Assessments stored today are reproducible explanations of exactly which profile evidence differed, and cannot overclaim beyond it. Direct stack/precondition dimensions await incident stack fields or evidence records in later slices. M3 is not complete: PAM and Obsidian remain.

---

## ADR-066 — Optional PAM adapter: EIS-defined contract, null default, consent-gated HTTP

**Status:** Accepted 2026-11-27.

**Context.** Memory §7 defines an EIS-owned PAM contract (`GET /v1/health`, `GET /v1/capabilities`, `POST /v1/search` with `{query, filters{project_ids,kinds}, top_k, index_version?}` → `{index_version, results[{document_id, score, snippet, metadata.kind}], truncated}`), requires a null default, 3 s timeout with one connect retry, a 5-failure/60 s circuit breaker, explicit version negotiation, and local fallback on failure. PAM is independent (ADR-012); no compatibility with any unspecified third-party service is claimed or implied — the contract implemented here is exactly the §7 shape.

**Decision.**
- Typed `PamAdapter` protocol (`health`, `search`) in `eis.core.pam`. `NullPAMAdapter` is the default everywhere: it returns no candidates with notice `disabled`, so local FTS/RRF retrieval is byte-identical when PAM is absent.
- `HttpPAMAdapter` implements only the §7 contract over injected `httpx` transport (sync client, redirects off): 3 s timeout, one retry on connect errors only, 256 KiB streaming response cap,≤100-result cap and requested-top-k cap, strict response schema validation (exact keys, finite 0–1 scores, ≤500-char snippets discarded at the boundary, kind allowlist, `pam:` document IDs), and a circuit breaker opening for 60 s after 5 consecutive failures. Snippets and response bodies are never stored, returned, logged or audited.
- Configuration is explicit env (`EIS_PAM_BASE_URL`, optional `EIS_PAM_TOKEN`): URLs with credentials, query or fragment are rejected. Status reporting (`eis knowledge pam status`, `pam_status`) reveals only configured/not-configured and consent state — never URL or token. An `api_version` other than 1 disables the adapter (`unsupported_version`); version is negotiated via health/capabilities probes.
- Consent/classification gate runs before any transport: the injected authorize callable must approve the data class (queries default to C2; C3 is always refused). CLI wiring uses the existing `ConsentGate` with durable `ConsentStore` lookup for provider `pam` (grantable via `eis consent grant --provider pam`); without active C2 consent retrieval continues locally with notice `consent_required` and zero transport calls.
- Retrieval integration is opt-in (`eis knowledge retrieve --pam`): mapped `pam:<incident_id>` candidates join RRF as the `pam` source after local scope re-checks (cross-scope mappings counted `pam_scope_excluded`); unmappable/unknown documents are returned separately as `pam_semantic_only`/`untrusted` remote hits with metadata only. Any failure (outage, invalid response, consent, circuit open) falls back to unchanged local ordering with a safe notice code. Remote results can never mutate incidents, scores, verifications, assessments or audit state.
- No migration, no API routes, no Obsidian, no provider/model calls in this slice. The `pam_document_id <-> eis_entity_id` store suggested in §7 is not built (mapping convention `pam:<incident_id>` only); unmapped documents stays remote-only.

**Consequences.** Semantic candidates can augment local retrieval when a conforming PAM service and explicit consent exist, while the default and failure paths are provably identical to lexical-only retrieval. The consent scope label in the durable store remains `model_provider` (rows keyed by provider `pam`); a dedicated PAM consent scope is future cleanup if needed. M3 is not complete: Obsidian remains.

---

## ADR-067 — One-way Obsidian projection: vault-confined, drift-guarded, archive-not-delete

**Status:** Accepted 2026-11-27.

**Context.** Memory §8 defines an Obsidian projection: write scope only `EIS/` inside a configured vault, generated frontmatter (`eis_generated`, `eis_id`, `eis_content_hash`, `eis_version`), one-way SQLite→Markdown, drift refusal without confirmation, archive instead of delete for removed entities, deterministic filenames, and no authority for vault edits. Incident notes are specified as `incident-<ulid>.md`; EIS incident IDs are `inc_<32hex>`, so the deterministic filename uses that hex suffix.

**Decision.**
- Persist projection metadata (migration `0018_obsidian_projections`): append-only identity with lifecycle-only `content_hash`/`status` updates (`active|archived`), keyed uniquely by `(entity_kind, entity_id, vault_fingerprint)` where the fingerprint is SHA-256 of the resolved vault path (the path itself is never stored or printed). Writes are atomic with content-free `knowledge_obsidian_projected` audit events; broken chains roll back the metadata (and best-effort remove a just-written file whose hash matches).
- Export is explicit and selective only (`eis obsidian export|preview --vault … --incident/--assessment …`, inferred vault from `EIS_OBSIDIAN_VAULT` when `--vault` is omitted; no `--all`). Notes are metadata-only summaries (state, project ID, signature/versions, error code, creator, timestamps, verification counts, latest ECS, assessment verdict/dimensions) — private incident text, raw errors, solutions, queries, credentials, provider responses and absolute roots are omitted by construction. Frontmatter carries `eis_generated: true`, `eis_id`, `eis_entity_kind`, `eis_content_hash` (SHA-256 of the body), and `eis_version: obsidian-projection-v1`; filenames are `incident-<32hex>.md` / `assessment-<32hex>.md`.
- Vault boundary enforcement on Windows and POSIX: the vault and its `EIS/` directory must exist (or be created) as real directories — symlinks/junctions at the vault, `EIS/`, archive or target-file level are rejected; targets must be regular files whose resolved parent is exactly the `EIS/` (archive) directory; writes are atomic same-directory replace with temp cleanup. Counts/sizes are bounded (≤100 selections, ≤16 KiB/note, ≤1 MiB total).
- Drift rules: a file whose hash differs from the recorded hash, or any pre-existing unrecorded file at the target name, blocks export (`content_drift`/`unrecorded_file`) unless that exact filename is passed via `--confirm` (drifted recorded files only; unrecorded files are never overwritten). User-authored notes are never overwritten or deleted. Archiving moves the generated note to `EIS/archive/` (conflicts refuse) and marks the row archived; re-export reactivates. Obsidian edits never mutate EIS records.
- `preview` computes outcomes (created/updated/unchanged/drift/blocked) writing neither files nor state; default output shows basenames, entity IDs, outcomes and safe codes only. No watcher, scheduler, network/PAM/API paths.

**Consequences.** The vault is a safe, reproducible view of selected knowledge with tamper-evident drift detection, while SQLite remains the sole authority. Project-map/ADR-summary/readiness note kinds in §8 remain future work; this slice exports incident and reuse-assessment summaries only. M3 deliverables are now all implemented as slices; milestone completion/retrospective remains an owner decision.

---

## ADR-068 — Non-executing M4 skill packages: strict SKILL.md/manifest schemas, quarantine-first validation

**Status:** Accepted 2026-11-27.

**Context.** M4 must eventually install and execute skills safely (SEC-08), but this first slice establishes only the inert foundation: a package format, Agent Skills-compatible parsing, strict EIS manifest/permissions, and quarantine. Nothing may execute, install dependencies, call the network, or grant capabilities — in particular `project.write` belongs exclusively to the digest-bound approval gateway and can never be granted by package metadata.

**Decision.**
- Package format: a ZIP (≤8 MiB) containing root `SKILL.md` and root `eis-manifest.json`. `SKILL.md` uses a strict documented subset (`skill-md-v1`): UTF-8, ≤64 KiB, frontmatter delimited by `---`, ≤64 frontmatter lines, scalar fields only from {name, description, license, compatibility}; duplicates, unknown fields and security-sensitive fields (`allowed-tools`, `tools`, `permissions`, `capabilities`) are rejected with content-free codes. `name` must match `^[a-z0-9][a-z0-9-]{0,63}$` and `description` is required.
- EIS manifest (`eis-skill-manifest-v1`) is strict JSON with exact keys {manifest_version, name, version, capabilities, entrypoint?}: semver version, ≤20 unique capabilities, entrypoint a contained relative path (or null). Requestable capabilities are an allowlist of non-granting reads/proposals (`project.read`, `project.verify`, `security.scan`, `knowledge.read/write`, `skill.invoke`, `tool.invoke`, `audit.read`, `approval.request`); reserved capabilities (`project.write`, `secret.read`, `policy.write`, `approval.grant`, `skill.grant_capability`, `skill.install`, any `net.egress`) and wildcards/unknown values are rejected. Requesting never grants.
- Archive inspection treats every entry as untrusted: raw names (via `orig_filename`, so Windows backslash conversion cannot hide separators) reject absolute/drive/UNC/traversal/backslash/control forms, duplicates and case collisions, symlink/special-file modes, encrypted entries, >200 entries, >8 MiB per file or >32 MiB total, and compression-ratio bombs. Only pre-validated regular entries are copied under a fresh quarantine directory (`<data>/skill-quarantine/<hash16>-<rand8>/package.zip` + `files/`), with resolved containment and link checks; the outer archive is size-capped before hashing and nothing is extracted outside quarantine.
- Validation stages V1–V9 (archive safety, SKILL.md, manifest schema, capability policy, cross-consistency incl. name match and entrypoint presence, quarantine containment, trust classification, persistence, report binding) produce a deterministic content-free report hash. Trust classes are `quarantined-invalid`, `quarantined-declarative` (no entrypoint) and `quarantined-executable` (entrypoint present) — all quarantined; this slice has no activation or execution path.
- Provenance persists append-only (migration `0019_skill_packages`): package hash (unique, idempotent revalidation returns the existing row and discards the duplicate quarantine copy), name/version, trust, status (only `quarantined` is written; `installed`/`revoked` are schema values for later slices), quarantine relative path, parser/validator versions, entry/total counts, requested capabilities, stage results, and report hash — written atomically with a content-free `skill_package_quarantined` audit event. Failed state writes remove the just-created quarantine directory; broken chains roll back with no partial record. Reports/errors/output never echo package text, paths outside quarantine, or secrets.
- CLI is validate/quarantine/status only (`eis skill validate|quarantine|status`). No activate/execute/API routes, dependency installation, network or provider calls.

**Consequences.** A standard Agent Skills package loads with EIS metadata while malicious archives are contained and evidence-bound, and no package can influence execution or permissions. Later M4 slices (activation, grants with intersection/revocation, T2 evaluation, execution recording, built-in declarative skills) must build on this registry without weakening V1–V9 or the reserved-capability rules. M4 is not complete.

---

## ADR-069 — Declarative skill activation pointers: atomic audited transitions, no grants

**Status:** Accepted 2026-11-27.

**Context.** Validated packages (ADR-068) need version management before any grant or execution slice: one active version per skill identity, atomic switching, and immediate deactivation/revocation semantics without deleting history. Executable-trust packages must stay inactive until T2 evaluation and A5 authorization exist in later slices.

**Decision.**
- Add migration `0020_skill_activation`: `skill_active_versions` holds exactly one pointer row per skill name (package ID/hash, version, status `active|deactivated|revoked`), identity-immutable (skill name and creation time never change; only pointer/status/updated_at lifecycle updates are trigger-allowed; deletes abort). Package rows from migration 0019 are untouched and remain queryable.
- Activation resolves packages only by registry package ID or package hash (`activate_skill` rejects path-like/malformed identifiers) and only for `quarantined-declarative` packages in `quarantined` status with parsed name/version. Executable trust → `activation_denied_executable`; invalid/other trust or wrong status → `activation_denied_invalid`; unknown → `package_not_found`. Activation grants nothing, runs nothing, installs nothing, and exposes no files outside quarantine.
- Transitions are single `BEGIN IMMEDIATE` transactions with content-free chained audit events (`skill_version_activated`, `skill_version_switched`, `skill_version_deactivated`, `skill_version_revoked`): activating the already-active package is an idempotent no-op (no duplicate event); switching versions updates the pointer atomically; deactivate/revoke set status immediately so the next `get_active_pointer` lookup returns nothing. Broken chains or failing audit sinks roll back and leave the prior pointer unchanged. History is preserved in package rows, pointer rows, and the audit chain.
- CLI is explicit and summary-first: `eis skill activate <id-or-hash>`, `deactivate <name>`, `revoke <name>`, `pointers` — IDs, hashes, versions, statuses and timestamps only, never package text or quarantine/absolute paths. No grants, execution, T2, built-ins or API routes in this slice.

**Consequences.** Operators can pin exactly one validated declarative version per skill and switch/revoke it atomically with a complete audit trail, while executable packages and capability grants remain impossible until their dedicated slices. M4 is not complete.

---

## ADR-070 — Least-privilege version-bound skill grants: triple intersection, policy-gated, immediately revocable

**Status:** Accepted 2026-11-27.

**Context.** Activation (ADR-069) deliberately grants nothing. Granting real capabilities now requires least-privilege binding to one activated declarative version, an explicit principal, and the existing policy system as the only authorization path — never package metadata alone, and never a skill expanding itself.

**Decision.**
- Add migration `0021_skill_grants`: append-only grant rows bind skill name, package ID/hash, version, explicit principal, effective capability set, expiry, and the policy version/hash evaluated; a partial unique index enforces at most one active grant per (skill, principal, package hash). Revocation is a lifecycle transition to `revoked` with `revoked_at` (history preserved, deletes abort), written in the same immediate transaction as its content-free audit event.
- Effective capabilities are always the intersection of package-requested ∩ operator-approved ∩ policy-ceiling (capabilities the policy engine explicitly allows for principal `skill:<name>@<version>` on resource `skill:<name>@<version>`). Empty intersections, wildcards, reserved capabilities (including `project.write`), unknown capabilities and duplicates are rejected before any write.
- Grant and revoke both pass the recorded `PolicyService` gate for the reserved `skill.grant_capability` action by the operator principal (`agent:operator`) on the skill-version resource; deny-by-default applies when no rule permits it. A skill-principal request can never satisfy the grantor gate, so self-granting is structurally impossible.
- Grants bind to the *currently active* declarative package hash: switching versions orphans prior grants (they no longer match the pointer), executable/invalid/inactive packages are denied, and granting changes no package, pointer, quarantine or activation record. Re-granting identical active terms is idempotent; conflicting active terms require revocation first (`grant_conflict`).
- `effective_capabilities` is a pure re-check on every use: it re-resolves the active pointer, package identity/trust/status, active-grant status and expiry (expiry is exclusive at the boundary instant), the requested set, and the policy ceiling; any inconsistency yields the empty set. Revocation is therefore effective on the very next check with no cached state. Ceiling re-evaluation uses the pure engine; grant/revoke evaluations go through the recorded service.
- CLI: `eis skill grant|grants|revoke-grant|effective` with explicit principal, repeated `--capability` approvals, TTL, and optional `--policy` file (shipped default policy denies, so grants require an operator policy). No execution, T2, built-ins or API routes in this slice.

**Consequences.** Capability authority is explicit, version-pinned, expiring and instantly revocable, with the policy engine — not package metadata — as the ceiling. Executable-trust packages stay ungrantable until T2 evaluation and A5 exist. M4 is not complete.

---

## ADR-071 — T2 evaluation evidence for executable skill packages: fixed harness, append-only, activation-neutral

**Status:** Accepted 2026-12-16.

**Context.** Validated executable-trust packages (ADR-068) stay inactive until T2 evaluation exists. The evaluation must exercise the real fail-closed Linux-container backend and its capability probe without letting package or caller input choose image, executable, arguments, mounts or isolation settings, and passing evidence must never itself activate a package or grant capabilities.

**Decision.**
- Evaluation resolves packages only by registry ID or hash and applies only to `quarantined-executable` packages still in `quarantined` status. Declarative/invalid/unknown/path-like inputs are denied content-freely. T2 configuration comes only from operator environment (`EIS_T2_IMAGE`, `EIS_T2_SECCOMP`) with the fixed `docker` engine; the image must be digest-pinned and the seccomp profile a regular non-link file whose content hash becomes the profile-version binding. Missing or insufficient backend capabilities fail closed as `t2_unavailable` before any container run (including on non-Linux hosts, where the local behavior is always fail-closed).
- The trusted evaluator re-verifies the quarantined `package.zip` hash, re-reads the validated manifest entrypoint, rejects links/special files/escaping paths/oversize trees and any package entry colliding with the reserved harness directory, then assembles one disposable temp workspace containing package content plus a fixed EIS-owned `/bin/sh` harness script and fixed argv `("/bin/sh", "/workspace/__eis_harness__/run.sh")`. The package entrypoint is executed only as content by the fixed interpreter; package/caller input never selects image, executable, arguments, mounts or isolation flags. The sandbox request uses read-only disposable copy, fixed timeout/output/CPU/memory/PID limits, and a minimal filtered environment (`PYTHONDONTWRITEBYTECODE=1` only — no host secrets or provider/AWS credentials).
- Migration `0022_skill_evaluations` adds an append-only table bound to package ID/hash, skill/version, entrypoint hash, harness/validator versions, sandbox image digest, seccomp profile hash and sandbox profile version. A unique binding makes evaluation idempotent: repeated `evaluate` for the same binding returns stored evidence without re-running the container, including after uncertain/failed outcomes. Rows store only result (`passed|failed`), an allowlisted reason code (`timeout`, `output_truncated`, `nonzero_exit`, `entrypoint_unavailable`, `harness_rejected`, `isolation_unavailable`, `workspace_copy_failed`, `backend_unavailable`, `invalid_profile`, `invalid_run_id`, `container_error`, `container_unavailable`), bounded exit/timed-out/truncated/duration metadata, and SHA-256 hashes + capped byte counts of stdout/stderr — never raw output, paths or package text.
- Persistence is a single immediate transaction with a content-free `skill_t2_evaluation_recorded` audit event; the chain is checked intact before any run and a failing append rolls back the row. Passing evidence is activation-neutral: it changes no package, active pointer, grant or quarantine state; executable activation/granting remain separately denied pending later gating. CLI is explicit local `eis skill evaluate <id-or-hash>` and `eis skill evaluation-status <id-or-hash>`; no background work, API routes, provider/cloud calls or general skill execution are added.

**Consequences.** A real hosted Linux `t2-linux` job runs the hosted test with the existing digest-pinned image/seccomp probe, proving a known shell entrypoint sees no host secrets, cannot write the read-only workspace and produces only hashed metadata evidence. Local Windows development remains fail-closed without T2; tests use injected fake backends for lifecycle/failure coverage. M4 is not complete: execution recording, built-in declarative skills and separately gated executable activation remain.

---

## ADR-072 — Built-in declarative skills and append-only, audit-atomic invocation records through the task runtime

**Status:** Accepted 2026-12-16.

**Context.** M4 needs a small trusted set of versioned declarative skills and durable records of their invocation through the existing task runtime. Selecting a skill must only add bounded guidance to the existing bounded model request: it must not grant authority, bypass consent/redaction/policy/tool validation/approval boundaries, activate executable-trust packages or create a new API surface. Invocation evidence must remain content-free and survive crashes without ever silently retrying model work.

**Decision.**
- **Five pinned built-ins.** `root-cause-analysis`, `architecture-review`, `security-audit`, `test-strategy-generation` and `production-readiness-assessment` (catalog §15; all version `1.0.0`) ship as trusted two-file package resources (`skills/builtins/<name>/SKILL.md` and `eis-manifest.json`), force-included in the wheel under `eis/_resources/builtins`. They are assembled deterministically into a stored two-file ZIP in memory, parsed and validated through the existing skill package rules (archive safety, strict frontmatter, strict manifest schema, capability allowlist, consistency), and required to match pinned SHA-256 package hashes in `eis.core.builtin_skills`. Resources must contain exactly those two regular files; built-in manifests declare no capabilities and no entrypoint, so the trust class is `quarantined-declarative`. Every load and run re-verifies the pin; tampering, extra files or unknown/path-like selectors fail closed as `builtin_integrity_failed` or `unknown_builtin_skill`. Built-ins are read-only trusted resources with no write path and never alter package, activation, grant or evaluation rows.
- **Explicit selection path.** `SessionTaskRuntime.create_task`/`submit_task` accept an optional built-in skill selector (`name` or `builtin:<name>`), exposed narrowly as `eis task submit --skill <name>`. Selection resolves only pinned built-ins — never registry packages, executable-trust packages, paths or caller-provided instructions. The task creation transaction also writes the invocation start row and `skill_invocation_started` audit event before any model work. `run_plan` refuses skill-bearing tasks and no HTTP API field/route is added.
- **Guidance only, same boundaries.** Instructions are bounded (≤6,000 characters), inserted only into the in-memory model request as a second system message after the fixed response contract, and redacted both at construction and by `ModelGateway` before provider transport. The existing gateway keeps data class `C1`, consent checks, redaction, egress/model-call audit, cancellation, timeout and write-proposal boundaries. Built-ins declare no capabilities and selection grants none; the recorded effective capability hash is the hash of the empty effective set. Every tool call still goes through the existing tool registry, policy service, project-root checks and approval boundary; the model loop still stops for human review or digest-bound write approval.
- **Append-only invocation records.** Migration `0023_skill_invocations` adds `skill_invocations`, an append-only event table with `started` and `terminated` rows sharing an `invocation_id`, one started row per task, unique `(invocation_id, phase)`, update/delete abort triggers, and a trigger requiring every terminal row to match its start row's metadata. Rows store only invocation/task/session IDs, skill ID/name/version/package hash, effective-capability hash, input/output SHA-256 and UTF-8 byte counts, timestamps, terminal status (`completed|failed|interrupted|cancelled`) and an allowlisted/pattern-bounded safe reason code. Start rows are written atomically with task creation; terminal rows are written in the same `BEGIN IMMEDIATE` transaction as the task transition/approval block/cancel and its audit event. Audit-chain failure or a broken chain blocks task creation before model work or rolls back the associated transition; raw prompts, model responses, skill instructions, tool results and credentials never enter rows or audit payloads.
- **Lifecycle and recovery.** A successful answer or write proposal ends the invocation `completed` with reason `human_review_required` or `approval_required`; provider/consent/policy/timeout/envelope failures end it `failed` with the safe task stop reason; cancellation atomically marks an open invocation `cancelled` and an in-flight response is discarded without tool calls or a second request. A running task with an incomplete invocation that is explicitly resumed is atomically marked task `failed` and invocation `interrupted` with no model call; interrupted/failed invocations are never reused or automatically retried — explicit recovery means submitting a new task explicitly (creating a new invocation). Output hash/count are recorded only when a model response was received (null/0 otherwise). CLI inspection is read-only and summary-first via `eis skill builtins` and `eis skill invocations [--task]`; `task submit|resume|cancel` display only the same safe metadata.

**Consequences.** Declarative built-ins provide useful bounded guidance while remaining non-authoritative and unable to expand capabilities or bypass policy. Invocation evidence is durable, tamper-evident and content-free, with fail-closed interruption/cancellation semantics. Validation status, activation, grants and T2 evaluation semantics are unchanged; executable-trust packages still cannot be selected, activated or invoked, and executable activation/A5 remains future work. M4 is not declared complete by this slice.

---

## ADR-073 — Digest-bound A5 approval gate for executable-trust skill activation (scope-consistent global pointer, invocation still disabled)

**Status:** Accepted 2026-12-16.

**Context.** M4 executable-trust packages could be validated, quarantined and T2-evaluated, but activation remained denied pending an A5 human gate. The existing approval machinery is A3/project-write-specific (`approvals` has action/risk checks and immutable binding triggers). Executable activation must bind one exact package/evaluation/permission set, require a fresh passed current T2 evaluation, reuse the existing approval lifecycle rather than introduce a parallel authorization path, and must not enable executable invocation, run package code, or weaken existing declarative activation, grants or T2 evidence.

**Scope decision.** Existing policy/approval rules define `skill.install` as a user-delegated action on resource `skill:<name>@<version>` with no project dimension, and `skill_active_versions` has one global pointer per skill name. Activation is package-version availability, not capability authority: executable grants were denied by ADR-070 and invocation was disabled at this decision, so the global pointer was consistent with the existing policy/approval scope; ADR-074 later adds A5-capped executable grants and explicit bounded invocation without widening that scope. The A5 gate binds the explicit requesting agent principal and the exact effective permission envelope; no per-project activation pointer or project-scoped grant model exists or is invented here. If a later slice adds project-scoped skill activation, it must introduce a policy resource scope and per-project pointer model rather than relaxing this gate.

**Decision.**
- **Current T2 evaluation required first.** `request_skill_activation_approval` (CLI `eis skill request-activation`) accepts only executable `quarantined-executable` packages still in `quarantined` status, resolved by registry ID/hash. It derives the current profile only from operator T2 environment (`EIS_T2_IMAGE`/`EIS_T2_SECCOMP` via `load_t2_evaluation_config`/`evaluation_profile_from_config`), requires the exact passed `skill_evaluations` row bound to package ID/hash, skill/version, harness/validator versions, image digest, seccomp hash and sandbox profile version, and rejects missing/failed/stale evaluations and missing T2 config before creating an approval.
- **Exact permission and approval binding.** Requested capabilities come from the immutable package record; explicit operator-approved `--capability` tokens are validated through ADR-070's allowlist and intersected with the skill-principal policy ceiling via the existing `validate_capability_tokens`/`policy_ceiling`/`intersect_capabilities` helpers. The A5 approval binds requester agent principal, action `skill.install`, resource `skill:<name>@<version>`, package ID/hash, skill name/version, requested/effective capabilities, grant-state SHA-256 over all package-bound `skill_grants` rows, evaluation ID/entrypoint hash/harness/validator/image digest/seccomp profile hash/sandbox profile version, policy decision/version/hash, safe auto-generated summary, and a short expiry (1–600 s, default 600 s). A canonical SHA-256 digest covers every bound field (`skill_activation_digest`); policy requires an allowed recorded user `skill.install` decision through `PolicyService`. Skill principals cannot request and the summary contains only catalog identifiers.
- **Shared approval lifecycle.** Migration `0024_skill_approval_gate` rebuilds the existing `approvals` table in place (preserving every A3 row and its policy hash, indexes, foreign keys and all prior task/approval triggers) to support action `skill.install`/risk `A5`, nullable A3-only material, skill binding columns, statuses `revoked`/`expired`, and an `approvals_no_delete` trigger. A3 transitions/immutability are unchanged; A5 adds pending→approved/rejected/revoked/expired and approved→consumed/revoked/expired only. No parallel approval store or new API route is added: `approval show|grant|reject` and the existing authenticated `/api/v1/approvals/{id}/decision` route handle A5, while `/execute` rejects skill activation approvals.
- **Human A5 decision with rechecks.** Only `approval grant` (interactive human confirmation with digest and optional policy file) or the existing API decision route can grant; direct `ApprovalStore.decide(grant=True)` without gate verification fails closed, rejection/revocation never activates, and requester `skill:` principals are rejected. At decision and activation the gate rechecks expiry (lazily transitioning due approvals to `expired` with a content-free audit event), stored/incoming digest, package status/hash/requested capabilities, passed evaluation evidence/current T2 profile, grant-state hash, policy version/hash and current user `skill.install` allow. Any mismatch atomically invalidates a pending/approved approval (`revoked` + `skill_activation_approval_invalidated` audit event with safe reason code) and denies; explicit `skill revoke-activation-approval` records `skill_activation_approval_revoked`.
- **Atomic activation, no execution.** `activate_executable_skill_approval` (CLI `eis skill activate-approved`) requires matching requester principal, approved status, digest/expiry/context rechecks, then in one `BEGIN IMMEDIATE` transaction consumes the approval, updates the global `skill_active_versions` pointer to the exact package/version and appends `approval_consumed` plus `skill_version_activated`/`skill_version_switched` audit events. Audit-chain failure rolls back both approval status and pointer. Declarative `activate_skill` still denies executable packages; executable packages are never executed, no package code runs, `grant_skill_capabilities`/`effective_capabilities` still deny executable grants and no invocation path exists (`execution_runs` stays empty). Package, evaluation, grant, approval and activation history is preserved; CLI/API/audit outputs contain only IDs, hashes, counts, capability tokens, profile metadata and safe reason codes — never package text, paths, secrets or raw output.

**Consequences.** Executable-trust packages can be activated only through an explicit human A5 decision bound to current T2 evidence, the exact package and approved permission envelope, with fail-closed rechecks and invalidation on any bound change. Executable invocation, executable grants and per-project activation scope were left unimplemented by this decision (executable invocation and A5-capped grants are added by ADR-074; per-project activation scope remains future work); M4 is not declared complete.

---

## ADR-074 — Explicit bounded executable-trust skill invocation in T2 (hash-only records, A5/global-pointer preserved)

**Status:** Accepted 2026-12-17.

**Context.** ADR-073 allowed executable-trust packages to become active only through a digest-bound A5 approval after a current passed T2 evaluation, while leaving invocation disabled. The next slice needs an explicit local runtime that actually executes an active executable package inside T2 without accepting package paths, commands, images, mounts or sandbox settings from callers or package metadata, without turning package output into tool/model authority, and without weakening the A5/global-pointer scope or reserved-capability rules.

**Decision.**
- **Explicit CLI-only invocation and registry resolution.** `eis skill invoke <package-id-or-hash> --principal <principal> [--project <project-id>] [--policy <file>]` is the only invocation path; no background execution, HTTP route, provider call, dependency installation or automatic activation/granting is added. The package resolves only by registry ID/hash and must match the current active pointer for its skill name/version; declarative, invalid, inactive/version-switched and path-like inputs fail closed before any backend call.
- **Fail-closed authorization rechecks immediately before execution.** Every invocation requires: a current passed T2 evaluation exact-bound to package ID/hash, skill/version, entrypoint/harness/validator versions, image digest, seccomp hash and sandbox profile; the latest consumed A5 activation approval bound to that exact package/evaluation/profile/policy/requester/expiry whose stored digest still verifies and whose immutable requester binding remains covered by the digest; a current active pointer; an unexpired active grant for the explicit principal whose effective capability set (requested, operator-approved, policy ceiling and A5-approved envelope) is non-empty; an intact audit chain; and a fresh recorded `PolicyService` allow for `user` or the explicit invoking principal action `skill.invoke` on `skill:<name>@<version>`. Changed policy version/hash, changed T2 profile, stale/failed evaluation, expired/tampered/revoked grants or approval, pointer switch, wrong principal and missing approval all deny without invoking the backend. Grants for an active executable version remain version-bound, expiring, revocable and policy-gated; executable grants are capped by the A5-approved effective capability envelope and cannot include reserved capabilities such as `project.write`, `net.egress`, `secret.read`, `policy.write` or `approval.grant`.
- **Project context and scope preservation.** Invocation may bind an optional registered `project_id`; no path or root is accepted from the caller. When project context is present the effective grant must include `project.read`, the explicit principal or local user must have a fresh recorded `project.read` allow on that exact `project:<project_id>` resource, and the durable root registry must report an available, un-replaced root. The T2 workspace receives only the existing filtered disposable copy rules (`.git`, `.eis`, secrets/keys/env/database families and links/special files excluded) merged with package/harness files without overwriting collisions. Existing A5 approval, activation pointer and grants remain global (no per-project pointer or project-bound approval schema is invented); per-project authority is represented only through the existing exact policy resource scope. A future requirement for project-bound activation or grants would require a new policy/pointer schema and remains future work.
- **Fixed T2 harness, image/profile and limits.** Execution uses the same fixed trusted harness (`FIXED_HARNESS_ARGV`/fixed script), `SANDBOX_PROFILE_VERSION` and operator environment T2 profile (`EIS_T2_IMAGE` digest + `EIS_T2_SECCOMP` hash) as evaluation; callers and package metadata never select commands, image, mounts or isolation flags. Every required backend protection is checked explicitly (Linux, immutable image, non-root, no network, read-only rootfs and project mount, dropped capabilities, no-new-privileges, seccomp, PID/CPU/memory limits, disposable copy) and missing protection fails closed before execution. Requests use a read-only disposable copy, a minimal filtered environment (`PYTHONDONTWRITEBYTECODE=1` only), bounded 30 s timeout, 65,536-byte stdout/stderr caps, 1 CPU, 1 GiB memory and 64 PIDs; cleanup is forced and generated files are discarded with the disposable workspace.
- **Untrusted output and content-free audit-atomic records.** Stdout/stderr and generated files are untrusted proposal data only: raw bytes are never stored, audited, logged or printed by default, and cannot dispatch tools, approve actions, alter policy or write back to the host project. Migration `0025_skill_execution_runtime` adds append-only `skill_execution_events` started/terminated rows (unique invocation/phase, matching-start trigger, update/delete aborts) storing only identifiers, hashes, effective-capability hash, policy/evaluation/approval/profile bindings, status/reason allowlist, bounded output hashes/byte counts and timing metadata. A content-free `skill_execution_started` audit event is appended atomically before the backend run; a matching terminal event (`completed|failed|execution_unverified`) is appended atomically afterward. Start audit failure rolls back and never calls the backend; broken chains block before execution; terminal audit failure leaves the durable start row without a terminal. An orphaned/crashed or exception-uncertain invocation is reconciled to `execution_unverified` (explicit reconciliation/listing only) and is never retried or executed twice automatically; a new explicit invocation is a new invocation ID. CLI `eis skill executions` and `invoke` output only safe metadata.

**Consequences.** Active executable-trust skills can run explicitly inside the probed T2 boundary under exact A5/evaluation/policy/grant/pointer bindings, with hash-only durable evidence and fail-closed recovery. Executable invocation remains separate from built-in declarative guidance and from the task/model loop; no tool, approval, policy or host-write capability is granted to skill output. M4 still has broader lifecycle/API work and any future project-scoped activation/approval model; M4 is not declared complete.

---

## ADR-075 — Bearer-authenticated declarative skill activation and pointer lifecycle API

**Status:** Accepted 2026-12-18.

**Context.** ADR-069/ADR-070/ADR-073/ADR-074 implement declarative pointers, grants and executable activation/invocation primarily through the CLI. The read-only skill API (ADR-074 follow-up) exposes safe summaries but no lifecycle mutations. This decision adds the smallest useful mutation surface for declarative pointers without duplicating state transitions or opening executable activation, A5 approvals, grants, evaluation, invocation or upload over HTTP.

**Decision.**
- `POST /api/v1/skills/activate` accepts a strict body with one registry `identifier` (package ID or package hash); `POST /api/v1/skills/{skill_name}/deactivate` and `/revoke` accept only an empty strict body. Unknown fields, path-like IDs, malformed names and unsupported transitions return safe 404/409/422 codes. No request field supplies actor, principal, approval, capability grant, package bytes, path, T2 setting or raw content.
- The local bearer token is required on every route; the authenticated local user maps to principal `user`. Before mutating, the route performs a fresh recorded `PolicyService` allow for `user` action `skill.install` (activation) or `skill.revoke` (deactivate/revoke) on the versioned skill resource `skill:<name>@<version>` with source `cli`. Denied, malformed or unavailable policy prevents any pointer change. An existing broken audit chain blocks the policy sink or transition with 503.
- The routes call the same `activate_skill`/`deactivate_skill`/`revoke_skill` services and `SkillPackageStore` transitions used by the CLI, with actor `user`; no API-local state machine is added. One pointer per skill name, idempotent reactivation, atomic version switches, preserved package/history rows and next-lookup effect of deactivation/revocation are therefore identical between CLI and API. A failing audit sink rolls back the pointer transition; policy decisions are recorded through the existing sink before the transition.
- Responses contain only safe pointer metadata (skill name, package ID/hash, version, status, timestamps). Package text, quarantine/absolute paths, secrets, capability/grant contents, approval details and audit payloads never appear in responses, errors or structured logs.
- Executable packages, invalid packages, unknown IDs and executable A5 activation remain CLI-only and are denied through these routes. No grant, evaluation, invocation or upload route is added; no migration or packaged resource is introduced.

**Consequences.** Operators can activate and retire declarative skill versions over the same authenticated local API surface used for inspection, with one shared lifecycle implementation and no widening of executable-trust or grant authority. M4 remains in progress: broader mutation/lifecycle API, any future project-scoped activation/approval model, evolution and metrics remain.

---

## ADR-076 — Narrow bearer-authenticated user capability grant/revoke API

**Status:** Accepted 2026-12-18.

**Context.** ADR-070 implemented version-bound, expiring, revocable grants through the CLI with a recorded `skill.grant_capability` policy gate and a reserved capability allowlist. The read-only and declarative-lifecycle APIs still leave capability grants CLI-only. This decision adds the smallest useful HTTP mutation surface for the one local human principal while keeping grant listing/details, executable activation/A5, evaluation, invocation and upload CLI-only.

**Decision.**
- `POST /api/v1/skills/grant` accepts a strict body with a registry package ID/hash, one or more explicit capability tokens and a bounded TTL. `POST /api/v1/skills/revoke-grant` accepts a strict body with a grant ID; `POST /api/v1/skills/revoke-grant/{grant_id}` is an equivalent empty-body alias. Unknown fields (including `principal`, `policy`, approval or path fields), path-like IDs, malformed/reserved/unknown/duplicate capabilities and invalid TTLs fail closed with safe codes.
- The local bearer token is the only authentication mechanism and maps to principal `user`. No request field supplies a principal, actor, approval, grant source, package bytes, path or policy content. The API calls the same `grant_skill_capabilities` and `revoke_skill_grant` services used by the CLI with `principal="user"` and `actor="user"`; no authorization, intersection or storage logic is duplicated.
- Each mutation passes a fresh recorded `PolicyService` allow for `skill.grant_capability` on the exact `skill:<name>@<version>` resource. The shared grantor gate accepts the authenticated local `user` principal (and preserves the existing operator grantor path for CLI compatibility); default-deny or a deny decision prevents any write. Grants bind the exact active package ID/hash/version, requested/effective capabilities, expiry and policy version/hash, and remain subject to requested ∩ operator-approved ∩ policy ceiling. Reserved, wildcard, unknown, duplicate, expired and empty capability sets are rejected before writing.
- Executable-trust packages additionally require the current consumed digest-bound A5 activation approval and are capped by its approved effective capability envelope; no A5 decision, executable activation, evaluation or invocation route is added. Revocation is restricted to grants whose stored principal is `user`, re-checks the policy gate through the same service, and takes effect on the next `effective_capabilities` lookup without a cache.
- Responses expose only grant ID, skill name/version, package ID/hash, principal `user`, bounded capability identifiers, status and expiry. Package text, quarantine/absolute paths, policy contents, credentials, audit payloads and sentinels never appear in responses, errors or structured logs. Broken chains or failing audit sinks roll back grant/revoke state with 503. Grant listing and `effective` checks stay CLI-only.

**Consequences.** The one local human principal can grant and revoke narrowly scoped capability sets over the authenticated API while preserving ADR-070's least-privilege semantics and ADR-073/074's executable limits. M4 remains in progress: broader grant inspection, project-scoped authority, skill evolution and metrics are still open.

---

## ADR-077 — Specialist role registry, capability ceilings and typed delegation contracts

**Status:** Accepted 2026-12-21.

**Context.** M5 requires role-scoped delegation with typed outputs and evidence aggregation, bounded by the existing policy engine, model gateway and audit chain. The first slice must establish the smallest safe foundation for all six specialist roles (Debugging, Security, Testing, Architecture, Release, Knowledge) without executing specialists, persisting delegations or building automatic orchestration, and without letting model output change a role definition.

**Decision.**
- **Immutable versioned roles.** `eis.core.specialists` defines exactly six roles with a name, version, purpose, bounded instructions, an explicit permitted-capability tuple and hard delegation limits (depth, child tasks, steps, tokens, deadline). The registry is built and self-validated at import, is read-only, and role records are frozen. A role resolves only by exact name (or exact `eis.<name>` agent form); unknown, case-varied and wildcard values are rejected.
- **No privilege in a role.** Permitted capabilities must come from a fixed role-capability allowlist; wildcard, malformed, unknown and reserved capabilities are rejected. The reserved set includes user-delegated and runtime-only authority (for example `project.write`, `project.delete`, `git.write`, `git.push`, `secret.read`, `policy.write`, `approval.grant`, `skill.install`, `skill.revoke`, `artifact.export`, `task.run`, `model.invoke`, any `net.egress`), reusing the skill reserved set.
- **Ceiling is a triple intersection.** `effective_role_capabilities` returns role-permitted ∩ caller-effective ∩ policy allow, evaluated per capability for the exact `agent:eis.<role>` principal on an explicit scoped `Resource`. Caller capabilities are validated (wildcard, malformed and reserved values rejected), and capabilities outside the role's permit set can never be added. Policy evaluation here is pure; runtime actions still pass through the recorded `PolicyService`.
- **Strict typed delegation contracts.** A request has exact keys for delegation/task IDs, role, objective, project scope, constraints (read-only flag, steps, tokens, deadline, allowed skill references), expected output schema and depth. Unknown fields and any role-override field (`capabilities`, `instructions`, `principal`, `ceiling`, `permissions`, `policy`, `agent_id`, `role_config`) are rejected with a content-free code. Constraints may not exceed the role's limits; depth is at most 1 and the child-depth helper refuses further delegation. A role may not exceed its child-task budget.
- **Typed results with evidence rules.** A result binds its delegation ID and role, and carries status, summary, claims (kind `fact`/`hypothesis`/`recommendation`, statement, evidence references, confidence, uncertainty), ranked hypotheses with a discriminating check, proposed actions, limitations, dissent and usage. A `fact` without evidence is rejected; a `hypothesis` must carry an uncertainty label. Evidence references are opaque ID-shaped values, never paths or URLs. Usage may not exceed the request's hard budgets. Malformed, unknown-field or oversized payloads fail safely with content-free codes before any content is echoed.
- **Shared gateway and policy, advisory guidance only.** `eis ask --role <role>` runs under the role's agent principal through the same `ModelGateway`, consent gate, policy engine, tool registry and approval boundary; role instructions are added as a bounded, redacted system message wrapped as guidance that grants no tools or authority. Model output is never parsed into role configuration. `eis role list|show|validate` inspect roles only and execute nothing.
- **Contracts only.** No specialist is executed by the role registry, no delegation is persisted, and no automatic multi-agent orchestration exists in this slice. Audit-failure atomicity for role-scoped tasks is inherited from the existing runtime.

**Consequences.** All six roles have validated, immutable, least-privilege configurations and strict request/result contracts that later slices can use for delegation persistence, evidence aggregation, conflict resolution and role-specific workflows. Specialists remain configured roles, not autonomous authority (ADR-011). M5 is not complete: automatic delegation, persistence/UI timeline, evidence aggregation, conflict resolution and the role-specific golden workflows remain.

---

## ADR-078 — Durable specialist delegation records and bounded execution

**Status:** Accepted 2026-12-21.

**Context.** ADR-077 defined six immutable specialist roles and strict delegation request/result contracts but executed and persisted nothing. The next slice needs one explicit delegation from a parent task to one specialist role, resolved permissions and budgets, execution through the existing model gateway and consent checks, and durable append-only lifecycle records that survive crashes without silently resending requests.

**Decision.**
- **Explicit single delegation, depth 1.** `run_delegation` takes an existing parent task and exactly one role. A missing or cancelled parent is denied, and a parent whose principal is itself a specialist is denied because specialists cannot delegate further in v1. There is no automatic delegation, primary synthesis or UI timeline in this slice.
- **Re-resolved permissions and recorded policy on every delegation.** The ADR-077 request contract validates the role, objective, project scope, constraints (never above the role's limits) and depth. For every scoped resource (each project, or `global`), the effective set is the role ceiling intersected with the caller's (parent principal's) policy-allowed capabilities and the role principal's policy allow. An empty set denies before any record or provider call. A fresh recorded `PolicyService` decision for `task.run` by the role principal on the scoped resource must also allow; default-deny blocks the delegation.
- **Execution through the existing gateway.** The specialist runs through the same `ModelGateway`, consent gate, egress audit and redaction as the task runtime, with `max_tokens` from the request and an `asyncio.wait_for` deadline. No tools, project content, package code or filesystem access are involved; the objective is the only private input and is redacted.
- **Typed, untrusted result.** The response is parsed with the ADR-077 strict result contract and bound to the request: facts require evidence references, hypotheses require an uncertainty label, dissent/limitations/confidence are preserved, and usage may not exceed the request budget. Raw model output is never stored in delegation records, audit events or default CLI output.
- **Append-only lifecycle records.** Migration `0026_specialist_delegations` adds `specialist_delegation_events` with `started`/`terminated` rows bound to parent task, role name/version/principal, effective-capability hash and count, budgets, policy decision/version/hash, input hash/bytes, request hash, response/result hashes and usage. Objective text, prompts, model output and evidence statements are absent. Triggers prevent update/delete and reject a terminal row without a matching start.
- **Atomic audit and explicit recovery.** The start row and `specialist_delegation_started` audit event commit in one immediate transaction; the terminal row and `specialist_delegation_terminated` event commit in another. Audit failure rolls both back. A terminal audit failure leaves the start row; an orphan is marked `delegation_unverified` only by explicit `eis delegation recover <id>`, which never resends the request. Cancellation records a `cancelled` terminal. No automatic retry or duplicate provider call exists.
- **Narrow CLI.** `eis delegation run|status|list|recover`; run prints only safe metadata, and `--show-summary` prints the validated simplified summary and ranked hypothesis checks explicitly labeled untrusted.

**Consequences.** Specialist delegation is now durable, bounded, policy-resolved and auditable through the existing runtime infrastructure without adding orchestration or new authority. Task-state integration, automatic delegation, primary synthesis, evidence aggregation, conflict resolution and UI timelines remain for later slices; M5 is not complete.

---

## ADR-079 — Primary synthesis with deterministic evidence aggregation and preserved conflicts

**Status:** Accepted 2026-12-22.

**Context.** ADR-078 records specialist delegation lifecycles with hashes only: the validated result exists in memory during a run but is not available after a restart. M5 also requires the primary to synthesize specialist results, aggregate evidence, and preserve disagreement instead of silently choosing a winner. This slice must address result availability explicitly, stay within the existing policy/consent/redaction/gateway/budget boundaries, and leave automatic delegation and UI timelines for later.

**Decision.**
- **Private validated results, restart-safe.** Migration `0027_primary_synthesis` adds `specialist_delegation_results` (append-only, no audit copy) written in the same transaction as the terminal delegation event. It stores only the canonical validated result JSON, bound to delegation ID, parent task, role/version and the terminal `result_sha256`. After restart, synthesis re-reads a result only when its recomputed hash equals both the stored hash and the terminal event hash; a missing row yields a safe `results_unavailable` state, a hash mismatch yields `result_tampered`, and neither path resends a specialist request.
- **Untrusted, revalidated association.** Every stored result is re-parsed with the ADR-077 contract and bound to its parent task, delegation ID, role name and recorded budget. Mismatched IDs, invalid payloads, unsupported evidence-free facts and over-budget usage fail closed with content-free codes.
- **Deterministic aggregation.** Evidence references are validated and deduplicated into one entry per reference with sorted source roles and delegation IDs. Claims merge only when kind and statement are identical (union evidence, maximum confidence, all uncertainties, all sources); hypotheses merge only when statement and discriminating check are identical, then rank by confidence, original rank and text with explicit confidence and uncertainty. Hypotheses are never promoted to facts.
- **Conflicts and dissent are preserved.** Claims that share an evidence reference but differ in kind or statement become unresolved conflict records with every statement, source, confidence and a non-resolving note. Explicit specialist dissent is retained separately with its source role. No record is dropped or averaged.
- **Policy, consent, gateway and budget boundaries.** A fresh recorded `task.run` allow for the parent principal on the global resource is required before any synthesis row. Deterministic aggregation calls no model. An optional bounded overview goes through the existing `ModelGateway`/consent/redaction path with an explicit token budget (default 256, maximum 512) and 60-second deadline; its output must be plain bounded text and is never treated as authority. Summary text is not persisted (hash only) and prints only when explicitly requested.
- **Append-only, audit-atomic lifecycle.** `synthesis_events` stores start/terminal rows with input hash, result and aggregate counts, summary flag, output/summary hashes, policy binding and status. Terminal requires a matching start; update/delete are blocked; a partial unique index makes a completed synthesis idempotent for the same parent, input set and summary flag. Start and terminal rows commit atomically with content-free `synthesis_started`/`synthesis_terminated` audit events; audit failure rolls back. An orphaned start is marked `synthesis_unverified` only by explicit `eis synthesis recover`, never resent.
- **Narrow CLI.** `eis synthesis run|status|list|recover`. Default output is metadata only; aggregated statements and the optional model overview print only under explicit flags, bounded and labeled untrusted.

**Consequences.** Restart-safe synthesis over validated specialist results exists with deterministic evidence and conflict preservation, without automatic delegation or orchestration. A real evidence-ledger resolver, task-state integration, primary plan synthesis and UI timelines remain future work; M5 is not complete.

---

## ADR-080 — Opt-in specialist review in the task lifecycle

**Status:** Accepted 2026-12-22.

**Context.** ADR-077 to ADR-079 provide immutable specialist roles, strict delegation contracts, durable bounded delegation records and primary synthesis. M5 still needs an explicit opt-in path that ties delegation and synthesis into durable task execution, with a real evidence resolver and no duplicate provider calls across cancellation, restart or audit failure.

**Decision.**
- **Explicit opt-in, existing behavior preserved.** `eis ask --delegate` is the only automatic path; without it the task runtime executes exactly as before. No default role, no background run and no UI timeline is added.
- **Deterministic role selection.** A fixed, documented rule set maps the task goal to roles: the debugging role is selected when the goal contains a whole-word failure-investigation signal (`bug`, `crash`, `debug`, `error`, `exception`, `fail`, `failed`, `failure`, `regression`, `root cause`, `traceback`). No match selects nothing. Only the debugging role participates in this slice; other roles remain explicit through `eis delegation run`.
- **Integration at the human-review boundary.** While the task is running, the plan's `human_review` step triggers the specialist review before the task transitions to blocked. The primary plan result is preserved. A review contract/policy failure is surfaced as a content-free `specialist_error` on the outcome; an audit failure propagates and leaves the task running for explicit recovery rather than recording a partial success.
- **Reused services and budgets.** The review calls the ADR-078 `run_delegation` and ADR-079 `synthesize_delegations` services with the role's own limits as hard budgets. Depth remains 1 (specialist parents cannot delegate), child-task budget remains 0 for specialists, and every specialist call rechecks policy, consent and effective capabilities through the existing gates.
- **No duplicate work.** Existing delegation records for the parent are reused: a running (orphaned) record raises `delegation_unverified` and requires explicit `eis delegation recover`; a terminal record for a role is never reissued automatically. Synthesis is idempotent per input hash, so a restart after completion returns the stored record without another model call. Resumed plans never auto-delegate.
- **Authorized local evidence.** A real `LocalEvidenceResolver` verifies opaque evidence references against local rows and task scope: tasks in the same session; execution and incident records in the parent's project or unscoped; approvals, delegations and syntheses bound to the parent task; packages and grants from the global local registry. Unknown or out-of-scope references are unknown, and unknown references cannot support facts (synthesis fails closed with `unknown_evidence`).
- **Primary result and privacy.** The review outcome carries ranked hypotheses with discriminating checks, uncertainty, conflicts and dissent into the plan outcome. Default CLI output prints only roles, statuses, counts and hashes; `task status` additionally shows stored delegation/synthesis metadata. Specialist statements, prompts and raw output never enter audit payloads or default output.

**Consequences.** A debugging task can now opt into delegation, evidence validation and synthesis as one durable, bounded, auditable operation with explicit recovery. Broader role selection, task-state linking of synthesis records, conflict presentation and UI timelines remain future slices; M5 is not complete.

---

## ADR-081 — Six-role deterministic selection, total review budgets and durable task-specialist links

**Status:** Accepted 2026-12-22.

**Context.** ADR-080 integrated opt-in specialist review into the task lifecycle but selected only the debugging role and kept task-to-delegation/synthesis associations implicit in the records' `parent_task_id` columns. M5 needs all six roles, documented selection rules and limits, total budgets across selected roles, and durable, auditable links that survive restart without any provider call.

**Decision.**
- **Deterministic six-role selection.** Selection reads only the task goal with fixed precedence: debugging, security, testing, architecture, release, knowledge. Each role has a whole-word, case-insensitive signal set. Every matching role is retained in precedence order; the review is hard-capped at three roles. Ambiguous goals review every match up to the cap, no match selects nothing, and the opt-in (`eis ask --delegate`) is unchanged. Model output is never an input to selection, and role definitions remain immutable constants.
- **Total review budgets.** One review may use at most three roles, 180,000 tokens, 900 seconds and three child tasks in total, enforced before any specialist call and before synthesis. Per-role limits still bound each call. Explicit role lists that exceed the total are rejected; automatic selection truncates deterministically to the cap.
- **Partial failure is explicit.** A per-role delegation failure is recorded in the review outcome, completed roles are still synthesized, and skipped roles are listed. A running orphan stops the review and requires explicit recovery. Cancellation preserves already completed delegations and their links.
- **Durable links.** Migration `0028_task_specialist_links` adds append-only `task_specialist_links` rows `(task_id, kind, record_id)`. A link is accepted only when the referenced delegation or synthesis start row is bound to that same task, so a link can never point at another task's record. Each link commits atomically with a content-free `task_specialist_linked` audit event; duplicates are idempotent and never re-audited. Existing terminal records are linked idempotently on later reviews, so restart recovers links without resending provider requests.
- **Safe status.** `eis task status` prints summary-only link metadata (kind and record ID) alongside the stored delegation/synthesis summaries. UI timelines remain a later slice.

**Consequences.** Opt-in review can now consider all six roles under one documented, budgeted and deterministic policy, with durable auditable links. Prompt content, model output and evidence statements remain out of audit and default output. Conflict presentation, UI timelines and broader primary synthesis remain future work; M5 is not complete.

---

## ADR-082 — Bounded read-only review timeline and conflict presentation

**Status:** Accepted 2026-12-22.

**Context.** ADR-077 to ADR-081 produced immutable roles, strict contracts, durable delegation/synthesis records and audited task links, but no way to inspect one task's review history. The final M5 slice needs a bounded, read-only timeline that presents ranked hypotheses, conflicts and dissent without duplicating stored facts, with authenticated API endpoints and a usable local CLI.

**Decision.**
- **Durable role decisions.** Migration `0029_specialist_review_records` adds append-only `specialist_review_records` (`review_id`, task, role, `completed|failed|skipped`, content-free reason). `review_task` writes one row per selected role in one transaction with a `specialist_review_recorded` audit event. No statements, prompts or model output are stored there.
- **Projection, not duplication.** `eis.core.timeline` builds entries only from existing records: review decisions, task-specialist links, append-only delegation events and synthesis events. Each entry references its task and, where applicable, delegation/synthesis IDs and authorized evidence references; counts and statuses come from the records, not from re-running analysis.
- **Chronological and stable.** Entries sort by timestamp, then a fixed kind order, then stable entry ID. Pagination uses an opaque after-key, signed HMAC cursors in the API bound to the task, page size 1-50 (default 20). Restart produces the same order.
- **Conflict presentation.** Synthesis entries expose ranked hypotheses (statement, discriminating check, confidence, uncertainty, sources), conflicts and explicit dissent with status `unresolved`. Nothing is marked resolved without recorded evidence, and hypotheses are never converted to facts.
- **Explicit states.** Entries distinguish completed, failed, blocked, cancelled, unverified and interrupted (a delegation/synthesis start with no terminal requires recovery); review decisions distinguish skipped/failed roles; a completed delegation whose private result is missing shows `result_available=false`.
- **Authorization and privacy.** Task isolation comes from `parent_task_id` filtering. Evidence references are shown only when `LocalEvidenceResolver` authorizes them for the task's session/project; unauthorized references are dropped and counted. API routes require the local bearer token on loopback and use strict query validation; default CLI output is metadata only, with statements/checks shown only under `--show-details`. Prompts, raw output, credentials and absolute paths are never exposed.
- **Reads never mutate.** The timeline performs no delegation, synthesis, recovery, provider call or audit append. Tests compare table counts and the audit head before and after.
- **CLI and UI.** `eis task timeline <task_id> [--limit] [--after] [--show-details]` is the local view. No frontend exists in this repository; the dashboard/UI timeline remains M10.

**Consequences.** M5's review chain is now inspectable end to end through a bounded read-only surface, with disagreements preserved. Dashboard and richer visualization remain M10; M5 milestone completion is an owner decision.

---

## ADR-083 — Bounded local integrity monitor and protected-path gating

**Status:** Accepted 2026-12-22.

**Context.** M6 must harden approvals and recovery. Audit-chain verification already exists at write time (`AuditChainStore.require_intact`) and external anchoring exists as an adapter, but there is no single read-only check that combines chain, references, database constraints and external receipts, and approval/execution entry points do not run M5's newer reference checks before acting. Repair must never be automatic.

**Decision.**
- **One bounded, read-only monitor.** `eis.core.integrity.check_integrity` reuses the existing chain verifier (recomputed hashes, contiguous sequence, genesis binding), then checks a fixed set of required cross-record references (delegation/synthesis terminal-without-start, parent tasks, hash-bound validated results, task links, review records, approvals to policy decisions, grants to packages). Optional `--deep` adds SQLite `integrity_check` and `foreign_key_check`. It performs no write and no repair.
- **External verification is honest.** When an anchor backend is explicitly available, the latest recorded anchor receipt is verified through `AuditAnchorService.verify_recorded`. States are `not_configured`, `unavailable`, `verified`, `mismatch` or `failed`; an unavailable backend is a warning, never a false success. A valid chain prefix cannot prove tail truncation without an external receipt, and the report says so.
- **Protected paths are gated.** `require_integrity` runs before approval grant/reject/execute in the CLI and before the approval decision/execute API routes. Chain, reference or anchor failures block with the safe code `integrity_check_failed` (HTTP 503 on the API) before any side effect; no approval state changes.
- **Safe output only.** Reports contain statuses, counts, sequence numbers and fixed finding codes. Payloads, statements, paths, credentials and database content are never included, including on corruption.
- **Explicit CLI.** `eis integrity check [--deep] [--anchor]` prints the summary and findings; it exits nonzero only when the report status is `failed` (degraded warnings such as an unavailable anchor exit zero).

**Consequences.** M6 has an integrity baseline that fails closed on the protected paths without weakening existing policy, approval, T2 isolation or recovery guarantees. Real external anchor provisioning, backup/restore tooling, a general egress ledger and the incident-response runbook remain M6 work (see `M6_SECURITY_BASELINE.md`).

---

## ADR-084 — Verified SQLite backup manifests and staged restore

**Status:** Accepted 2026-12-22.

**Context.** The memory architecture requires a consistent database backup, artifact hashes, and restore verification of the audit chain, foreign keys and artifact hashes before serving traffic. M6's baseline recorded restore tooling as a gap. Backups contain private local data, and a restore must never overwrite the live database or silently repair a damaged chain.

**Decision.**
- **Consistent snapshot.** `eis backup create <destination>` uses SQLite's online backup API, which includes committed WAL frames, then normalizes the snapshot copy to one self-contained database file. The database is stored as `db/eis.sqlite3`, mirroring the data directory.
- **Versioned manifest.** `manifest.json` (`eis-backup-v1`) records the tool version, creation timestamp, SHA-256 and size for the database and every artifact, the migration head, and the audit head hash and event count. Identifiers are validated relative POSIX paths only.
- **Registered artifacts only.** Included artifacts are those required by existing storage contracts: project-write backups referenced by `execution_runs.backup_id` (`backups/<id>.bin`) and quarantined package trees referenced by `skill_packages.quarantine_relpath` (`skill-quarantine/...`). Walks use `lstat`, reject symlinks, junctions and special files, and are bounded by file count and total size; a registered artifact that is missing fails closed. The operator configuration directory (tokens, `.env`), arbitrary project roots and unrelated files are never included.
- **Verification before acceptance.** A backup is accepted only after every hash and size matches, `PRAGMA integrity_check` is `ok`, `PRAGMA foreign_key_check` is empty, the audit chain verifies read-only with contiguous sequence and genesis binding, and the head hash, event count and migration head match the manifest. `eis backup verify` performs the same checks on an existing backup.
- **Non-overwriting staged restore.** `eis backup restore <backup> <destination> --confirm` requires explicit confirmation, refuses an existing destination, the live data directory (or any ancestor of it) and a destination inside the backup. It fully verifies first, copies into a private staging directory, re-verifies the staged tree, then finalizes with one atomic rename. Failure removes only the staging directory it created. No code path repairs, truncates or rewrites a damaged audit chain.
- **Privacy.** Backup directories are private (0700 directories, 0600 files). CLI output reports status codes, counts and hashes only, never paths, payloads or content. Documentation states that backups may contain private incident text, prompts, approvals and other local data.

**Consequences.** Operators have explicit, verified backup and restore commands and a restore drill path. The monthly restore drill remains an M6 acceptance item, and a real external anchor backend, egress ledger and incident-response runbook remain M6 work.

---

## ADR-085 — Centralized egress authorization with address pinning

**Status:** Accepted 2026-12-22.

**Context.** Provider and PAM traffic left the process through httpx clients that relied on provider-scoped consent and URL configuration, without one shared destination authorization, address validation or durable egress ledger. M6 requires default deny, C3 confinement, SSRF/DNS-rebinding resistance and content-free recording.

**Decision.**
- **One shared authorizer.** `eis.core.egress.EgressAuthorizer` is used by provider traffic (through the gateway and an `EgressTransport`) and by `HttpPAMAdapter`. Every request names an explicit destination (scheme, host, port), a scope (provider or `pam`) and a data class.
- **Strict parsing.** Only `http`/`https`, no userinfo, fragments, backslashes or control characters; hosts must be a valid DNS name or an IP literal (numeric/octal/hex and leading-zero IPv4 forms are rejected); ports are 1-65535.
- **Address validation.** Resolved addresses are classified: a public name resolving to loopback is `loopback_resolution`, any private/link-local/reserved/multicast/unspecified address is `private_address`, a loopback destination must resolve only to loopback, and non-loopback destinations require HTTPS. Loopback HTTP remains allowed only with an explicit policy rule, matching the documented provider configuration.
- **Consent and policy.** C3 is denied outright. Consent for the scope and data class is required (C2 included) through the existing `ConsentGate`. A recorded policy decision for `egress.connect` on `host:<scheme>://<host>:<port>` must allow; default deny. The `host` resource accepts bracketed IPv6 literals.
- **Pinned connection.** The grant carries one validated resolved address; the transport rewrites the connection URL to that address while preserving the `Host` header and TLS SNI, so a second DNS answer cannot redirect the connection. Redirects are not followed; a redirect target would require a new authorization.
- **Bounds and ledger.** The transport caps buffered response bytes; PAM keeps its own timeout, response cap and circuit breaker. Authorization, denials and outcomes are written to append-only `egress_ledger_events` (migration `0030`) atomically with content-free audit events before any connection is made (outcomes after). Only scheme/host/port/addresses/data class/status/byte counts/duration and policy/consent IDs are recorded; paths, queries, bodies, prompts, credentials and tokens never are.
- **T2 unchanged.** Container execution remains network-disabled.

**Consequences.** Provider and PAM egress now pass one least-privilege destination check with SSRF/rebinding resistance and a durable ledger. Operators must add `egress.connect` rules for destinations they intend to allow (default deny); the real external anchor, egress UI and remaining M6 items stay open.

---

## ADR-086 — Hardened T1 process-tree termination

**Status:** Accepted 2026-12-22.

**Context.** ADR-009 defines T1 as subprocess execution with an env allowlist, no shell, timeouts, output caps and process-group kill, and states that T1 on Windows is not a security boundary. The existing implementation killed the direct process or its group without bounded escalation or cleanup-failure reporting, and grandchildren could survive on Windows.

**Decision.**
- POSIX keeps `start_new_session=True` (dedicated process group) and terminates with SIGTERM to the group, a bounded grace wait, SIGKILL to the group and another bounded wait. A still-live process is reported as `process_cleanup_failed`.
- Windows assigns the child to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` immediately after spawn when the API is available, and terminates the job to kill the whole tree; closing the job handle also kills survivors. The fallback is a bounded CTRL_BREAK/terminate/kill sequence. The small assignment race (a grandchild created before job assignment) and platforms without Job Objects remain documented limitations; T1 on Windows is still not a security boundary.
- Fixed argv, no shell, the environment allowlist, output caps, policy checks and approval binding are unchanged. Termination failures never mask the run: status is `failed` with a safe `process_cleanup_failed` code and the recorded exit status when known.
- T2 requirements are unchanged and fail closed: an untrusted project or a T2 profile never falls back to T1 (`isolation_unavailable`).
- `eis doctor` and approval-execution output state the Windows T1 limitation.

**Consequences.** Timeout, cancellation and overflow paths terminate the process tree where the platform supports it, and cleanup failures are visible. T1 remains a containment control, not a Windows security boundary; T2 stays required for untrusted content.

---

## ADR-087 — Consistent approval review UX

**Status:** Accepted 2026-12-22.

**Context.** A3, A4 and A5 approvals had different CLI presentations, `approval show` printed private diffs by default, and decisions did not validate that the review material was complete, unexpired and still policy-bound before changing state.

**Decision.**
- One `build_approval_review` summary for A3/A4/A5: action, risk class, status, expiry state, recorded policy decision/version/hash, digest-bound confirmation requirement, reversibility, backup status, material completeness with safe issue codes, diff availability/truncation and the confirmation digest. It contains no target path, diff, content or policy text.
- `eis approval show` prints only that summary (plus a decision note). `eis approval review` is the explicit local action that prints the exact target and a bounded diff preview (truncation identified; `--full-diff` prints the stored diff). A5 continues to show safe activation metadata.
- `eis approval grant` builds the review first and blocks on incomplete material, expiry or a changed recorded policy binding before any confirmation or state change. The existing digest comparison and risk-aware interactive confirmation remain, now named for the record's risk class.
- The authenticated approval summary/detail API gains only safe review fields (risk class, expired, reversible, backup status, material completeness, confirmation requirement, policy decision ID); private diff exposure is unchanged. Gateways and services still recheck bindings before approval and execution, and integrity/audit atomicity is preserved.
- No automatic approval, execution or permission expansion is introduced.

**Consequences.** Approval review is consistent and private by default across the CLI and API, and decisions fail closed on stale or incomplete material. Raw policy text, paths and content stay behind explicit local actions.

---

## ADR-088 — Incident-response runbook and isolated restore drills

**Status:** Accepted 2026-12-22.

**Context.** M6 requires an incident-response runbook and a repeatable restore drill. ADR-084 delivered verified backup and non-overwriting restore, but no drill command and no documented response procedure. A drill must never mutate the live database or repair evidence.

**Decision.**
- `docs/INCIDENT_RESPONSE_RUNBOOK.md` covers audit tampering, compromised credentials, suspicious egress, failed sandbox isolation, corrupted databases and interrupted execution, each with detection, containment, evidence preservation, recovery and verification, plus first-15-minutes, restore, platform-limitation and operator-responsibility sections.
- `eis backup drill <backup>` restores one verified backup into an isolated temporary destination (never the live data directory), re-verifies the restored tree (manifest hashes, managed artifact hashes, SQLite integrity, foreign keys, audit-chain continuity, head/count/migration binding), and removes the temporary tree. It is bounded to 4 GiB of backup input and a 600 s deadline, reports `cleanup_failed` when removal fails, and never repairs or rewrites evidence.
- Drill output is safe metadata only (status, database hash, artifact/audit counts, migration head, duration). Because the live database must not change, drill evidence is not written to the live audit chain; an optional `--report` writes a private `eis-drill-v1` JSON file with `O_EXCL` 0600 that survives restart.
- Existing backup/restore behavior is unchanged.

**Consequences.** Operators have a repeatable, isolated drill and a response runbook. The real external anchor backend, branch protection and the executed monthly drill remain operator items; M6 is not complete.

---

## ADR-089 — Gitleaks verification adapter and run ledger

**Status:** Accepted 2026-12-23.

**Context.** M7 requires scanner adapters with normalized evidence, coverage disclosure and a durable run ledger. Gitleaks is the first scanner. Scanner output contains secrets and arbitrary text, scanners are external binaries, and a scan must never be reported as a pass when it did not complete.

**Decision.**
- **Typed contracts.** `eis.core.verification` defines the adapter contract (detect, fixed command, normalize), a normalized `Finding` (scanner, rule ID, severity, category, project-relative path, line, trusted title, stable fingerprint, evidence reference), coverage metadata and content-free errors.
- **Strict normalization.** Gitleaks JSON is parsed with exact types and bounds. Paths are rejected before normalization for absolute, drive, UNC, backslash, traversal, empty/dot segments and unsafe characters. Titles come only from EIS constants, never scanner descriptions; `Secret`, `Match` and raw output are never stored or returned. Fingerprints are SHA-256 over scanner/rule/path/line/trusted-title/version and are stable across runs; duplicates are dropped deterministically. Malformed or oversized output is an error, never an empty pass.
- **Scanner identity.** The binary must match an operator-approved SHA-256. The verified bytes are copied into a private 0700 directory, re-hashed, and only that staged copy is launched (through a run-scoped fixed profile passed to `ExecutionGateway.run_profile`); the staged copy is re-verified after the run and discarded on change. Same-user attackers remain out of scope, and platforms that cannot support this fail closed.
- **Existing execution controls.** Registered project IDs only; the fixed Gitleaks argv has no caller-supplied executable or arguments; policy decisions for `security.scan` and the gateway's `project.verify`, approval binding, integrity checks, T1 hardening, environment allowlist, bounded output and timeout, and T2-for-untrusted routing all apply. Raw stdout stays in memory and is discarded after normalization.
- **Append-only ledger.** Migration `0031_verification_runs` adds append-only runs, outcomes and findings. Start and terminal records commit atomically with content-free audit events and bind project, scanner digest, profile, policy and result hashes. Missing tools are `unavailable`, invalid output is `failed`, and an interrupted run stays `running` until explicit recovery marks it `verification_unverified`; recovery never reruns a scanner.
- **CLI.** `eis verify <project_id>` requires the approved scanner configuration; `eis findings` and `eis run-status [--recover]` are safe read-only views. `pass=true` requires a completed run with untruncated coverage; findings never imply failure and failure never implies a pass. Gitleaks reports no file coverage, so coverage is explicitly marked partial.

**Consequences.** One scanner is fully integrated with evidence and a ledger; Semgrep/OSV/Trivy, test runners and readiness reports remain later M7 slices. M7 is not complete.

---

## ADR-090 — Semgrep adapter with pinned binary and rules

**Status:** Accepted 2026-12-23.

**Context.** After Gitleaks (ADR-089), M7 adds Semgrep while reusing the scanner framework, the append-only ledger and the execution gateway. Migration `0031` must never be edited.

**Decision.**
- **Ledger migration `0032`.** SQLite cannot widen a CHECK constraint in place, so the three append-only verification tables are rebuilt with the scanner allowlist `('gitleaks', 'semgrep')`, copying rows verbatim and recreating indexes and triggers. `0031` is untouched.
- **Pinned binary and rules.** Both the Semgrep executable and the local rules path are pinned by operator-approved SHA-256. The binary is verified and privately staged as in ADR-089. The rules are verified, staged into a private directory, and the fixed profile points at the staged copy; staged bytes are re-verified and removed afterwards. A missing, changed or symlinked rules path fails closed.
- **Offline fixed argv.** `semgrep scan --json --quiet --metrics=off --disable-version-check --config <staged rules> --max-target-bytes 1048576 .` - telemetry, version checks, autofix and any caller-supplied config or arguments are disabled. Timeouts and output caps come from the gateway profile; registered projects, policy, integrity, T1 hardening and T2-for-untrusted routing are unchanged.
- **Strict normalization.** Paths are rejected before normalization (absolute, drive, UNC, backslash, traversal, empty/dot segments). Scanner messages, snippets (`lines`) and arbitrary metadata are discarded; titles come from EIS constants. Findings use the shared stable fingerprints and deterministic deduplication. JSON size, result count, line values and coverage counts are bounded.
- **Honest outcomes.** Semgrep `errors` make the run `failed scanner_errors` (never a pass); skipped files, missing path data and truncated results are persisted as coverage limitations. The shared ledger records start and terminal rows with atomic content-free audit, and interrupted runs require explicit recovery without rerunning the scan.
- **CLI.** `eis verify --scanner semgrep` uses the existing conventions and requires `EIS_SEMGREP_PATH`, `EIS_SEMGREP_SHA256`, `EIS_SEMGREP_RULES` and `EIS_SEMGREP_RULES_SHA256`.

**Consequences.** Two scanners now share one verification framework and ledger. OSV-Scanner, Trivy, test runners and readiness reports remain later M7 slices.

---

## ADR-091 — OSV-Scanner adapter with pinned binary and database

**Status:** Accepted 2026-12-23.

**Context.** M7's third adapter verifies dependency vulnerabilities. It must run offline, use an operator-approved binary and local vulnerability database, never install dependencies or query remote services, and feed the same ledger.

**Decision.**
- **Ledger migration `0033`.** The append-only verification tables are rebuilt to admit `osv-scanner` and the findings table gains validated nullable `package`, `ecosystem` and `advisory_id` columns. `0031` and `0032` are untouched; existing rows copy verbatim.
- **Digest-pinned binary and database.** Both the executable and the local database are configured by the operator with SHA-256 digests. Database integrity is a deterministic tree digest (sorted relative paths plus per-file hashes) with bounded file count/size and rejection of symlinks, junctions and special files. **Freshness is separate**: it comes from the database's modification time and is disclosed as `osv_database_stale` or `osv_database_freshness_unknown`; a digest proves integrity, never freshness.
- **Private staging.** Binary and database are copied into private temporary directories with exclusively created `0600` files, re-hashed, and only the staged copies are executed and passed to the scanner. Staged copies are re-verified after the run, and cleanup failures are reported as `cleanup_failed` rather than ignored.
- **Offline fixed argv.** `scan --format json --offline --local-db-path <staged db> --recursive .` - no remote queries, downloads, telemetry or dependency installation. `ExecutionGateway` still enforces registered project roots, the `security.scan` policy decision, integrity, timeouts, output caps, T1 hardening and T2-for-untrusted.
- **Supported version and flags.** The approved binary digest is the trust anchor. The argv targets the OSV-Scanner `scan` interface with `--offline` and `--local-db-path`. No real pinned OSV-Scanner binary was available in this environment, so the exact supported version's flags are not independently verified here; a binary that does not support them fails as invalid output and can never produce a pass. Routine tests use fake runners and transports.
- **Normalization.** Unsafe paths are rejected before parsing; advisory summaries, details, URLs and arbitrary metadata are discarded; titles are EIS constants; severities come from a validated mapping; fingerprints include the package/version/ecosystem only as hashed extra material; duplicates deduplicate deterministically; JSON size and counts are bounded. Unsupported ecosystems are recorded as `None` with an explicit limitation.
- **No silent pass.** A nonzero exit, malformed/oversized output, stale or unknown freshness, unsupported ecosystems or missing manifests are disclosed, and the CLI returns `pass=false` for stale, unsupported, errored or truncated scans. Interrupted runs require explicit recovery and are never re-executed.

**Consequences.** Three scanners share one verification framework and ledger. Trivy, test-runner adapters, readiness reports and accepted-risk workflows remain later M7 slices.

---

## ADR-092 — Trivy adapter with pinned binary and local database

**Status:** Accepted 2026-12-23.

**Context.** M7's fourth adapter adds Trivy filesystem vulnerability scanning. It must reuse the verification framework and ledger, stay offline with a pinned local database, scan registered projects only, and never scan remote images or registries in this slice.

**Decision.**
- **Ledger migration `0034`.** The append-only verification tables are rebuilt to admit `trivy`; `0031`-`0033` are untouched and existing rows, findings metadata, triggers and audit history are preserved.
- **Pinned binary and database.** The operator approves the Trivy executable and the local vulnerability database (cache directory) by SHA-256. `TrivyAdapter` validates the documented cache layout (`<cache>/db/trivy.db`), and `VerifiedDatabase` stages the tree privately by deterministic tree digest; freshness is disclosed separately from modification time and is never inferred from the digest.
- **Offline fixed argv.** `trivy fs --format json --scanners vuln --offline-scan --skip-db-update --skip-check-update --skip-java-db-update --no-progress --cache-dir <staged db> .` - no image/registry access, database updates, downloads or telemetry. `ExecutionGateway` enforces registered roots, the `security.scan` policy decision, integrity, timeouts, output caps, T1 hardening and T2-for-untrusted.
- **Supported version.** The approved binary digest is the trust anchor. The argv targets Trivy's filesystem scan with offline database flags; no real pinned Trivy binary was available in this environment to confirm a specific version's flags, so an incompatible binary fails as invalid output and can never pass. This limitation is documented and routine tests use fake runners and synthetic data.
- **Normalization.** Targets are validated as relative paths (root `.` maps to `project`); advisory IDs, package names and versions are validated; Trivy `Type` maps to a fixed ecosystem table; titles are EIS constants; `Title`, `Description`, URLs, references and arbitrary text are discarded; severity is validated; fingerprints hash package/version/ecosystem/target as extra material; duplicates deduplicate deterministically; size and counts are bounded. Unsupported ecosystems, non-vulnerability results and stale/unknown database freshness are disclosed.
- **No silent pass.** A nonzero exit, malformed/oversized output, stale or unknown database, unsupported targets or missing targets are disclosed, and the CLI returns `pass=false` for them. Interrupted runs require explicit recovery and are never re-executed.

**Consequences.** Four scanners share one verification framework and ledger. Trivy image/registry scanning, test-runner adapters, readiness reports and accepted-risk workflows remain later M7 slices.

---

## ADR-093 — Bounded pytest verification

**Status:** Accepted 2026-12-23.

**Context.** M7 needs test-runner adapters with structured evidence. pytest is the first. Test reports can contain names, tracebacks, captured output and secrets, and an empty or inconsistent report must never look like a pass.

**Decision.**
- **Ledger migration `0035`.** The append-only verification tables are widened to admit `pytest`, and a bounded `verification_test_results` table stores total/passed/failed/errors/skipped (exact-sum constrained), duration and the JUnit report SHA-256. `0031`-`0034` are untouched; existing scanner records and audit history are preserved.
- **Approved interpreter identity.** The operator supplies an absolute interpreter path and SHA-256 (`EIS_PYTEST_PYTHON`, `EIS_PYTEST_PYTHON_SHA256`). The digest is verified and the interpreter is kept in place: a copied Python executable cannot locate its stdlib or installed pytest. Identity (device/inode/size/mtime) is rechecked before and after execution. Trust boundary: the approved interpreter's stdlib, site-packages and pytest installation are trusted; `-I` isolates from user site-packages and `PYTHON*` environment, and `--override-ini=addopts=` discards inherited options. Project `conftest.py` and plugins execute inside the gateway's isolation, so untrusted projects require T2.
- **Fixed profile only.** `-I -B -m pytest -p no:cacheprovider --override-ini=addopts= --junitxml <fresh EIS path> -q --tb=no --no-header .` - no caller-supplied command or arguments. The report path is EIS-generated, must not pre-exist, lives in a private temporary directory outside the project, and is removed on every path (cleanup failure reported as `cleanup_failed`). A pre-existing report is never trusted.
- **Existing controls.** Execution goes through `ExecutionGateway` with registered roots, a recorded `project.verify` policy decision, integrity checks and T1/T2 routing; untrusted projects require T2 and fail closed when it is unavailable. The environment is the minimal allowlist; no dependency installation or arbitrary network access is added. T2 containers remain network-disabled.
- **Evidence rules.** JUnit XML is bounded and parsed without DTD/entity support (any DOCTYPE/ENTITY is rejected). Only counts and duration are extracted; test names, tracebacks, captured output and the raw report are never persisted. Exit codes: 0 is a pass only with at least one real passing test; 1 failed tests; 2 interrupted; 3 internal error; 4 usage error; 5 no tests collected. All-skipped, empty, missing, oversized, malformed or inconsistent evidence is never a pass.
- **Atomic, recoverable persistence.** The terminal outcome, test-result row and content-free audit event commit together. Interrupted runs stay running until explicit recovery marks them `verification_unverified`; recovery never reruns pytest.
- **CLI.** `eis verify <project_id> --scanner pytest` prints only safe metadata/counts; `pass=true` requires `completed` with `tests_passed`.

**Consequences.** Python test verification now shares the scanner framework and ledger. Node, Flutter, Java and container runners remain later M7 slices.

---

## ADR-094 — Bounded Node.js test verification

**Status:** Accepted 2026-12-23.

**Context.** M7 continues with Node.js. The project must not run package scripts or install dependencies, and the evidence must fit the existing structured test-result ledger.

**Decision.**
- **Runner contract.** Node.js >= 20's built-in `node --test` runner with the built-in JUnit reporter. No `npm`/`pnpm`/`yarn` command, script name or dependency installation is used, and no caller arguments are accepted.
- **Ledger migration `0036`.** The append-only verification tables are widened to admit `pytest` and `node-test` (canonical ledger ID `node-test`); the `0035` test-results table is preserved and keeps referencing the rebuilt outcomes table. Historical migrations are untouched.
- **Approved executable identity.** `EIS_NODE_PATH` and `EIS_NODE_SHA256` are required. The digest is verified and identity rechecked before and after execution; unsupported Node versions or incompatible reporter flags fail closed as invalid output, never a pass.
- **Fixed profile.** `--test --test-reporter=junit --test-reporter-destination <fresh EIS path> --no-warnings .` through `ExecutionGateway` with registered roots, recorded `project.verify` policy, integrity checks and T2-for-untrusted. The report path is fresh, outside the project, and removed on every path with `cleanup_failed` reporting. Network access is not added; untrusted project code requires T2 (network-disabled container).
- **Evidence.** JUnit XML is parsed by the shared bounded, DTD/entity-free parser. Only counts and duration persist. Exit mapping: 0 passes only with real non-skipped evidence; failures/errors, all-skipped, empty, malformed, truncated, missing or inconsistent reports never pass. Terminal outcome, counts and content-free audit commit atomically; interrupted runs need explicit `verification_unverified` recovery and are never re-executed.
- **Trust boundaries.** The approved Node runtime and already-installed project dependencies are trusted operator state; `node_modules` is not installed or modified by EIS. Project test code executes inside the gateway isolation.
- **CLI.** `eis verify <project_id> --scanner node` prints safe metadata only and preserves scanner/pytest/findings/run-status behavior.

**Consequences.** Node.js test verification shares the verification framework and ledger. Flutter, Java and container runners, readiness reports and accepted-risk workflows remain later M7 slices.

---

## ADR-095 — Bounded Java JUnit verification

**Status:** Accepted 2026-12-23.

**Context.** M7 continues with Java. Build tools are not an acceptable command surface, and the JUnit Console Launcher emits a directory of report files that must be aggregated safely.

**Decision.**
- **Runner contract.** The approved `junit-platform-console-standalone` launcher executed by an approved `java` executable. No Maven/Gradle, dependency resolution or caller arguments.
- **Ledger migration `0037`.** The append-only verification tables are widened to admit `java-test`; historical migrations and records are untouched, and the structured test-result table is reused.
- **Approved identities.** `EIS_JAVA_PATH`/`EIS_JAVA_SHA256` and `EIS_JAVA_LAUNCHER_JAR`/`EIS_JAVA_LAUNCHER_JAR_SHA256` are required. The executable is identity-checked before and after execution, and the launcher JAR is digest-verified and privately staged.
- **Fixed profile.** `-jar <staged jar> execute --class-path . --reports-dir <fresh EIS dir> --disable-ansi-colors --details=none --fail-if-no-tests` through `ExecutionGateway` with registered roots, recorded policy, integrity and T2-for-untrusted.
- **Bounded aggregation.** Reports are read from a fresh per-invocation directory (uniqueness, not timestamps, prevents stale reports). Only flat regular files are accepted; symlinks, junctions, nested layouts and special files are rejected. Per-file size, aggregate bytes, file count and total testcase count are bounded. Counts combine deterministically and the complete accepted set is bound to one SHA-256.
- **Evidence rules.** Missing, malformed, entity-bearing, oversized, truncated, empty, all-skipped or exit/report-inconsistent evidence never passes. Terminal outcomes, counts and content-free audit commit atomically; interrupted runs require explicit `verification_unverified` recovery and are never re-executed.
- **Trust boundaries.** The approved Java runtime, launcher JAR and project classpath/dependencies are trusted operator state; EIS installs nothing. Project code runs inside gateway isolation, with T2 required for untrusted projects.
- **Honest evidence limit.** No approved Java/JUnit installation was available in this environment, so the launcher's actual flags and report layout are covered by fake-runner tests only; an incompatible launcher fails as invalid/missing evidence and can never pass.

**Consequences.** Four languages/scanners now share the verification framework. Flutter and container runners, readiness reports, accepted-risk workflow and export preview remain M7 work.

---

## ADR-096 ? Bounded Flutter machine-JSON test verification

**Status:** Accepted 2026-12-24.

**Context.** M7 continues with Flutter. `flutter test` needs writable build/.dart_tool caches, can download packages or emit telemetry if given permissive arguments, and its `--machine` reporter emits a line-delimited JSON protocol with hidden virtual tests, error events and a terminal `done`. A permissive stdout parser could turn truncated, interleaved or inconsistent machine output into a false pass.

**Decision.**
- **Runner contract.** An operator-approved absolute Flutter SDK executable (`EIS_FLUTTER_PATH`/`EIS_FLUTTER_SHA256`) is digest-verified and identity-checked immediately before and after execution. Fixed argv: `<approved flutter> --suppress-analytics test --machine --no-pub .`. No `pub get`, package installation, dependency download, build/run/analyze goal, telemetry or caller arguments; bounded timeout, output cap and minimal `GITLEAKS_ENV_ALLOWLIST` environment (`PATH`, `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`).
- **Mandatory isolation.** `flutter_test_profile` declares `minimum_tier="T2"` and `needs_writable_workspace=True`. Flutter's build caches are written only inside a disposable T2 workspace copy; `ExecutionGateway` enforces registered roots, `project.verify` policy, audit integrity, `--network=none`, `--read-only` image mount, seccomp and output/time bounds. Without a capable T2 backend the gateway refuses execution (`unavailable`/`isolation_unavailable`) rather than running Flutter on the host.
- **Ledger migration `0038`.** The append-only verification tables are widened to admit `flutter-test`; historical migrations `0031`-`0037`, existing records, constraints, indexes, triggers and audit history are preserved, and `verification_test_results` is reused.
- **Strict protocol normalization.** `normalize_flutter_machine()` accepts only protocol versions `0.1.1` and `0.1.2` with a single leading `start`, `testStart` before `testDone`, unique test IDs, one completion per test, bounded integer times, typed `hidden`/`skipped`/`result`, terminal `done` with boolean `success`, and bracketed observatory notifications as non-evidence. Hidden virtual tests (suite loading, `setUpAll`, `tearDownAll`) are excluded from counts; `error` events mark their test failed and forbid hidden/success completion. Unfinished tests, duplicate completions, unknown IDs, events after `done`, unsupported versions and `done.success=true` with failures are rejected. Byte and event caps (`MAX_SCANNER_OUTPUT_BYTES`, `MAX_MACHINE_EVENTS`) bound memory. Names, printed output, errors, stack traces and paths are discarded.
- **Evidence rules.** The verifier additionally rejects disagreement between `done.success` and the process exit code (`inconsistent_exit`), empty, skipped-only, malformed, truncated, overflow and missing-evidence streams, and cleanup failures. Only `completed`/`tests_passed` with a zero exit code can pass. Counts, duration, stdout SHA-256 and Flutter-specific limitations commit atomically with the content-free audit; interrupted runs require explicit `verification_unverified` recovery and are never re-executed.
- **CLI.** `eis verify <project_id> --scanner flutter` prints only run metadata and safe counts (`tests total=... passed=...`), returning nonzero unless the evidence supports a pass.
- **Trust boundaries and limitations.** `EIS_FLUTTER_SHA256` pins the approved executable file only; the bundled Dart VM, `flutter_tools.snapshot`, pub cache, `pubspec.lock` and resolved package dependencies are trusted operator state that EIS does not digest-verify or install. Project `.dart_tool`/build caches are written solely inside the disposable T2 workspace copy. The T2 image must provide the approved SDK at the configured absolute path and pre-resolved offline dependencies; `--no-pub` refuses dependency downloads, so an unresolved project fails rather than fetching packages. An incompatible SDK or missing cache fails as unavailable or invalid evidence and can never pass.
- **Evidence provenance.** Local Flutter 3.47.7 (Dart 3.13.5) was exercised offline in a disposable probe project with pre-resolved dependencies using the exact fixed argv: a passing suite yielded protocol `0.1.1`, a hidden `loading` test and one visible pass; a mixed suite yielded one pass, one `error` event/failure, one skip and `done.success=false`, all normalized exactly. Automated local tests use fake-runner protocol streams because T2 is unavailable on this Windows host, so the gateway execution path remains unverified locally; an incompatible SDK cannot produce a pass.

**Consequences.** Four language test runners and four scanners now share the verification framework. Container verification, readiness/security reports, accepted-risk workflow, export preview and the M7 acceptance audit remain.

---

## ADR-097 ? Bounded offline container-build verification

**Status:** Accepted 2026-12-24.

**Context.** M7 continues with container builds. A permissive build command could pull mutable images, reach the network, execute arbitrary Dockerfile instructions or leak build logs and paths into the ledger.

**Decision.**
- **Runner contract.** Operator-approved absolute engine (`EIS_CONTAINER_PATH`/`EIS_CONTAINER_SHA256`), absolute Dockerfile at the registered project root (`EIS_CONTAINER_DOCKERFILE`/`EIS_CONTAINER_DOCKERFILE_SHA256`) and digest-pinned base image (`EIS_CONTAINER_BASE_IMAGE` of the form `name@sha256:<64hex>`) are required. Fixed argv: `<engine> build --pull=false --network=none --no-cache --progress=plain --file <approved Dockerfile> --iidfile <fresh EIS dir>/image-id.txt <project root>`. No pull, cache reuse, network, custom build target, build-arg, tag, shell or caller argument. Engine identity is checked before and after execution; Dockerfile bytes are digest-verified before the build.
- **Execution path.** Runs through `ExecutionGateway` with registered roots, `project.verify` policy, audit integrity, minimal env and output/time bounds. Untrusted projects still require T2 and fail closed with `unavailable/isolation_unavailable`; a container build against the local daemon is only possible for operator-trusted project roots.
- **Ledger migration `0039`.** The append-only verification tables admit `container-build` while preserving historical migrations `0031`-`0038`, records, constraints, indexes, triggers and audit; `verification_test_results` is reused with one normalized build-check count.
- **Safe evidence.** `normalize_container_build()` accepts only one canonical `sha256:<64hex>` image ID from the fresh per-invocation `--iidfile` (bounded to 512 bytes); build output, Dockerfile text, paths, labels and image layers are discarded. A pass requires a valid image ID and exit code 0; missing, malformed, oversized, truncated, timed-out, cleanup-failed, changed-engine or exit-inconsistent evidence never passes. Counts, duration, image-ID hash and `container_no_coverage_data` limitation commit atomically with content-free audit; explicit `verification_unverified` recovery never reruns a build.
- **CLI.** `eis verify <project_id> --scanner container` prints safe metadata only and returns nonzero unless evidence supports a pass.
- **Trust boundaries and limitations.** The container engine/daemon, its socket/credentials, the digest-pinned base image and the operator-approved Dockerfile are trusted operator state; EIS does not install images or inspect instructions executed by `RUN` steps. Network isolation of build steps depends on the engine honouring `--network=none`, and `--pull=false` depends on the pinned base image already being present locally. The engine runs as a host CLI; T2 protects untrusted project code, not a compromised daemon.

**Consequences.** Container builds join the shared verification ledger. Readiness/security reports, accepted-risk workflow, export preview and the M7 acceptance audit remain.

---

## ADR-098 ? Evidence-linked security/readiness reports and export preview

**Status:** Accepted 2026-12-24.

**Context.** FR-VERIFY-04/05 require reports to state coverage, limitations, untested areas and the assessed commit, with canonical readiness states, and never claim a pass without run evidence. C2 export requires explicit approval and must not leak private text.

**Decision.**
- **Canonical readiness states.** Nine checker keys (`gitleaks`, `semgrep`, `osv-scanner`, `trivy`, `pytest`, `node-test`, `java-test`, `flutter-test`, `container-build`) map strictly to `not_assessed`, `in_progress`, `passed`, `failed` or `accepted_risk` from the latest ledger run plus active accepted risks. A `not_assessed` key can never become `passed` without a `completed` run; an accepted risk never converts a missing run into `passed`.
- **Report content.** `eis report security|readiness <project_id> [--commit <sha>]` prints the assessed commit (or `unknown` with the `assessed_commit_unknown` limitation), per-item state and run ID, coverage, limitations, untested checkers, active accepted-risk count, and severity/finding counts derived only from recorded `verification_findings` (no paths, titles, fingerprints or raw output).
- **Export preview.** `eis export <project_id> --preview [--commit <sha>]` emits a deterministic, metadata-only JSON preview with `export_performed=false`, `c2_consent_required=true` and a SHA-256 report hash. `eis export <project_id>` without `--preview` refuses with `c2_approval_required` and exit 1; no network transport or C2 export is performed by this slice.

**Consequences.** Reports inherit the ledger's no-silent-pass guarantee; expiring risks automatically revert items to `failed` in new reports. External C2 export with consent/approval remains an operator-controlled capability.

---

## ADR-099 ? Append-only policy-gated accepted-risk workflow

**Status:** Accepted 2026-12-24.

**Context.** FR-VERIFY-05/06 require `accepted-risk` readiness state with rationale, approver and expiry, without weakening verification controls or mutating history.

**Decision.**
- **Migration `0040_accepted_risks`.** Append-only STRICT table with `risk_<32 hex>` ID, validated project/item key, bounded rationale (1-1000 characters), approver (1-96, no markup), future expiry (at most one year), recorded `project.risk_accept` policy decision ID and audit sequence; `UPDATE` and `DELETE` triggers abort. Historical migrations `0031`-`0039` are untouched.
- **Policy gate.** `eis risk-accept <project_id> <item_key> --rationale <text> --approver <name> --expires-in-hours <1..8760> [--policy-file <path>]` evaluates `project.risk_accept` through `PolicyService` with default-deny when no policy file is supplied, appends a content-free audit event (risk ID, item key, expiry, decision ID, never rationale or approver), then inserts the record atomically in one immediate transaction.
- **Expiry and disclosure.** Only risks with `expires_at > now` apply; `eis risks <project_id>` is a local operator-only view of rationale/approver/expiry, while reports and export previews expose only the count and item state, never rationale text.

**Consequences.** Accepted risks are auditable, revocable only by expiry (not deletion), and cannot fabricate a passing assessment. Operator C2 consent and external export remain separate requirements.

---

## ADR-100 ? Controlled skill evolution classification and hard gates

**Status:** Accepted 2026-12-24.

**Context.** M8 requires bounded, evidence-backed skill improvement inside the existing
permission boundary. A candidate that expands capabilities, adds executable code or changes
policy must never auto-activate, and "2/2 passed" must never be enough evidence.

**Decision.**
- **Migration `0041_skill_evolution`.** Append-only STRICT tables for proposals, decisions,
  watchdog outcomes and freeze/kill-switch state, with update/delete triggers and content-free
  audit references. Historical migrations `0031`?`0040` are untouched.
- **Content-derived classification.** `classify_change()` reads a bounded local skill directory
  into a content-addressed `PackageSnapshot` and computes E0?E5 strictly from entries and tool
  bindings: manifest security fields ? E5, `scripts/` or entrypoint changes ? E4, added
  capabilities/tools/files ? E3, read-only behavioural changes ? E2, description/trigger
  changes ? E1, otherwise E0. Existing evaluation cases may never be deleted or modified.
- **Statistical gate.** 95% Wilson interval with `n ? 30` per arm and lower bound ?
  `active_rate ? 0.05`; automatic activation additionally requires ?20 recorded active
  executions, a passing static-suite mutation check (`mutation_check`), zero critical
  failures and zero unexpected policy denials. E0/E1 only are automatically eligible; E2 is
  approval-gated by default; E3/E4/E5 always require human approval (E4 also T2, E5 also ADR).
  Automatic activation additionally requires a recorded `skill.evolve` policy allow.
- **Controls.** Skill freeze and global kill switch block proposals and decisions immediately;
  rate limits of ?3 candidates per skill per week and ?1 active proposal prevent probing.
  Candidate generation with a cloud model remains disabled without C2 consent.
- **CLI.** `eis skill propose|proposals|decide|freeze|kill-switch|evolution-status` print
  metadata only (no private rationale, diff text or paths).

**Consequences.** Permission expansion and executable changes cannot auto-activate; every
decision binds candidate/diff/audit hashes. T2 evaluation of E4 candidates against real
packages remains operator-verified on a Linux T2 host.

---

## ADR-101 ? Evolution watchdog and bounded rollback

**Status:** Accepted 2026-12-24.

**Context.** M8 acceptance requires a simulated skill regression to roll back within the
watchdog window, with the previous version still resolvable and every decision evidenced.

**Decision.**
- **Watchdog assessment.** `assess_watchdog()` compares the activation window (20 executions
  for E0/E1, 50 for E2?E5) against the pre-activation baseline: any critical failure or
  integrity alert, >10 percentage-point verification drop, >2? policy denials, >2? human
  corrections or >2? p95 duration triggers immediate rollback; missing observation yields
  `rolled_back/observation_unavailable` (fail closed).
- **Bounded rollback.** `execute_rollback()` reuses `activate_skill()` to restore the recorded
  base package pointer; if the base target is missing or invalid, it disables the skill via
  `deactivate_skill()`. Rollback is never a deletion: an append-only `skill_evolution_watchdog`
  row with a content-derived `evidence_hash` and content-free audit event preserves the
  decision. `eis skill watchdog` provides a bounded CLI harness for simulated windows.
- **Limitations.** Watchdog inputs are explicit observation windows in this slice; automated
  ingestion from live `SkillExecutionRecord`/invocation streams, evolving evaluation
  dashboards and T2-run E4 evaluations remain later work.

**Consequences.** Regression rollback restores a resolvable prior pointer, records evidence,
and stops automatic evolution when observation is unavailable.

---

## ADR-102 ? Durable automation jobs, idempotent leases and bounded worker

**Status:** Accepted 2026-12-24.

**Context.** M9 requires durable scheduled/event-driven workflows under the same policy, surviving worker restarts without duplicate runs or unauthorized writes.

**Decision.**
- **Migration `0042_automation_jobs`.** Append-only STRICT tables for job definitions, enabled/disabled state events, idempotency keys, run transition events and local notifications, with update/delete triggers and content-free audit references. Historical migrations `0031`?`0041` are untouched.
- **Fixed schedules.** Interval (1?1440 minutes) and bounded 5-field UTC cron (minute/hour/day/month/weekday with `*`, lists, ranges, steps) evaluated to the next slot strictly after a reference time; unbounded schedules are rejected.
- **Durable execution.** `AutomationStore` records one run per `idempotency_key` (`sched:<job>:<slot>` or manual key), so repeated ticks and worker restarts cannot duplicate a scheduled run. Claiming a run writes a time-bounded lease; `recover_expired_leases()` converts expired `running` leases into `recovered` events with a local notification so another worker can take over.
- **Retries and dead-letter.** Executor failures append `failed` with exponential backoff (60s base, 1h cap); `claim_retry()` increments attempts up to `max_attempts` (?5), after which the run becomes `dead_letter` with a local notification.
- **Least capability and approval pause.** `AutomationWorker` requires a recorded `automation.run` policy allow (default deny without `--policy-file`) and only permits `scan|verify|report|write` actions. `write` actions always transition to `paused_for_approval` before any executor call; no auto-approval exists. The bundled local executor performs a read-only verification-evidence metadata check (never launches scanners, writes project files or accesses the network), and returns an evidence hash.
- **CLI.** `eis job define|list|pause|resume|runs|notifications` and `eis worker` (one bounded pass; `--continuous` refused). Output is metadata-only.

**Consequences.** A nightly job survives a worker restart, produces one run record per slot and pauses before writes. Real scheduled scanner invocations, event-driven triggers and approval resume wiring remain M9 follow-up slices.

---

## ADR-103 ? Authenticated metadata-only dashboard API parity and SSE

**Status:** Accepted 2026-12-24.

**Context.** M10 requires a usable interface over the complete capability set without duplicating business logic in the UI. The existing loopback API covers sessions, tasks, approvals, audit, projects, skills and automation, but lacks read paths for verification runs, findings, M7 reports, export preview, activity timeline and live updates.

**Decision.**
- **Read-path parity.** `src/eis/api_dashboard.py` registers authenticated, strict-query-validated `GET /api/v1/verifications`, `/api/v1/verifications/{run_id}`, `/api/v1/findings`, `/api/v1/reports/security`, `/api/v1/reports/readiness`, `/api/v1/exports/preview` and `/api/v1/timeline` over existing services (`SqliteVerificationStore`, `build_report`, `export_preview`, `activity_timeline`). All fields are metadata-only; no raw scanner output, diffs, prompts or credentials are returned. Unknown query parameters are rejected with 400.
- **Report fix.** Security reports now include findings from the latest terminal `failed` run as well as `completed` runs, so a failed scan's findings are visible and its run status still fails the readiness item.
- **Activity timeline and SSE.** `activity_timeline()` merges bounded verification, automation and content-free audit metadata sorted by timestamp, with `truncated` disclosed. `GET /api/v1/events` streams bounded content-free audit frames as `text/event-stream` (`Cache-Control: no-store`), followed by `event: done`. Host header checks and bearer-token auth remain unchanged; settings loading no longer requires a provider for local read routes.
- **Frontend toolchain.** Owner approved adding a pinned React/Vite/TypeScript toolchain with component, E2E and axe checks plus CI frontend jobs (ADR-104, next slice).

**Consequences.** A new client can add a root, inspect tasks/approvals, review findings/reports and preview exports entirely over the authenticated local API; no capability or approval bypass is introduced.

---

## ADR-104 ? Pinned React/Vite static dashboard with CSP and accessibility checks

**Status:** Accepted 2026-12-25 (toolchain approved by owner).

**Context.** M10 requires a usable React dashboard over the complete capability set, with component tests, E2E with a fake provider, axe checks, keyboard navigation, error/empty/loading states and loopback security. No Node frontend stack existed; adding pinned dependencies and CI jobs was explicitly approved.

**Decision.**
- **Toolchain.** `web/package.json` + `web/package-lock.json` pin React 19.1, Vite 7.1, TypeScript 5.9, Vitest 3.2, Testing Library 16.3, axe-core 4.10, Playwright 1.55 and `@axe-core/playwright` 4.10. No runtime network or CDN assets; no credentials in UI storage.
- **Static serving.** `npm --prefix web run build` type-checks, builds and copies `web/dist` into `src/eis/_resources/dashboard` (packaged in the wheel). FastAPI serves `/dashboard` and `/dashboard/{asset}` with a strict CSP (`default-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`), path-traversal rejection, TrustedHost loopback restriction and no token in URLs.
- **UI.** Nine views (Overview, Projects, Sessions, Approvals, Findings, Knowledge, Skills, Runs, Settings), skip link, `aria-current` navigation, live status region, loading/error/empty states, keyboard-accessible forms and a bounded fetch-based SSE reconnect reader that sends the bearer token in the Authorization header (never in URL or browser storage). Token lives in memory only.
- **Verification.** 3 Vitest component/axe tests, 1 Playwright E2E/axe test against a real `eis serve` subprocess with `EIS_DISABLE_DOTENV=1`, TypeScript/Vite build, wheel resource verification and a pinned-SHA `frontend` CI job (`actions/setup-node@a0853c24544627f65ddf259abe73b1d18a591444`).
- **Deliberate scope limits.** Project root registration and incident knowledge read paths remain CLI-only operator/security boundaries (no HTTP mutation route for roots; knowledge view discloses this honestly). Consequential approval decisions are reviewed via the API's existing digest-bound routes, not auto-approved by the UI.

**Consequences.** A local user can inspect metadata, tasks, approvals, findings, runs, skills and live audit events in the browser over loopback with WCAG 2.2 AA checks on primary flows; no capability or approval bypass is introduced. CLI shell completion and a dedicated IDE integration package remain M10 follow-up.

---

## ADR-105 ? Locally verifiable public-release readiness

**Status:** Accepted 2026-12-25.

**Context.** M11 requires a public, reproducible, contributor-ready release. Tagged
release publishing, branch protection, S3 Object Lock retention, trademark checks and
signed artifacts are operator-owned; the software can provide verifiable local release
readiness and synthetic rehearsal fixtures.

**Decision.**
- **Public docs and templates.** `docs/INSTALL.md` (Windows/Linux/macOS),
  `docs/CONTRIBUTING.md`, `docs/SECURITY.md`, `docs/RELEASE_CHECKLIST.md`,
  `docs/EIS_INTEGRATION_GUIDE.md`, `.github/CODEOWNERS`, issue/PR templates and
  synthetic Python/Node sample projects with no credentials or real vulnerabilities.
- **Deterministic offline SBOM.** `scripts/generate_sbom.py` derives a canonical
  `docs/SBOM.json` (Python + npm locked packages + SHA-256 digest) from `uv.lock` and
  `web/package-lock.json` without network access; `--check` fails on stale locks.
- **Constrained container build.** `Dockerfile` requires an operator-supplied
  `BASE_IMAGE` containing `@sha256:<64hex>`, fails closed on mutable tags, installs
  only the locally built wheel with `--no-index --network=none` guidance and runs as
  non-root uid 10001.
- **Release readiness CLI.** `eis release-check --strict` verifies required docs,
  templates, samples, SBOM freshness, lockfile validity, tracked `.env` absence and
  sample privacy (`find_violations`) with metadata-only output.

**Consequences.** Locally checkable M11 software criteria are evidenced by 3 tests in
`tests/test_release_readiness.py`; external publishing, three-OS clean installs,
branch protection, signed artifacts and vulnerability-disclosure operation remain
operator requirements.

---

## ADR-106 ? Deterministic digest-pinned synthetic benchmark harness

**Status:** Accepted 2026-12-25.

**Context.** M12 requires reproducible empirical evaluation with pre-registration,
baselines, intervals and an artifact package. A real study requires owner-approved
dataset provenance, provider authorization and independent replication; the software
can provide a deterministic, offline harness and pre-registered synthetic protocol.

**Decision.**
- **Dataset contract.** `benchmarks/manifest.json` pins SHA-256 for every synthetic
  fixture; `load_dataset()` fails closed on manifest unreadability, missing fixtures,
  unsafe paths or digest drift.
- **Baselines and intervals.** Three deterministic rule-based baselines (A lexical,
  B evidence-gated, C conservative abstain) produce precision/recall/F1 and 95%
  Wilson intervals via the shared `wilson_interval()` helper. `run_benchmark()`
  returns a deterministic JSON result with `dataset_digest`, `result_hash` and
  headline variant.
- **Audit and CLI.** `eis benchmark run [--out <path>]` appends a content-free audit
  event binding the dataset and result hashes; `eis benchmark report --out <path>`
  prints safe metadata only.
- **Honest scope.** `docs/M12_PRE_REGISTRATION.md` and
  `docs/M12_THREATS_TO_VALIDITY.md` state that the 10-case synthetic corpus is a
  software reproducibility check, not an empirical performance claim or independent
  replication. Real dataset/provider experiment runs, literature review and paper
  publication require owner authorization.

**Consequences.** 3 tests in `tests/test_benchmark_harness.py` prove deterministic
reproduction and fail-closed drift detection; full M12 acceptance awaits owner
research decisions.

---

## Prior Art and Standards Position

EIS borrows patterns, not code or identity:

- **Agent Skills (agentskills.io).** EIS adopts the folder + `SKILL.md` format and progressive disclosure, but keeps permissions, provenance and evaluation in EIS manifests. `allowed-tools` is treated as advisory because implementations differ and because EIS policy must be authoritative.
- **Model Context Protocol.** EIS supports MCP through an adapter (ADR-010). MCP tool descriptions and resources are untrusted, and MCP cannot grant capabilities.
- **Hermes Agent (Nous Research, MIT).** Studied as a reference for persistent memory, a skills hub and local-first operation. EIS deliberately differs in its evidence-first knowledge model, deterministic policy gateway and approval-bound evolution. No Hermes code is copied.
- **OWASP LLM Top 10 (2025).** Used as a threat taxonomy input in [EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md).

No claim of novelty is made for these patterns; novelty claims are confined to the research plan and remain subject to literature review.
