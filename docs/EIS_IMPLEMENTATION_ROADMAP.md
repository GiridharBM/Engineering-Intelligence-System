# EIS Implementation Roadmap

Version: 1.0 (M0 baseline)
Status: Baseline; milestone scope changes require an ADR
Related: [EIS_PRODUCT_SPEC.md](EIS_PRODUCT_SPEC.md), [EIS_SYSTEM_ARCHITECTURE.md](EIS_SYSTEM_ARCHITECTURE.md), [EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md), [EIS_RESEARCH_PLAN.md](EIS_RESEARCH_PLAN.md)

---

## 0. Delivery Rules

1. A milestone is complete only when its acceptance criteria are demonstrated with evidence (test output, report, recorded run), not when tasks are marked done.
2. Security foundations land from M1. M6 hardens them; it does not introduce them.
3. Each milestone ends with a retrospective note recording deviations, debt and decisions.
4. No milestone may start work that depends on an ungated capability. If a dependency is missing, the milestone is blocked, not approximated.
5. Every milestone keeps `main` releasable: migrations, tests, docs and changelog updated.

### Definition of Done (applies to every milestone)

- All tasks complete or explicitly deferred with an approved ADR.
- New code has tests covering success, denial, failure and edge cases.
- Security and privacy checks pass; no new accepted risk without a recorded entry.
- Migrations tested from the previous release.
- Documentation updated: user docs, architecture docs, ADR if a decision changed.
- `CHANGELOG.md` updated.
- Demo script runs from a clean install.
- No known critical defect; known limitations listed.

### Dependency Map

```
M0.1 Specs ──► M0.2 Repo bootstrap ──► M1 Secure runtime
                                          │
        ┌─────────────────────────────────┼──────────────┐
        ▼                                 ▼              ▼
       M2 Registry ──► M3 Memory ──► M5 Specialists   M6 Hardening
                          │                │              │
                          ▼                ▼              ▼
                         M4 Skills ─────► M8 Evolution  M7 Scanners/Verification
                                                            │
                                                            ▼
                                                          M9 Automation
                                                            │
                                                            ▼
                                                         M10 Interfaces
                                                            │
                                                            ▼
                                                         M11 Beta
                                                            │
                                                            ▼
                                                         M12 Research
```

Hard dependencies: M1 → everything; M2 → M3; M3 → M5; M4 → M8; M6 → M7 (untrusted scanning); M7 → M9 (automated verification); M10 → M11.

---

## M0 — Architecture and Foundation

### M0.1 Specification package (this delivery)

**Objective.** Establish requirements, architecture, security, privacy, data, API and governance contracts before code.

**Deliverables.** `docs/` package (19 documents), root governance files, audit, licence recommendation, release checklist. See [README](../README.md).

**Acceptance.** Every document exists, has technical decisions and acceptance criteria, cross-references resolve, and the audit records the actual repository state.

**Status.** Complete (see the final review checklist in the delivery response). No application code.

### M0.2 Repository bootstrap (approved; implemented locally, acceptance pending)

**Objective.** Create a safe, reproducible repository and CI baseline.

**Status.** Foundation implemented on 2026-11-20; clean-copy reproducibility and a CI workflow review verified locally on 2026-11-23. M0.2 is **not complete**: branch protection remains outstanding. Hosted CI run `45958723773` for `df5847e` reached `conclusion=success`; clean-copy reproducibility was verified locally on 2026-11-23.

**Depends on.** M0.1; approvals for Git initialisation and the Apache-2.0 licence were granted on 2026-11-20.

**Implemented.** Git repository initialised; `origin` on `main`; `.gitignore` and `.gitattributes`; `pyproject.toml`, `.python-version`, `uv.lock`, `LICENSE`, `NOTICE`; `src/eis` skeleton with configuration, deny-by-default policy loader/evaluator, privacy guard, API factory, CLI and `python -m eis`; `schemas/` policy and decision schemas; `policies/default.json`; CI jobs for lint, types, cross-platform tests, security audit, privacy and package build with SHA-pinned actions; baseline tests for repository boundary, vision exclusion, runtime-data exclusion, policy, OpenAPI, imports and configuration.

**Local evidence.** `uv lock --check`, `uv sync --locked --all-extras`, `pytest` (391 passed, 2 skipped on Windows: one POSIX-only, one gated hosted serve smoke), Ruff, Mypy, `pip-audit`, `uv build`, wheel-resource verification and an installed-wheel smoke test all pass on Python 3.12.13. A clean workspace copy (no `.git`, no `.venv`, no caches, no runtime data, no local secrets, no vision document) reproduces the full suite offline from the lockfile: 217 passed / 6 skipped on Python 3.12.13 and 217 passed / 6 skipped on Python 3.11.15, plus Ruff, Mypy, privacy-check, `uv build` and wheel verification. The built wheel was installed into a fresh Python 3.11.15 environment with no credentials and no local secrets file: `version`, `doctor`, `policy-check`, `provider-check`, `privacy-check` and `audit verify` all pass from installed package files only. Exact results and commands are recorded in [M0.2_DECISIONS.md](M0.2_DECISIONS.md).

**Remaining acceptance evidence.** Branch protection still needs repository admin; dependency licence review is still a release task. Hosted CI is green (13/13 jobs; see the handoff for the latest run).

**Tests.** Repository boundary test (skips outside the EIS work tree); privacy path/secret/runtime-data test; deny-by-default policy and schema tests; generated OpenAPI test; CLI/API import-contract tests; CI workflow guard test (`tests/test_ci_workflow.py`: read-only permissions, full-SHA pins, locked sync, required jobs, no `.env`/secret/provider state).

**Security.** No secrets, no private paths, no runtime data; pinned actions with `persist-credentials: false`; least-privilege `contents: read`; per-job timeouts; privacy gate in pre-commit and CI; vision document ignored.

**Acceptance.** A clean clone installs and runs `pytest` with ≥ 1 passing test; CI blocks on privacy failure; no `.gitmodules`; repo root guard passes.

**DoD.** Standard DoD plus branch protection configured before the first public push.

---

## M1 — Secure Agent Runtime

**Slices implemented (2026-11-20/27).** Typed policy requests and decision records; provider-neutral text gateway; durable SQLite consent/audit; tamper-evident append-only `audit_events`; chained decisions with idempotent retries and a queryable projection; digest-bound A3 project-write approvals; guarded, backed-up project-file writes; limited T1 fixed-profile verification for trusted projects; durable sessions/tasks and project-root registry; policy-gated read-only project tools; strict-envelope bounded model-to-tool and task-plan loops (ADR-042/043); fail-closed Linux-container T2 backend (ADR-044) with hosted real-container verification against a digest-pinned image; expanded provider-egress and structured-log credential redaction (bearer/basic tokens, JWTs, PEM blocks/headers, API-key prefixes, prefixed assignments and credential-bearing URLs) applied at the gateway before transport, with documented non-completeness limits; content-free structured HTTP request logging with correlation IDs; explicit, bounded read-only plan recovery (ADR-045); and task-bound final-plan-step write proposals that require human approval, execute through the existing gateway, and complete task/plan state only from successful execution evidence (ADR-046); and atomic task cancellation plus strict human-review continuation with `task.cancel`/`task.run` policy, migration `0009`, no permission grant and no cancellation when successful execution evidence exists (ADR-047); and a tested external audit-anchor interface with strict prefix/hash binding and fail-closed verification, with no real external backend configured (ADR-048), plus an optional S3 Object Lock adapter with explicit COMPLIANCE/GOVERNANCE mode and duration, exact-version/digest/retention verification, operator-triggered `eis anchor create`/`eis anchor verify` commands, mocked AWS-client tests and no live bucket (ADR-050); authenticated, content-free audit-event browsing with strict query validation and signed stable cursors; and fail-closed recovery for consumed approvals without execution evidence (ADR-049). The task, plan and proposal-step block atomically with chained events after the durable approval request. The fake-provider read→plan→approval→execute→complete path is covered locally, including a real OS process-kill/resume test for the read-only recovery path. Session project IDs resolve through the registry; POSIX reads use descriptor walks with `O_NOFOLLOW`; Windows uses link/reparse checks plus opened-handle identity comparison with a documented residual swap window. **M1 acceptance criteria are verified** (see [M1_ACCEPTANCE_MATRIX.md](M1_ACCEPTANCE_MATRIX.md)); M1 is not declared fully complete while operator-owned real anchor retention and M0.2 branch protection remain unverified. A loopback-only `eis serve` exposes public health/meta and bearer-authenticated session/task endpoints, and a hosted Ubuntu `serve-smoke` job starts the real process and verifies public `/health`, bearer-authenticated access, non-loopback rejection and child cleanup without credentials. `eis api-token` creates or rotates the local token; `eis ask --fake` provides a deterministic local smoke response. Authenticated API supports session/task operations, pending approval list/detail, digest-bound approval/rejection and execute routes, and audit-chain verification; `POST /approvals/{id}/execute` retry recovers from durable `execution_runs` evidence without repeating a consumed write and still requires the exact digest; approval routes resolve project roots from the registry and recheck policy/content hashes through the existing execution gateway. Authenticated `GET /api/v1/audit/events` provides bounded, signed-cursor paging of content-free event metadata with integrity status; short-lived browser tokens and SSE are later M10 interface work; delegation is M5. Cancellation and `human_review` continuation are implemented (ADR-047); `approval_required` uses digest-bound rejection/execute recovery. Recovery covers interrupted read-only plan steps, strict human review, successful consumed-write reconciliation, and fail-closed `execution_unverified` for consumed approvals without success evidence; broader recovery beyond the M1 acceptance path is later hardening. External anchoring has a tested interface plus an optional S3 Object Lock adapter, but no real bucket is configured and its mocked tests are not independent-retention evidence (ADR-048/ADR-050); real retention remains an operator requirement. a dedicated Ubuntu job now exercises the real Linux T2 backend against the digest-pinned image and checked-in seccomp profile, proving the runner protections for that image/profile at CI time (ADR-044). Broader M6 hardening and deployment-specific T2 evidence remain outside the M1 acceptance criteria. Hosted CI is green (13/13 jobs as of the 2026-11-27 `serve-smoke` run; see the handoff for the latest run); branch protection still needs GitHub admin. See ADR-038 through ADR-050 in [EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md).

**Objective.** A working, policy-governed single-agent loop with persistence, evidence and audit.

**Depends on.** M0.2.

**Tasks.**
- Domain entities: project, session, task, step, tool call, artifact, policy decision, approval, audit event.
- SQLite schema v1, Alembic baseline, repositories, ULID/timestamp utilities.
- Capability model and policy engine with versioned rule files.
- Execution gateway: T0 and T1, command profiles, path guard, output caps, timeouts.
- Approval gate with digest binding, TTL and single use.
- Redaction engine and secret detection (pattern rules + Gitleaks optional).
- Audit chain with append-only triggers and verification command.
- Session/task runtime with plan/act/observe loop and hard limits.
- Provider-neutral gateway with `fake` and OpenCode/OpenAI/Gemini/Anthropic/xAI adapters; optional Ollama; consent and audit checks.
- API skeleton (`/health`, `/sessions`, `/tasks`, `/approvals`, `/audit`) and CLI skeleton.
- Structured logging with correlation IDs.

**Deliverables.** Runnable `eis serve`, `eis ask` (fake provider), policy files, schema v1, tests.

**Tests.** Policy matrix; path escape; approval binding/replay/expiry; audit chain; limit enforcement; crash/resume with fake provider; redaction corpus.

**Security.** SEC-01, SEC-02, SEC-03 (partial), SEC-06, SEC-07, SEC-09, SEC-10, SEC-11, SEC-13, SEC-17. No tool call without a decision row.

**Acceptance.** A scripted fake-provider task plans, calls a read-only tool, requests approval for a write, is approved, executes, records evidence and completes. Kill the process mid-task; resume completes without duplicate side effects.

---

## M2 — Project Registry

**Objective.** Safe discovery and evidence-based profiling of local repositories.

**Depends on.** M1.

**M1 predecessor.** Migration `0005_project_roots` already provides explicit root registration, canonical path/identity persistence, overlap/reserved/link validation and content-free audit events. M2 extends that minimal registry with labels, exclusions, nested projects, scanning and profiles through a new migration; it does not replace registrations implicitly.

**First slice implemented (2026-11-27).** `eis.core.repo_walker` and `eis project scan` provide a bounded, metadata-only walk of an explicitly registered root. The walker resolves only a project ID through the registry, verifies root identity before and after, skips symlinks/junctions, applies default plus per-invocation exclusions, and reports deterministic file-count, depth, byte and per-directory limits with an explicit incomplete reason. It returns relative paths/sizes/counts and case-collision groups only; collisions cover admitted file and directory paths, and it never reads or returns source contents. No migration was added because limits/exclusions are per invocation. **Second slice implemented (2026-11-27).** `eis.core.git_metadata` and `eis project git <project_id>` provide bounded, read-only repository metadata for a registered root: repository/linked-worktree/bare classification, validated branch, current commit, detached state and aggregate working-tree counts. It uses fixed no-shell Git argv, a scrubbed environment, an overall timeout, per-command output caps, strict scalar decoding and root re-verification; it never returns commit messages, remotes, filenames, absolute paths or stderr. **Third slice implemented (2026-11-27).** `eis.core.repo_detector` and `eis project detect <project_id>` turn admitted walker paths into bounded, deterministic language/framework/build-system detections with relative evidence paths, rule IDs, confidence and explicit truncation. Detection is filename/extension-only: it does not read contents, parse manifests, infer from directory names or Git metadata, or choose a winner among mixed/conflicting signals. **Fourth slice implemented (2026-11-27).** `eis.core.repo_manifests` and `eis project manifests <project_id>` parse only the narrow allowlist `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock` and `go.mod` after walker admission, through `safe_access.read_file` under per-file/total/count/time/dependency caps. Standard JSON/TOML parsers and strict line subsets reject duplicates, deep nesting, invalid UTF-8, unsupported versions and invalid dependencies with content-free codes; results carry relative provenance, content hashes, safe fields and validated dependency entries only. **Fifth slice implemented (2026-11-27).** Migration `0011_project_scan_history` persists validated per-project labels/exclusions and append-only scan snapshots with provenance (scan ID, timestamps, walker/detector/parser versions, configuration/summary hashes, truncation state). `eis project scan` records a snapshot; `eis project labels|exclusions|scans` manage/list them without printing values or roots. Settings/root changes mark current snapshots stale without deleting history; writes are transactional with audit events. **Sixth slice implemented (2026-11-27).** Migration `0012_project_profiles` persists immutable profiles derived solely from stored snapshot summaries, bound to snapshot/root/config hashes and component versions with a deterministic profile hash. `eis project profile derive|show|list` manage them summary-first (evidence only with `--evidence`); truncated sources yield partial/low-confidence profiles, and snapshot supersession/settings/root changes mark profiles stale without deleting history. **Seventh slice implemented (2026-11-27).** Migration `0013_project_retention` adds permanent tombstones and conditional delete triggers. `eis project retention preview|purge` is explicit and opt-in (project + age cutoff + `--confirm-purge`): preview is read-only counts/age ranges, purge tombstones and deletes only unreferenced superseded/stale snapshots/profiles in one audit transaction, preserving current records, settings, roots and audit history. Purged bodies are unrecoverable from the DB; backup before purge. **Eighth slice implemented (2026-11-27).** Safe incremental rescan (`eis project scan --incremental`, ADR-058): a fresh bounded walk always runs (no timestamps trusted), detection is recomputed, and allowlisted manifests are read+hashed through `safe_access` with baseline parses reused only on exact hash/config/version/root match — any uncertainty falls back to the exact full scan. Snapshots bind baseline scan ID/summary hash in the summary `incremental` block; lifecycle/audit/retention protections are unchanged and no migration was added. **Ninth slice implemented (2026-11-27).** Bounded M2 project API (ADR-059): five bearer-authenticated read routes (project summary, scan page/current, profile page/current) plus explicit `POST /api/v1/projects/{id}/scans` reusing the full/incremental scan services. Strict schemas, signed project-bound cursors, counts/hashes only by default (evidence paths only with explicit `include_evidence=true`), no absolute roots/dependency values/settings values, no implicit scans on reads, audit failure fails closed. No migration. **Tenth slice implemented (2026-11-27).** Hosted NFR-01 benchmark (ADR-060): `scripts/benchmark_nfr01.py` deterministically builds a synthetic 50,000-file fixture (creation excluded/reported), times the real cold walker+detector+manifest+snapshot+profile path against the unchanged ≤60 s threshold, verifies exact counts/no-truncation/deterministic hashes, and writes a paths-free JSON result. `.github/workflows/nfr01.yml` runs it nightly + on manual dispatch only (least privilege, 20-min timeout, non-cancelling concurrency, SHA-pinned actions, no secrets, result-only artifact, fixture never uploaded); PR CI is unchanged and timing-free. **All M2 roadmap slices now have implementation evidence; the completion declaration and retrospective remain an owner decision.**

**Tasks.** Root configuration and validation; exclusion engine; Git adapter (read-only); directory walker; language/framework/build detection; manifest and lockfile parsers; snapshot model; incremental rescan; project CLI/API; root symlink/junction protections.

**Deliverables.** `eis project register/list/remove/scan/git/detect/manifests/labels/exclusions/scans`, `eis project profile derive/show/list`, `eis project retention preview/purge`, profiles with provenance, snapshot history.

**Tests.** Fixture monorepo; symlink escape; case collision; 50k-file performance; profile accuracy on 10 synthetic projects; exclusion effectiveness. First slice: [`tests/test_repo_walker.py`](../tests/test_repo_walker.py) covers registered-root resolution, exclusions, symlink escape, missing/replaced roots, file/depth/byte limits, deterministic output, file/directory case collisions, CLI summary safety and a gated 50k benchmark. Detector slice: [`tests/test_repo_detector.py`](../tests/test_repo_detector.py) covers single/mixed languages, framework/build manifests, conflicts, monorepo evidence, exclusions, unknown extensions, case collisions, caps/truncation, root replacement, no content reads and CLI privacy. Manifest slice: [`tests/test_repo_manifests.py`](../tests/test_repo_manifests.py) covers every supported format, malformed/duplicate/deep/invalid-UTF-8/oversized/unsupported inputs, sentinel absence, exclusions/symlinks/collisions, root replacement, walker truncation, allowlist-only reads and no subprocess/network use. Persistence slice: [`tests/test_project_scans.py`](../tests/test_project_scans.py) covers migration upgrade/constraints, settings validation/audit atomicity, snapshot provenance/hash/ordering/truncation/restart, stale semantics on configuration/root changes, broken-chain rollback and CLI privacy. Profile slice: [`tests/test_project_profiles.py`](../tests/test_project_profiles.py) covers deterministic derivation/idempotency/provenance, partial-truncated confidence, conflicts, stale propagation, append-only/one-current constraints, audit rollback, migration upgrade and CLI evidence privacy. Retention slice: [`tests/test_project_retention.py`](../tests/test_project_retention.py) covers preview/no-change, cutoff boundaries, current/reference protection, tombstone purge atomicity, direct-delete rejection, root-removal history, migration upgrade and CLI confirmation/privacy. Incremental slice: [`tests/test_project_incremental_scans.py`](../tests/test_project_incremental_scans.py) covers summary equality with full rescans (unchanged/add/remove/rename/same-size modify/case-collision/exclusion-config change/root replacement), baseline/version/truncation fallbacks, excluded/out-of-root read proof, audit rollback, restart persistence, profile stale propagation and a gated benchmark (local small-change reused=40; no speedup claimed). Project API slice: [`tests/test_project_api.py`](../tests/test_project_api.py) covers bearer auth on every route, strict OpenAPI contract, malformed IDs/limits/cursors, signed pagination + stale/cross-project/cross-kind cursor rejection, safe current/historical summaries, explicit full/incremental/fallback scans, partial/stale reporting, root removal/replacement, broken-chain fail-closed atomicity, project-ID isolation and sentinel/root/dependency-value absence in responses. Benchmark slice: [`tests/test_nfr01_benchmark.py`](../tests/test_nfr01_benchmark.py) covers fixture determinism, result schema/failure reporting without timing assertions, and hosted-workflow invariants (nightly/manual triggers only, permissions, timeout, concurrency, no secrets, result-only artifact, no PR timing gate); the existing gated local walker benchmark remains intact and timing-free in PR CI.

**Security.** No reads outside roots; `.git` internals excluded except via Git adapter; credentials in remotes stripped; scan budget.

**Acceptance.** Profiles are derived from content, every field has evidence, and a removed file marks the profile stale rather than deleting history. Scan of the 50k fixture meets NFR-01.

---

## M3 — Memory and Knowledge

**Objective.** Incidents, provenance, confidence and cross-project retrieval.

**Depends on.** M2.

**Tasks.** Incident/root cause/solution schemas; normalization and signature versioning; FTS5 index and sync triggers; ECS scoring; retrieval pipeline with RRF and applicability filters; reuse assessment; PAM adapter (HTTP contract + null adapter); Obsidian projection with drift detection; knowledge CLI/API.

**Deliverables.** `eis knowledge incident add|show|list|verify`, `eis knowledge search`, reuse assessment, PAM adapter, Obsidian export.

**Tests.** Signature normalization fixtures; retrieval Recall@5 on synthetic set; ECS invariants; verified-without-run rejection; PAM timeout/circuit breaker; Obsidian scope/drift; deletion completeness.

**Security.** Untrusted content enveloped; no secrets in FTS; C2 not sent to cloud without consent; PAM read-only.

**Acceptance.** Given a target failure and a synthetic source incident, EIS returns the source incident in the top 3, states three concrete differences, and labels the reused fix as a hypothesis requiring verification.

**First slice implemented (2026-11-27).** Migration `0014_incident_knowledge` + `eis.core.incidents`/`eis.storage.incidents`: classified, bounded incident records (registered project ID only, never root paths) with deterministic `incident-norm-v1` normalization (Unicode NFC, line endings, whitespace) and `incident-sig-v1` signatures over signal fields only, versioned so historical rows coexist. Capture always starts `hypothesised`; `verified` requires an appended verification row (`manual_review`, or `test_run`/`execution` with an evidence hash) recorded atomically with content-free audit events. CLI `eis knowledge incident add|show|list|verify` is summary-first (text only with explicit `show --text`). No FTS/ECS/PAM/Obsidian/retrieval yet. **Second slice implemented (2026-11-27).** Local-only FTS5 index (ADR-062, migration `0015_incident_fts`): external-content table over the five normalized text fields with transactional rebuild backfill and sync triggers, fail-closed when FTS5 is unavailable. `eis knowledge search` uses a bounded safe grammar (literal terms only, operators/quotes rejected), parameterized SQL, a 5-second deadline, signed-scope project filtering, deterministic ordering, and metadata-only output (no text, no query persistence, no search audit events). **Third slice implemented (2026-11-27).** Deterministic ECS (ADR-063, migration `0016_incident_scores`): pure `ecs-v1` computation (0.45V+0.25E+0.20A+0.10R) mapped conservatively to persisted facts only (run-hash V=1.0, manual 0.9, observed 0.5, hypothesised 0.2, superseded 0.0; E=user-statement 0.6 until artifact/tool evidence exists — hashes alone never imply it; A from explicit hashed target context, default unknown; R=exp(-age/365) with future clamp; stable half-even rounding). Verified-with-V<1.0 rejected. Scores persist append-only with component breakdown, facts/context hashes and atomic content-free audit events; identical recomputation is idempotent. CLI `eis knowledge incident score|scores`. **Fourth slice implemented (2026-11-27).** Local lexical/structured retrieval (ADR-064): bounded FTS + exact signature/error-code + structured candidates fused with RRF k=60, deduplicated by incident ID, reranked 0.6*text+0.4*ECS (matched persisted score, else ephemeral compute — retrieval writes nothing), then hard applicability filtering against explicit/profile-derived target context with counted exclusions. CLI `eis knowledge retrieve` (top-k ≤50, pool ≤200, metadata-only output). No PAM/provider paths. **Fifth slice implemented (2026-11-27).** Evidence-based reuse assessment (ADR-065, migration `0017_reuse_assessments`): persisted, immutable assessments comparing source/target profiles across five evidence-backed dimensions (language, framework, framework major, build system, dependencies) with provenance-linked differences; fewer than three comparable dimensions → `insufficient_evidence`; missing/stale/partial profiles fail closed. The source solution stays an explicitly labelled hypothesis (hashed only, never executed or verified). CLI `eis knowledge incident assess|assessments`. **Sixth slice implemented (2026-11-27).** PAM adapter contract (ADR-066): typed `PamAdapter` interface (§7 HTTP contract only), `NullPAMAdapter` default leaving retrieval unchanged, and a bounded consent-gated `HttpPAMAdapter` (3 s timeout + one connect retry, 256 KiB cap, strict schema validation with snippets discarded, 5-failure/60 s circuit breaker, api_version negotiation). `eis knowledge retrieve --pam` opts in explicitly; remote candidates are untrusted, scope-rechecked, deduped into RRF or listed `pam_semantic_only`, and any failure falls back to local results with a safe notice. `eis knowledge pam status` reveals only configured/consent state. No migration. **Seventh slice implemented (2026-11-27).** One-way Obsidian projection (ADR-067, migration `0018_obsidian_projections`): explicit vault confinement to `<vault>/EIS/` (link/traversal/root-swap rejection on Windows/POSIX), deterministic metadata-only incident/assessment notes with generated frontmatter, preview + explicit export, drift refusal without per-file `--confirm`, archive-instead-of-delete, atomic writes, and persisted projection metadata with content-free audit events. SQLite stays authoritative. **All M3 slices are now implemented; the completion declaration and retrospective remain an owner decision.**

---

## M4 — Skill Infrastructure

**Objective.** Install, validate, version and execute skills safely.

**Depends on.** M1, M3 (for evaluation context).

**Tasks.** Package format; `SKILL.md` parser (Agent Skills compatible); manifest/permissions schemas; quarantine extraction; validation stages V1-V9; trust classes; registry storage and version pointers; skill grants; execution recording; built-in skills v1 (declarative); CLI/API.

**Deliverables.** `eis skill validate|quarantine|status` (foundation), `eis skill install/list/activate/revoke`, 5 built-in skills, validation reports.

**Tests.** Malicious archive corpus; wildcard/reserved capability rejection; no execution at install; T2 evaluation; grant intersection; revocation; Agent Skills compatibility fixture.

**Security.** SEC-08; executable skills require T2 + A5; dependency changes require approval.

**Acceptance.** A package with path traversal is quarantined; a skill requesting `project.write` cannot write; revocation takes effect on the next request; a standard Agent Skills package loads with EIS metadata.

**First slice implemented (2026-11-27).** Non-executing package foundation (ADR-068, migration `0019_skill_packages`): strict Agent Skills `SKILL.md` subset parser, strict EIS manifest/capability schemas (allowlist only; `project.write` and other reserved/wildcard capabilities rejected), hostile-archive inspection (traversal/drive/UNC/backslash-raw names via `orig_filename`, symlink/special/encrypted entries, duplicates/case collisions, count/size/ratio bombs), quarantine-confined extraction, V1–V9 validation stages with deterministic report hashes, trust classes (all `quarantined-*`), and append-only registry provenance with atomic content-free audit events. CLI `eis skill validate|quarantine|status` only — no activate/execute/install/network paths. **Second slice implemented (2026-11-27).** Declarative activation pointers (ADR-069, migration `0020_skill_activation`): one audited active-version pointer per skill name over validated `quarantined-declarative` packages only (executable/invalid denied; resolved by package ID/hash, never paths), atomic version switching, idempotent re-activation, and immediate deactivate/revoke effective on next lookup with history preserved. CLI `eis skill activate|deactivate|revoke|pointers`. No grants, execution or T2 yet. **Third slice implemented (2026-11-27).** Least-privilege capability grants (ADR-070, migration `0021_skill_grants`): version-hash-bound, expiring, append-only grants for explicit principals, computed as requested ∩ approved ∩ policy-ceiling through the recorded `PolicyService` gate (`skill.grant_capability`, default-deny); self-granting is structurally impossible. `effective_capabilities` re-resolves pointer/package/grant/expiry/ceiling on every check, so revocation and version switches take effect immediately. CLI `eis skill grant|grants|revoke-grant|effective`. No execution/T2/built-ins/API yet. **Fourth slice implemented (2026-12-16).** T2 evaluation evidence for executable-trust packages (ADR-071, migration `0022_skill_evaluations`): explicit `eis skill evaluate|evaluation-status`, registry ID/hash resolution only, fixed digest-pinned Linux-container backend + fixed trusted `/bin/sh` harness with filtered env/read-only disposable workspace/bounded limits, append-only idempotent evaluation records bound to package/harness/image-digest/seccomp-profile hashes (safe status, reason, bounded metadata and output hashes only), atomic audit, fail-closed without T2, and hosted real-backend verification in the `t2-linux` job. Passing evaluation is evidence only; executable activation/granting stay denied. **Fifth slice implemented (2026-12-16).** Built-in declarative skills and durable invocation recording (ADR-072, migration `0023_skill_invocations`): five versioned instructions-only built-ins from the catalog (`root-cause-analysis`, `architecture-review`, `security-audit`, `test-strategy-generation`, `production-readiness-assessment`) shipped as trusted two-file package resources, deterministically packed, validated through the shared package rules and pinned by SHA-256 (`eis skill builtins`); explicit `eis task submit --skill <name>`/runtime selection adds bounded, redacted guidance only to the in-memory task model request through the existing gateway/consent/policy/tool/approval boundaries (no capabilities, no activation/grants/T2 changes, no API surface). Append-only `skill_invocations` start/terminal event rows are audit-atomic with task creation/transitions/cancel/approval-block, record only IDs, skill/package/effective-capability/input/output hashes, byte counts, timestamps, terminal status and safe reason codes, fail closed on tamper/broken chain/audit failure, mark explicit interrupted recovery without re-sending model requests, and never auto-retry or duplicate side effects (`eis skill invocations`). **Sixth slice implemented (2026-12-16).** Digest-bound A5 approval gate for executable-trust skill activation (ADR-073, migration `0024_skill_approval_gate`): `eis skill request-activation` requires a current passed T2 evaluation/profile and explicit operator capability approvals, computing requested/effective capabilities with ADR-070 helpers and binding the A5 approval to package ID/hash, skill/version, capabilities, grant-state hash, evaluation entrypoint/harness/validator/image/seccomp/sandbox bindings, policy decision/version/hash, requester agent principal, safe summary and 1–600s expiry; approval/decision reuses the shared approvals table (`approval show|grant|reject`, existing API decision route) with A5 verification, lazy audited expiry/revocation/invalidation on any bound-context change, and no self-approval. `eis skill activate-approved` rechecks the exact digest/context/principal and atomically consumes the approval and updates the global version pointer with content-free audit events, while preserving A3 approvals, declarative activation, T2 evidence, grants and all history; executable invocation/grants remain denied and no package code runs. Scope analysis: `skill.install` policy resource `skill:<name>@<version>` and the activation pointer are global (no project dimension), and capability authority remains separately principal-bound and disabled for executable packages, so no per-project pointer model was invented; project-scoped activation would require a future policy/pointer model. **Seventh slice implemented (2026-12-17).** Explicit bounded executable-trust skill invocation runtime (ADR-074, migration `0025_skill_execution_runtime`): `eis skill invoke <id-or-hash> --principal <principal> [--project <id>] [--policy <file>]` resolves only registry ID/hash plus current active pointer and requires current passed T2 evaluation, matching consumed A5 activation approval, unexpired version-bound effective grants (executable grants allowed only for A5-active packages and capped by the A5 envelope), intact audit chain and fresh recorded `PolicyService` allows (`user` or explicit principal `skill.invoke`; optional project context also requires `project.read` grant plus exact `project:<id>` policy allow and registered available root). Fixed trusted harness/pinned env profile with full explicit protection checks, read-only filtered disposable project copy merged with package/harness (`.git/.eis/.env/keys/secrets/databases/links excluded`, collisions denied), bounded timeout/output/CPU/memory/PID limits and filtered env execute once; raw output/generated files are never persisted or printed. Append-only `skill_execution_events` start/terminal rows are audit-atomic, content-free (safe status/reason, hashes, byte counts, timing, bindings), reconcile orphans/exceptions to `execution_unverified` without automatic retry or duplicate execution, and CLI `eis skill executions` is hash-only. A5/global-pointer scope is preserved with project access represented only by existing policy resource scope; no mutation/invocation API route, background execution, provider call, package installation, tool dispatch or host write path is added. **Eighth slice implemented (2026-12-17).** Bounded read-only skill API: bearer-authenticated `GET /api/v1/skills/builtins|packages|packages/{id}|pointers|evaluations|invocations|executions` returns only IDs, hashes, versions, statuses, timestamps, counts and content-free reason codes with strict query validation, 1-100 page bounds, HMAC-signed cursors bound to resource kind and scope, and safe 404/409/422 codes. GET never mutates/reconciles state, appends audit events, invokes/evaluates skills or calls providers, and no grant/A5 detail, package text, path, prompt, raw output or audit payload is exposed; executable mutation/invocation remains CLI-only and declarative pointer mutation is added in the next slice. **Ninth slice implemented (2026-12-18).** Bearer-authenticated declarative pointer lifecycle API (ADR-075): `POST /api/v1/skills/activate` (registry ID/hash) and `POST /api/v1/skills/{name}/deactivate|revoke` use strict bodies, recorded user `skill.install`/`skill.revoke` policy on `skill:<name>@<version>`, and call the same CLI lifecycle services/transitions with actor `user`, preserving idempotence, version switching, history and broken-chain/audit rollback. Responses are safe pointer metadata only; executable activation, grants, evaluation, invocation and upload remain CLI-only. **Tenth slice implemented (2026-12-18).** Narrow bearer-authenticated user grant/revoke API (ADR-076): `POST /api/v1/skills/grant` and `POST /api/v1/skills/revoke-grant[/{grant_id}]` call the same grant/revoke services as the CLI for principal `user`, with a fresh recorded `skill.grant_capability` allow, exact active package/version binding, requested ∩ approved ∩ policy ceiling intersection, A5 envelope capping for executable packages and safe grant-metadata-only responses; grant listing/details and effective checks stay CLI-only, with no executable activation/A5/evaluation/invocation/upload route. **M4 software acceptance passed (2026-12-18).** An audit against this roadmap and the skill-system acceptance criteria traced every required criterion to implementation and executable evidence in [M4_ACCEPTANCE_MATRIX.md](M4_ACCEPTANCE_MATRIX.md): malicious packages are quarantined safely, reserved capabilities cannot be granted, effective permissions are the request ∩ approval ∩ policy intersection, installation never executes package code, executable skills require real T2 protection plus digest-bound A5 approval, and revocation takes effect on the next authorization check, with lifecycle transitions, invocation/execution records, audit rollback, crash recovery, privacy and five built-ins verified. Optional future extensions (grant listing/detail/effective over HTTP, a dedicated A5 request/activation API, evaluation/invocation/upload routes, project-scoped activation) are documented separately and are not M4 requirements; skill evolution and outcome metrics remain under M8.

---

## M5 — Specialist Agents

**Objective.** Role-scoped delegation with typed outputs and evidence aggregation.

**Depends on.** M1, M3.

**Tasks.** Role registry and ceilings; delegation protocol; specialist prompts/policies; output envelope validation; conflict resolution; evidence aggregation; Debugging, Security, Testing, Architecture, Release and Knowledge roles; delegation persistence and UI timeline.

**Deliverables.** `eis ask --role debugging` and automatic delegation; six role configs; typed outputs.

**Tests.** Ceiling escape attempts; delegation depth; fact-without-evidence rejection; dissent recorded; budget enforcement; role-specific golden cases.

**Security.** Specialists share the gateway; no capability expansion; prompt injection corpus per role.

**Acceptance.** A debugging task delegates, returns ranked hypotheses with discriminating checks, and the primary synthesises without hiding disagreements.

**First slice implemented (2026-12-21).** Specialist role foundation (ADR-077): `eis.core.specialists` defines six immutable versioned role configurations (Debugging, Security, Testing, Architecture, Release, Knowledge) with bounded advisory guidance, explicit least-privilege capability ceilings and hard delegation limits; strict typed delegation request/result contracts reject unknown roles, wildcard/reserved capabilities, role-override fields, depth beyond 1, child-task budget overruns, over-budget usage, evidence-free facts and unlabeled hypotheses, and treat all specialist output as untrusted bounded data. `eis role list|show|validate` inspect roles, and `eis ask --role <role>` runs under the role agent principal through the existing gateway, consent, policy and approval boundary with guidance that grants no authority. No specialist execution, delegation persistence or automatic orchestration was added in that slice. **Second slice implemented (2026-12-21).** Durable delegation records and bounded specialist execution (ADR-078): explicit `eis delegation run <parent_task_id> --role <role> --objective <text>` creates one depth-1 delegation after re-resolving effective permissions (role ceiling ∩ caller ∩ policy), validating constraints against role limits and recording a `task.run` policy allow for the role principal; the specialist runs through the existing `ModelGateway`/consent/redaction path with a token budget and deadline, and its strict typed result (evidence-bearing facts, labeled hypotheses, preserved dissent, budget-checked usage) is validated before an append-only terminal record is written. Migration `0026_specialist_delegations` stores content-free start/terminal events bound to the parent task, role/version, capability hash, budgets, policy and result hashes with atomic audit; interrupted runs are marked `delegation_unverified` only by explicit `eis delegation recover` and are never resent. `eis delegation status|list` inspect metadata only. Automatic delegation, primary synthesis, evidence aggregation, conflict resolution and UI timelines remained future at that point. **Third slice implemented (2026-12-22).** Primary synthesis of validated specialist results (ADR-079): migration `0027_primary_synthesis` persists privately the canonical validated result JSON in the same transaction as the terminal delegation event (append-only, hash-bound; missing results are unavailable after restart and are never re-requested) and adds append-only `synthesis_events`. `eis synthesis run <parent_task_id>` revalidates and associates every result with its parent task, delegation, role and hash; aggregates evidence by validated reference with source-role provenance and deterministic deduplication; merges identical claims/hypotheses; ranks hypotheses with confidence, uncertainty and discriminating checks; and preserves shared-evidence conflicts and explicit dissent as unresolved records without promoting hypotheses to facts. A recorded `task.run` policy allow is required; an optional bounded model overview uses the existing gateway/consent/redaction path with explicit token and time budgets. `eis synthesis status|list|recover` inspect metadata only, terminal audit failures leave recoverable starts, and `synthesis_unverified` requires explicit recovery. Automatic delegation, task-state integration and UI timelines remained future at that point. **Fourth slice implemented (2026-12-22).** Opt-in specialist review in the task lifecycle (ADR-080): `eis ask --delegate` runs deterministic goal-based role selection (debugging first), then reuses the delegation and synthesis services at the plan's human-review boundary while the task is running. Role limits stay the hard budgets, depth and child-task limits remain enforced, and policy/consent/effective capabilities are rechecked before each specialist call. Existing delegation records are never reissued (a running orphan requires explicit recovery; synthesis is idempotent), so cancellation, restart and audit failure cannot duplicate provider calls. A real `LocalEvidenceResolver` verifies evidence references against authorized local rows (same session/project, parent task, or global registry), and unknown references cannot support facts. Ranked hypotheses, discriminating checks, conflicts and dissent are carried into the plan outcome, while default CLI output and audit payloads contain only safe metadata. Broader role selection, task-state synthesis linking, conflict presentation and UI timelines remained future at that point. **Fifth slice implemented (2026-12-22).** Six-role deterministic selection and durable task links (ADR-081): goal-only whole-word signals select from all six roles in fixed precedence with a documented three-role cap, and one total review budget (3 roles, 180k tokens, 900 s, 3 child tasks) is enforced alongside per-role limits. Migration `0028_task_specialist_links` adds append-only task links to delegation/synthesis IDs, accepted only when the record belongs to that task and written atomically with content-free audit; links are idempotently backfilled after restart without provider calls. Partial role failure, skipped roles and cancellation are explicit in the outcome while completed work is preserved and synthesized, and `eis task status` shows summary-only link metadata. Conflict presentation and UI timelines remained future at that point. **Sixth slice implemented (2026-12-22).** Review timeline and conflict presentation (ADR-082): append-only `specialist_review_records` persist each review's per-role completed/failed/skipped decisions with atomic content-free audit, and `eis.core.timeline` projects a bounded read-only timeline from existing review, link, delegation and synthesis records in stable chronological order. Entries present ranked hypotheses with discriminating checks, confidence and uncertainty, plus conflicts and dissent marked `unresolved`, and distinguish completed, failed, cancelled, unverified, interrupted and missing-result work. Evidence references appear only when authorized for the task's session/project; unauthorized references are dropped and counted. The authenticated API adds strict, signed-cursor pagination and the CLI adds `eis task timeline`; reads never delegate, synthesize, recover, call a provider or append audit events. A minimal UI view is not possible because this repository has no frontend; dashboard work remains M10. **M5 software acceptance passed (2026-12-22).** An audit against this roadmap and the specialist-agent acceptance criteria traced every required criterion to implementation and executable evidence in [M5_ACCEPTANCE_MATRIX.md](M5_ACCEPTANCE_MATRIX.md): the debugging acceptance flow, all six roles with deterministic selection, permission ceilings, depth and budget enforcement, safe failure for unauthorized evidence/injection/policy/consent/malformed output, cancellation/restart/partial-failure/audit-rollback recovery without duplicate provider calls, and timeline ordering/pagination/isolation/privacy/read-only behavior. Dashboard and UI timeline work is M10. Milestone completion remains an owner decision.

---

## M6 — Security and Execution Hardening

**Objective.** Harden isolation, approvals, network, backup and recovery.

**Depends on.** M1-M5 (incremental); independent of M7.

**Tasks.** T2 container backend (Docker/Podman); T1 hardening (process groups, env scrub, limits); network egress controller and ledger; destructive operation flow with backups; approval UX (CLI/API); backup/restore tooling; integrity monitor; incident response runbook; Windows limitation warnings.

**Deliverables.** T2 profiles, restore command, egress ledger, security runbook.

**Tests.** Sandbox limit suite; escape corpus; egress denial; DNS rebinding; restore drill; audit tamper detection; backup integrity; T2 non-root/no-network validation.

**Security.** SEC-04, SEC-05, SEC-14; fail closed when T2 unavailable.

**Acceptance.** A T2 run cannot reach the network or write outside its mount; a simulated compromise is contained; restore reproduces the database and artifact hashes; the integrity monitor blocks approvals after tampering.

**First slice implemented (2026-12-22).** Integrity monitor and security baseline (ADR-083): `eis.core.integrity` performs bounded read-only checks of the audit chain (hashes, sequence continuity, genesis), required cross-record references, optional SQLite integrity/foreign-key constraints and optional external anchor receipts through an explicitly configured backend (honestly reporting `not_configured`/`unavailable`). `require_integrity` gates the CLI and API approval decision/execute paths before side effects with the safe `integrity_check_failed` code, and `eis integrity check [--deep] [--anchor]` is the explicit local check with nonzero exit only on failure. No automatic repair, truncation or rewrite exists. The existing-controls inventory and remaining gaps were recorded in [M6_SECURITY_BASELINE.md](M6_SECURITY_BASELINE.md). **Second slice implemented (2026-12-22).** Verified SQLite backup and staged restore (ADR-084): `eis backup create` snapshots the database with SQLite's online backup API (committed WAL included) plus only the EIS-managed artifacts registered by storage contracts, and writes a versioned SHA-256 manifest (sizes, timestamps, migration head, audit head/count). Acceptance and `eis backup verify` require matching hashes, SQLite integrity, empty foreign-key violations and a read-only verified audit chain. `eis backup restore` requires `--confirm`, refuses existing destinations, the live data directory and destinations inside the backup, copies into private staging, re-verifies and finalizes atomically; failures clean only their own staging and never repair a chain. Backups are documented as private local data and exclude the config directory, credentials and arbitrary roots. The monthly restore drill remains an M6 acceptance item. **Third slice implemented (2026-12-22).** Centralized egress authorization and content-free ledger (ADR-085): provider and PAM HTTP traffic now pass one shared authorizer requiring an explicit scheme/host/port destination, data-class consent (C3 always denied, C2 consent required), a recorded `egress.connect` policy allow on the host resource (default deny), HTTPS for non-loopback destinations and validated resolved addresses (private/loopback resolution rejected for public names). Connections are pinned to an authorized resolved address with the original Host header and TLS SNI, redirects are not followed, and response sizes are bounded. Authorization and denials are written to append-only, audit-linked `egress_ledger_events` (migration `0030`) before any connection, with outcomes afterwards; only safe metadata is recorded. `eis egress status|ledger` inspect the posture and bounded ledger. T2 containers remain network-disabled. **Fourth slice implemented (2026-12-22).** Hardened T1 process execution (ADR-086): POSIX uses the dedicated process group with bounded SIGTERM/SIGKILL escalation; Windows uses a kill-on-close Job Object when available (with a documented fallback and residual race), so children do not silently outlive a completed or cancelled operation where the platform supports enforcement. Cleanup failures are reported as safe `process_cleanup_failed` codes with accurate status, while fixed argv/no shell/env scrubbing/output caps/policy and approval binding are unchanged. T2 requirements still fail closed with no T1 fallback, and `eis doctor` plus execution output expose the Windows T1 limitation. **Fifth slice implemented (2026-12-22).** Consistent private-by-default approval review (ADR-087): one summary covers A3/A4/A5 action, risk class, status/expiry, recorded policy reference, confirmation requirement, reversibility, backup status, material completeness and digest; `approval show` prints only that summary while `approval review` is the explicit local action for the exact target and a bounded, truncation-marked diff; grants validate material, expiry and recorded policy binding before digest comparison or confirmation, with risk-aware prompts. The authenticated API summary/detail adds only safe review fields. **Sixth slice implemented (2026-12-22).** Incident-response runbook and isolated restore drills (ADR-088): `docs/INCIDENT_RESPONSE_RUNBOOK.md` documents detection, containment, evidence preservation, recovery and verification for audit tampering, compromised credentials, suspicious egress, failed sandbox isolation, corrupted databases and interrupted execution, plus platform limitations and operator responsibilities. `eis backup drill <backup>` restores a selected backup into an isolated temporary destination, re-verifies manifest/artifact hashes, SQLite integrity, foreign keys and audit-chain continuity, bounds input size and time, always cleans up (reporting `cleanup_failed`), never touches the live database and never repairs evidence; optional private drill reports persist across restart. **M6 software acceptance passed (2026-12-22).** An audit against this roadmap and the security acceptance criteria traced every required criterion to implementation and executable evidence in [M6_ACCEPTANCE_MATRIX.md](M6_ACCEPTANCE_MATRIX.md): T2 isolation (hosted), T1 process-tree hardening, network egress authorization and ledger, approval security, verified backup/restore plus isolated drills, and the incident-response runbook. One documented defect was found and fixed during the audit (the runbook referenced a non-existent `eis audit events` command) and bracketed IPv6 policy host resources were corrected. Operator requirements (real S3 Object Lock retention, GitHub branch protection, the recurring drill) remain unverified and are not software failures. macOS zero-step runner cancellations are recorded separately. Milestone completion remains an owner decision.

---

## M7 — Security and Verification Tools

**Objective.** Scanner and test-runner adapters with normalized evidence and reports.

**Depends on.** M2, M3, M6.

**Tasks.** Adapter interface and detection; Gitleaks, Semgrep, OSV-Scanner, Trivy adapters; ZAP optional; Python/Node/Flutter/Java/container runners; normalization and fingerprinting; deduplication; run ledger; coverage disclosure; security report; readiness report; accepted-risk workflow; export preview.

**Deliverables.** `eis verify`, `eis findings`, `eis report security|readiness`, run ledger, reports.

**Tests.** Seeded vulnerability fixture precision/recall; missing-tool → unavailable; unparsable output → error; dedup; report claim-evidence coverage; export redaction.

**Security.** Scanner binaries verified; T1/T2; no silent success; C2 export requires approval.

**Acceptance.** On a seeded fixture, the report finds the planted issues, states coverage and untested areas, and never claims a pass without a run record.

**First slice implemented (2026-12-23).** Gitleaks verification adapter and run ledger (ADR-089): typed adapter contracts, strict bounded Gitleaks normalization with trusted titles, stable secret-free fingerprints and deterministic deduplication, pre-normalization path rejection, operator-approved scanner digest with a private staged copy of the verified bytes as the only launched executable, fixed argv through the existing `ExecutionGateway` (registered projects, policy, integrity, T1 hardening, T2-for-untrusted), append-only run/outcome/finding ledger (migration `0031`) with atomic content-free audit, explicit unverified recovery that never reruns a scanner, and `eis verify|findings|run-status` CLI where `pass=true` requires completed untruncated coverage. **Second slice implemented (2026-12-23).** Semgrep adapter (ADR-090): migration `0032` widens the ledger scanner allowlist by rebuilding the append-only tables without editing `0031`; both the Semgrep binary and the approved local rules are pinned by SHA-256, privately staged and used from the staged copies; fixed offline argv disables telemetry, version checks, autofix and downloads; the ExecutionGateway still enforces registered projects, policy, integrity, timeouts, output bounds and T2-for-untrusted. Bounded Semgrep JSON is normalized into shared findings with unsafe paths rejected, messages/snippets/metadata discarded, trusted titles, stable fingerprints and deterministic deduplication; scanner errors fail the run, skipped files and truncation become coverage limitations, and nothing can report a pass for an incomplete scan. `eis verify --scanner semgrep` is available. **Third slice implemented (2026-12-23).** OSV-Scanner dependency verification (ADR-091): migration `0033` admits `osv-scanner` and persists validated package/ecosystem/advisory IDs without touching `0031`/`0032`; the operator pins both the binary and the local vulnerability database by SHA-256; the database tree digest establishes integrity while freshness is disclosed separately from its modification time; both resources are privately staged, re-verified and cleaned up (cleanup failures reported). Fixed offline argv (`--offline --local-db-path`) prevents remote queries, downloads, telemetry and dependency installation, while `ExecutionGateway` preserves policy, integrity, isolation, timeout and output controls. Strict normalization rejects unsafe paths, discards descriptions/URLs/metadata, uses trusted titles and stable fingerprints, deduplicates, and bounds size/counts; unsupported ecosystems are disclosed. Stale, unsupported, failed or truncated scans cannot produce `pass=true`. **Fourth slice implemented (2026-12-23).** Trivy filesystem vulnerability verification (ADR-092): migration `0034` admits `trivy` while preserving existing records; the operator pins the binary and the local vulnerability database (cache layout validated) by SHA-256; the database tree digest establishes integrity while freshness is disclosed separately; both resources are privately staged and re-verified. Fixed offline argv disables image/registry access, database updates, downloads and telemetry, while the execution gateway preserves policy, integrity, T2, timeout and output controls. Bounded JSON is normalized with validated targets, advisory IDs, packages, ecosystems and severities; free text is discarded; trusted titles, stable fingerprints and deduplication apply; unsupported ecosystems, non-vulnerability results and stale freshness are disclosed and cannot produce `pass=true`. **Fifth slice implemented (2026-12-23).** Bounded Python test verification (ADR-093): migration `0035` admits `pytest` and adds bounded `verification_test_results`; the operator-approved interpreter (`EIS_PYTEST_PYTHON`/`EIS_PYTEST_PYTHON_SHA256`) is digest-verified in place (a copied interpreter cannot find its stdlib), identity-checked before and after, and run through the ExecutionGateway with policy, integrity, T1/T2 routing and the fixed pytest profile (`-I`, addopts override, fresh EIS JUnit path, no caller arguments). Bounded JUnit XML without DTD/entity support yields counts and duration only; names, tracebacks and captured output are never persisted. Exit codes 0-5 are mapped, all-skipped/empty/missing/malformed/inconsistent evidence never passes, and terminal outcome plus test results plus content-free audit commit atomically with explicit unverified recovery that never reruns. `eis verify --scanner pytest` prints safe counts and requires `tests_passed` for a pass. **Sixth slice implemented (2026-12-23).** Bounded Node.js test verification (ADR-094): migration `0036` admits `node-test` while preserving records; the operator-approved Node executable (`EIS_NODE_PATH`/`EIS_NODE_SHA256`) runs only the built-in `node --test` JUnit profile with a fresh EIS report path through the ExecutionGateway (policy, integrity, T2-for-untrusted); bounded DTD-free JUnit parsing persists counts/duration/hash only; exit codes and empty/skipped-only/inconsistent evidence never pass; recovery never reruns. `eis verify --scanner node` added. **Seventh slice implemented (2026-12-23).** Bounded Java JUnit verification (ADR-095): migration `0037` admits `java-test`; the approved `java` executable and `junit-platform-console-standalone` launcher JAR are digest-verified (executable identity before/after, JAR privately staged) and run with a fixed offline console-launcher profile through the ExecutionGateway. JUnit report directories are aggregated from a fresh per-invocation directory with flat-layout, link and size/count limits, deterministic counts and a set hash; empty, malformed, entity-bearing, oversized, all-skipped or inconsistent evidence never passes; counts persist atomically with audit and explicit recovery. `eis verify --scanner java` added. No approved Java runtime was available locally, so real launcher flags are documented as unverified. **Eighth slice implemented (2026-12-24).** Bounded Flutter test verification (ADR-096): migration `0038` admits `flutter-test` while preserving history; `EIS_FLUTTER_PATH`/`EIS_FLUTTER_SHA256` pin the SDK executable with identity checks before/after, and the fixed `--suppress-analytics test --machine --no-pub .` profile requires T2 isolation with a disposable writable workspace (no downloads, installs or caller args). Strict bounded protocol 0.1.1/0.1.2 normalization enforces event order, unique test IDs, single completion, hidden/error semantics, terminal `done` and exit-code consistency; empty, skipped-only, malformed, truncated, oversized or inconsistent evidence never passes, and only counts/duration/stdout hash are stored atomically with content-free audit and explicit recovery. `eis verify --scanner flutter` added; local Flutter 3.47.7 confirmed the fixed offline argv and protocol semantics on disposable passing/mixed fixtures, while automated tests use fake-runner streams because T2 is unavailable on this Windows host. **Ninth slice implemented (2026-12-24).** Bounded offline container-build verification (ADR-097): migration `0039` admits `container-build`; an operator-approved engine executable, Dockerfile digest and digest-pinned base image drive a fixed `--pull=false --network=none --no-cache --progress=plain --iidfile <fresh EIS dir>` build profile through the ExecutionGateway. Only a canonical 64-character image ID from a fresh `--iidfile` is accepted; build logs, Dockerfile text and paths are discarded, and missing/malformed/oversized/truncated/timeout/cleanup-failed/changed-engine evidence never passes. `eis verify --scanner container` added; no container engine/daemon was available locally, so evidence is fake-runner-only. **Tenth slice implemented (2026-12-24).** Evidence-linked security/readiness reports, accepted-risk workflow and metadata-only export preview (ADR-098/099): `eis report security|readiness` derives canonical states (`not_assessed`, `in_progress`, `passed`, `failed`, `accepted_risk`) from the recorded ledger with assessed commit, coverage, limitations, untested areas and safe severity counts; migration `0040_accepted_risks` adds an append-only, policy-gated (`project.risk_accept`, default deny), expiring accepted-risk ledger with content-free audit (`eis risk-accept`, `eis risks`); `eis export --preview` emits redacted metadata with `export_performed=false` and `c2_consent_required=true`, while full export fails closed. External C2 export and the M7 acceptance audit remain; M7 remains in progress.

---

## M8 — Controlled Skill Evolution

**Objective.** Evaluate and activate skill improvements within fixed permissions, with rollback.

**First slice implemented (2026-12-24).** Controlled skill evolution core and watchdog (ADR-100/101): migration `0041_skill_evolution` adds append-only proposals, decisions, watchdog outcomes and freeze/kill-switch state; `classify_change()` derives E0-E5 from bounded package snapshots and tool bindings, blocks evaluation-case deletion/modification, and `decide_evolution()` enforces Wilson 95% non-inferiority (`n ? 30`, margin 0.05), ?20 active executions, static mutation checks, zero critical failures/policy-denial expansion, mandatory approval for E3+, T2+approval for E4 and approval+ADR for E5, plus freeze, kill switch and rate limits. `assess_watchdog()` rolls back on regression or missing observation, restoring the previous pointer via `activate_skill()` or disabling the skill with `deactivate_skill()`. CLI adds `eis skill propose|proposals|decide|freeze|kill-switch|evolution-status|watchdog`; 5 tests in `tests/test_skill_evolution.py`. T2-run E4 evaluation, live watchdog ingestion and dashboard data remain M8 work.

**Depends on.** M4, M5 (outcomes), M7 (verification signals).

**Tasks.** Outcome metrics; trigger detection; candidate generation; diff and change classification; permission-diff gate; held-out and regression suites; Wilson interval comparison; activation matrix; approvals; watchdog; rollback; evolution audit; kill switch and freeze.

**Deliverables.** `eis skill evolve/proposals/rollback`, evolution dashboard data, evaluation harness.

**Tests.** Permission expansion blocked; executable change blocked; degraded candidate mutation test; small-sample block; rollback on regression; freeze/kill switch.

**Security.** No capability change without A5; evaluation in T2; no private data egress.

**Acceptance.** A simulated skill regression rolls back within the watchdog window; no candidate with a permission delta auto-activates; all decisions have evidence.

---

## M9 — Automation

**Objective.** Durable scheduled and event-driven workflows under the same policy.

**First slice implemented (2026-12-24).** Durable automation job model and bounded worker (ADR-102): migration `0042_automation_jobs` adds append-only job definitions, state events, idempotency keys, run transitions and local notifications; interval/bounded UTC cron schedule evaluation, lease claiming and expiry recovery, exponential-backoff retries and dead-letter, default-deny `automation.run` policy gate, mandatory `paused_for_approval` for `write` actions, and `eis job define|list|pause|resume|runs|notifications` plus `eis worker`. 5 tests in `tests/test_automation.py`. **Second slice implemented (2026-12-24).** Event triggers (`eis job trigger --event`), bounded templates (`nightly-scan`, `project-health`, `pre-release-readiness`) via `eis job templates|apply`, approval pause/resume that refuses write-action auto-resume (`resume_requires_a3_approval`), and local notification IDs; 7 tests in `tests/test_automation.py`. `docs/M9_ACCEPTANCE_MATRIX.md` records software acceptance. Dedicated A3 write-approval wiring, real scheduled scanner invocation and continuous daemon execution remain operator/follow-up work.

**Depends on.** M7, M8.

**Tasks.** Job model and worker; cron and event triggers; retry/backoff/dead-letter; approval pause/resume; automation definitions; project health schedule; pre-release readiness job; run records; notifications (local only).

**Deliverables.** `eis worker`, `eis job`, automation templates.

**Tests.** Kill worker mid-job; lease recovery; duplicate suppression; approval pause; dead-letter; schedule evaluation; no auto-approval.

**Security.** Jobs inherit least capability; network denied by default; consequential steps pause.

**Acceptance.** A nightly scan job survives a worker restart, produces one run record, and pauses for approval before any write.

---

## M10 — Dashboard, CLI and Integrations

**Objective.** Usable interfaces over the complete capability set.

**First slice implemented (2026-12-24).** Authenticated dashboard API parity (ADR-103): `GET /api/v1/verifications`, `/verifications/{run_id}`, `/findings`, `/reports/security`, `/reports/readiness`, `/exports/preview`, `/timeline` and SSE `/events`, all metadata-only with strict query validation, TrustedHost and bearer auth; security reports now include findings from failed terminal runs. 2 tests in `tests/test_api_dashboard.py`. **Second slice implemented (2026-12-25).** Pinned React/Vite static dashboard (ADR-104): nine accessible views, skip link, aria-current navigation, loading/error/empty states, memory-only token, fetch-based SSE reconnect, strict CSP static serving from packaged `eis/_resources/dashboard`, 3 component/axe tests, 1 Playwright E2E/axe test against `eis serve`, pinned frontend CI job and `docs/EIS_INTEGRATION_GUIDE.md`. CLI shell completion and a dedicated IDE integration package remain M10 follow-up.

**Depends on.** M1-M9 (read paths can start earlier).

**Tasks.** React dashboard (overview, projects, session timeline, approvals, findings, knowledge, skills, runs, settings); SSE; accessibility pass; CLI completion and shell completion; OpenCode/IDE integration via public API; activity timeline; error/empty/loading states.

**Deliverables.** Static dashboard, CLI parity, integration guide.

**Tests.** Component tests, E2E with fake provider, keyboard navigation, axe checks, API contract tests, SSE reconnect.

**Security.** Loopback origin checks, CSP, no token in URL, no secrets in UI storage.

**Acceptance.** A new user can add a root, scan, ask a question, approve a diff, run verification and export a report without the CLI; WCAG 2.2 AA on primary flows.

---

## M11 — Open-Source Beta

**Objective.** Public, reproducible, contributor-ready release.

**First slice implemented (2026-12-25).** Locally verifiable release readiness (ADR-105): OS install guides, contributor/security/release docs, CODEOWNERS, issue/PR templates, synthetic Python/Node samples, deterministic offline SBOM (`scripts/generate_sbom.py`, `docs/SBOM.json`), digest-pinning `Dockerfile` and `eis release-check --strict` with 3 tests in `tests/test_release_readiness.py`. Branch protection, tagged/signed release, three-OS clean installs, trademark check and live disclosure remain operator-owned.

**Depends on.** M10.

**Tasks.** Documentation site; install guides per OS; sample synthetic projects; container image; contributor workflow; issue/PR templates; CODEOWNERS; branch protection; release automation; SBOM; full-history secret scan; privacy rehearsal; name/trademark check; licence finalisation.

**Deliverables.** Tagged release, docs, samples, registry seed, security policy.

**Tests.** Clean install on three OS; upgrade from previous; privacy suite; release checklist; contributor dry run.

**Security.** No private data; signed artifacts; vulnerability disclosure live.

**Acceptance.** An external developer installs, profiles a sample project and runs a verification in under 30 minutes using public docs; the release checklist has zero unresolved items.

---

## M12 — Research and Evaluation

**Objective.** Reproducible empirical evaluation and publication.

**First slice implemented (2026-12-25).** Deterministic digest-pinned synthetic benchmark harness (ADR-106): `benchmarks/manifest.json` + 10 synthetic fixtures, three rule-based baselines with Wilson 95% intervals, `eis benchmark run|report` with content-free audit binding, pre-registration and threats-to-validity docs, 3 tests in `tests/test_benchmark_harness.py`. Literature review, real/public dataset, provider-authorized experiment runs, ablations, independent replication and paper draft require owner decisions.

**Depends on.** M11 (or a frozen release candidate).

**Tasks.** Literature review; pre-registration; benchmark fixtures; baseline harness A/B/C; experiment runs; analysis; ablations; threats to validity; artifact package; paper.

**Deliverables.** Benchmark, harness, dataset manifest, results, paper draft, replication package.

**Tests.** Reproduce every table; dataset digest; privacy review; rater agreement.

**Security/Privacy.** Synthetic/public data only in public artifacts; internal runs aggregated with approval.

**Acceptance.** An independent run reproduces the headline result within the reported confidence interval, or the discrepancy is documented.

---

## Release Mapping

| Release | Content | Milestones |
|---|---|---|
| v0.1.0 | Project discovery and profiles | M1, M2 |
| v0.2.0 | Knowledge retrieval | M3 |
| v0.3.0 | Cross-project incident intelligence | M3, M5 (debugging) |
| v0.4.0 | Security assessments | M6, M7 (security) |
| v0.5.0 | Testing and verification | M7 |
| v0.6.0 | Approval-based automation | M8, M9 |
| v1.0.0 | Integrated local-first platform | M10, M11 |

Each release includes install instructions, docs, tests, security results, known limitations and reproducible examples.

## Cross-Milestone Risk Register

| Risk | Milestone | Mitigation |
|---|---|---|
| Scope creep into a general agent | All | Non-goals enforced in product spec |
| Security deferred under delivery pressure | M1-M7 | Security tasks are acceptance criteria, not backlog |
| PAM coupling | M3 | HTTP contract, null adapter, no imports |
| Windows isolation overclaimed | M6 | T2 requirement, explicit warning |
| Skill ecosystem abuse | M4, M8, M11 | Validation, trust classes, revocation, curator review |
| Benchmark too weak to detect regression | M8, M12 | Mutation checks, held-out sets |
| Single-maintainer bus factor | M11 | Disclose; seek co-maintainers before public release |

## Milestone Acceptance Policy

A milestone is marked complete in `CHANGELOG.md` only after:

1. the demo script runs on a clean install;
2. the security and privacy suites for its scope pass;
3. the acceptance criteria are demonstrated with linked evidence;
4. the retrospective note is committed;
5. no new critical defect is open.

Claims of completion without evidence are treated as defects.
