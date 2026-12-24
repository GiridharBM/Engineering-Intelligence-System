# 7. Security and Privacy

**Status:** The policy evaluator, provider consent/audit persistence, tamper-evident chain, digest-bound A3 writes, bounded T1, fail-closed Linux T2 backend, durable session/task and plan runtime, strict model envelopes, explicit read-only recovery, expanded pattern-based egress and structured-log redaction, and a task-bound plan-final write proposal requiring human approval are implemented. Model output never supplies identity, root, policy, image, mount or isolation fields. Delegation, broader capabilities, comprehensive secret detection and a real external audit-anchor deployment remain incomplete/unverified. The authenticated runtime API and human-review continuation are implemented; the external anchor interface is implemented and fake-backed tested, and an optional S3 Object Lock adapter plus operator-triggered `eis anchor create`/`verify` commands are tested with injected fake sinks and mocked AWS clients but have no configured/verified bucket. The authenticated API exposes no anchor create/verify route. A hosted Ubuntu job now exercises the real Linux T2 backend against a digest-pinned image and checked-in seccomp profile; T2 remains unavailable on Windows hosts and is not evidence against a compromised runner or kernel. Five pinned instructions-only built-in skills with explicit task selection and append-only, audit-atomic invocation records are implemented (ADR-072), with no capability expansion, no silent retry and no raw prompt/response/tool text persisted. Executable skill activation requires a digest-bound A5 approval in the shared approvals table (ADR-073) bound to current passed T2 evidence, exact package/capability/grant/policy/profile fields, explicit agent requester and expiry; decisions and activation recheck all bound context, invalidate stale approvals with content-free audit events, and atomically consume the approval plus update only the global version pointer. Explicit executable invocation (ADR-074) runs only via the local CLI after rechecking current evaluation/A5/pointer/A5-capped unexpired grants/policy/audit, receives only a filtered disposable read-only project copy in the fixed T2 harness/profile, treats output as untrusted proposal data, stores only hash-only start/terminal records, reconciles uncertain/crashed runs to `execution_unverified` without auto-retry, and adds no mutation/invocation API route, host write, network, secret access or reserved capability; package output can never dispatch tools or approve actions. A bounded bearer-authenticated read-only skill API exposes only safe IDs/hashes/statuses/counts/reason codes with strict cursors; GET never mutates state, appends audit events, invokes skills or calls providers; declarative pointer POST routes reuse CLI services after a recorded user policy allow and audit rollback; executable activation/A5, evaluation and invocation remain CLI-only; user capability grants/revokes use narrow bearer routes reusing CLI services and the recorded grant policy gate. The M4 software acceptance audit passed every required criterion with implementation and executable evidence ([M4_ACCEPTANCE_MATRIX.md](../docs/M4_ACCEPTANCE_MATRIX.md)). M5 has started with six immutable specialist role configurations whose capabilities are bounded by the caller and the policy ceiling, plus typed delegation contracts that treat specialist output as untrusted data and reject role overrides, wildcard/reserved permissions, depth beyond 1 and over-budget usage (ADR-077). Durable delegation records are append-only start/terminal events with atomic content-free audit, and specialist execution re-resolves permissions, passes the existing gateway/consent checks and records no prompts or raw output; interrupted runs require explicit recovery and are never resent (ADR-078). Primary synthesis aggregates only revalidated results: evidence merges with provenance, conflicts and dissent are preserved rather than resolved, hypotheses are never promoted, and synthesis records/audit contain hashes and counts only (ADR-079). Opt-in task review reuses those services with authorized local evidence resolution, role budgets and rechecked policy/consent/capabilities, and its records/audit remain metadata-only with explicit recovery instead of automatic resend (ADR-080). All six roles now participate through documented deterministic selection under one total budget, and append-only task links are validated against the record's own task binding and audited atomically (ADR-081). The review timeline is a bounded read-only projection: it never mutates state, shows evidence only when authorized for the task, keeps conflicts and dissent unresolved, and exposes only metadata in default output (ADR-082). The M5 software acceptance audit passed every required criterion with implementation and executable evidence ([M5_ACCEPTANCE_MATRIX.md](../docs/M5_ACCEPTANCE_MATRIX.md)). M6 has started with a bounded read-only integrity monitor that checks chain, references, optional database constraints and optional external anchor receipts, gates approval/execution before side effects, and never repairs evidence automatically (ADR-083). Verified database backups now use the SQLite backup API with a hash manifest over the database and registered artifacts, accept only after integrity/foreign-key/audit-chain checks, and restore only into a new confirmed destination via atomic staging without repairing a chain (ADR-084). Provider and PAM egress now pass one shared default-deny authorizer with destination parsing, data-class consent, recorded policy, resolved-address validation, pinned connections and a content-free audited ledger; C3 never leaves the machine (ADR-085). T1 execution now terminates the process tree with bounded escalation and reports cleanup failures safely, while Windows T1 remains explicitly not a security boundary and T2 stays required for untrusted content (ADR-086). Approval review is now one private-by-default summary across A3/A4/A5, with exact targets and bounded diffs only behind an explicit local review action and decisions blocked on incomplete, expired or policy-changed material (ADR-087). The incident-response runbook covers tampering, credential compromise, suspicious egress, isolation failure, corruption and interrupted execution, and `eis backup drill` repeatedly verifies a restore in isolation without touching the live database or repairing evidence (ADR-088). The M6 software acceptance audit passed every required criterion with implementation and executable evidence ([M6_ACCEPTANCE_MATRIX.md](../docs/M6_ACCEPTANCE_MATRIX.md)); real external anchor retention, branch protection and the recurring drill remain operator requirements. M7 starts with Gitleaks: only an operator-approved digest, a private staged copy of the verified bytes is launched, raw output and secrets never persist, and runs are append-only audited records where a pass requires completed untruncated coverage (ADR-089). Semgrep adds a second adapter with digest-pinned binary and approved local rules, offline fixed arguments and the same ledger/normalization rules, with scanner errors and skipped files disclosed so an incomplete scan cannot pass (ADR-090). OSV-Scanner adds offline dependency checks with a digest-pinned binary and database, private staging, and a database digest that proves integrity but never freshness, which is disclosed separately (ADR-091). Trivy adds offline filesystem scanning with the same digest-pinned binary/database staging, strict normalization and stale/incomplete-coverage disclosure (ADR-092). Python test verification now runs an approved digest-pinned interpreter through the same gateway, confines the JUnit report to a fresh EIS path, persists only counts/duration/hash, and never treats empty, all-skipped, malformed or interrupted evidence as a pass (ADR-093). Node.js tests use the same approved-executable, confined-report and count-only ledger model with the built-in test runner (ADR-094). Java verification aggregates only fresh, flat, regular JUnit report files from an EIS-owned directory, bounded and hash-bound, and never treats malformed, empty or inconsistent evidence as a pass (ADR-095). Flutter verification pins the approved SDK executable, mandates T2 isolation with a disposable writable workspace for fixed offline `--machine --no-pub` execution, and strictly validates bounded machine-protocol streams before storing count-only results (ADR-096). Container-build verification pins the engine, Dockerfile and base image by digest, runs fixed offline `--pull=false --network=none --no-cache` build argv through the gateway, and stores only a canonical image ID hash and counts (ADR-097). Security/readiness reports now derive states strictly from recorded runs, disclose coverage and untested areas, expose metadata-only export previews, and use append-only policy-gated, expiring accepted risks with content-free audit (ADR-098/099). Controlled skill evolution derives change classes from content hashes, blocks permission/executable/policy expansion from auto-activation, applies Wilson non-inferiority and hard critical-failure gates, and rolls back regressions through an append-only watchdog (ADR-100/101). Durable automation uses idempotent schedule/event run keys, lease recovery, bounded retries, templates and a default-deny policy gate with mandatory approval pause before writes that cannot be auto-resumed (ADR-102). M7, M8 and M9 software acceptance matrices record executable evidence with operator requirements separated. Backups may contain private local data and exclude the config directory and credentials.
**Specs:** [`docs/EIS_SECURITY_ARCHITECTURE.md`](../docs/EIS_SECURITY_ARCHITECTURE.md), [`docs/EIS_THREAT_MODEL.md`](../docs/EIS_THREAT_MODEL.md), [`docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`](../docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md)

## The core idea

EIS reads private code and can eventually run commands. It must not rely on the model to behave. Security controls are deterministic code outside the model.

The product principle is:

> Become more capable through verified experience, not more powerful through unrestricted permissions.

## Deny by default

A deny-by-default system allows an action only when an explicit rule says so. Missing, malformed or unknown input resolves to **deny**, never to allow.

Current policy file [`policies/default.json`](../policies/default.json):

```json
{
  "version": "2026.11-m0.2",
  "default": "deny",
  "rules": []
}
```

There are no allow rules yet. The evaluator in [`src/eis/policy.py`](../src/eis/policy.py):

- requires `default: "deny"`;
- rejects unknown fields;
- rejects wildcard grants;
- checks deny rules before allow rules;
- returns `default_deny` when nothing matches;
- fails closed on a malformed policy.

This is a **typed, schema-validated exact-match contract**. It validates canonical resource scopes, but it does not resolve them against registered roots. It is not the full M1 capability engine: broader approvals, obligations and general execution are still pending.

## Capabilities

A capability is a permission string over a typed resource. The planned model looks like:

```text
principal   agent:eis.debugging
action      project.write
resource    project:<id> + relative path + diff
decision    REQUIRE_APPROVAL
```

Planned examples:

- `project.read`
- `project.propose`
- `project.write` (user-delegated only)
- `project.verify`
- `knowledge.read`
- `skill.invoke`
- `net.egress`

Reserved capabilities such as `policy.write`, `approval.grant` and `secret.read` are never present in an agent or skill grant. Agents propose; the user authorises.

## Approvals

An approval is not a blanket "yes." It is bound to one action:

```text
digest = SHA-256(
  action, arguments, resources, diff hash,
  policy version, principal, expiry
)
```

If the diff changes, the arguments change or the approval expires, the approval is invalid. It is single-use.

| Class | Meaning | Example |
|---|---|---|
| A1 | Safe read | Read a file |
| A2 | Propose only | Generate a patch |
| A3 | Modify | Apply a patch or commit |
| A4 | Destructive/external | Delete, push, export private data |
| A5 | Security-relevant | Executable skill, new permission, policy change |

Approval does **not** replace sandboxing. A user can approve a risky action, but the action still runs with limits and isolation.

## Request, policy, approval and execution flow

```mermaid
flowchart TD
    U["User request"] --> O["Orchestrator<br/>planned"]
    O --> M["Model proposes<br/>a tool call"]
    M --> S["Schema validation"]
    S --> D{"Policy decision"}
    D -->|DENY| X["Stop and record"]
    D -->|ALLOW| G["Execution gateway"]
    D -->|REQUIRE APPROVAL| A["Approval bound to<br/>action, args and diff"]
    A -->|approved| G
    A -->|rejected or expired| X
    G --> I["T1 subprocess or<br/>T2 container"]
    I --> E["Evidence and<br/>run ledger"]
    E --> V["Verification"]
    V --> K["Knowledge record"]
    X --> AUD["Audit event"]
```

The pure policy evaluator and audited `PolicyService` decision path exist. A3 project-write approvals and a narrow execution gateway exist; the agent loop, broader actions and T2 isolation are planned; M6 hardens isolation and recovery.

## Path boundaries

A project root is a directory the user explicitly registered. Relative paths inside that root are allowed; everything else is denied.

Implemented protections:

- roots are registered only by the explicit local-user CLI (`eis project register|list|remove`); the model and tool-call JSON never choose a root;
- registration rejects missing paths, files, filesystem roots, runtime data/config locations, duplicate or overlapping roots, and paths that resolve through a symlink or junction;
- the session project ID is resolved through `project_roots` on every invocation, and the registered path plus filesystem identity are re-checked;
- reject `..` traversal, absolute and drive-letter paths, known secret files/directories and non-regular files;
- normalise case on Windows;
- POSIX reads walk from a verified root descriptor with `O_NOFOLLOW`; Windows checks every component for links/reparse points and compares the opened handle identity, then re-checks the root after the read. A narrow Windows swap window remains because the standard library has no root-relative `openat`; it is documented, not claimed as solved;
- a moved, renamed or replaced root fails closed with a sanitized error code.

The M2 `eis project scan <id>` walker reuses the same root identity and safe-access primitives. It resolves only a registered project ID, lists metadata without reading file contents, skips symlinks/junctions, verifies the root before and after, and applies default plus per-invocation exclusions (`.git`, secret/cache/build names, `.env*`, binary/secret suffixes). Deterministic file-count, depth, total-byte and per-directory caps report an explicit incomplete reason; file and directory case-fold collisions are reported rather than merged. Results contain relative paths, sizes and counts only; no source content is persisted. A local 50k metadata scan met NFR-01, but it is not yet a hosted nightly benchmark. The documented Windows link/identity swap window and the per-directory cap remain residual limits.

The M2 Git adapter (`eis project git <id>`) is narrower than the model `git.status` tool: it accepts only a registered project ID, verifies the root before/after, rejects a linked `.git` entry and a parent-repository top level, and runs fixed no-shell `rev-parse`/`symbolic-ref`/`status` commands with a scrubbed environment and discarded stderr. Timeout/output bounds and strict scalar decoding fail closed. It returns only repository kind, a validated branch, current commit, detached state and aggregate counts; commit messages, remotes, filenames and absolute paths are never returned. A linked worktree's regular `.git` file is resolved by Git at the verified root boundary and is not walked by EIS.

The detector (`eis project detect <id>`) consumes only admitted walker paths. Languages use extension/specific-filename rules; frameworks/build systems use only recognized manifest/config filenames. Directory names and Git metadata are not evidence. Each detection carries relative evidence, a rule ID, confidence (`low`/`medium`/`high`) and detector version `repo-detect-v1`; mixed and conflicting signals are all reported. Caps bound detections, evidence per detection and total evidence; case collisions propagate without merging. Results are filename heuristics, not guaranteed build/runtime truth, and no contents or manifest bodies are read.

The manifest parser (`eis project manifests <id>`) opens only walker-admitted allowlisted names through `safe_access.read_file`: `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock`, `go.mod`. Per-file/total/count/time/dependency caps, duplicate-key rejection, depth limits and strict decoding fail closed with content-free codes. Standard JSON/TOML parsers and strict line subsets extract only validated dependency names/versions; scripts, URLs, raw text and absolute paths are never returned. A listed dependency is declared evidence only — not proof of installation, resolution or reproducibility.

Persisted M2 settings/snapshots (migration 0011) store validated labels/exclusions and bounded content-free scan summaries with provenance hashes — never source contents, raw manifests, scripts, absolute roots or credentials. Snapshot content is trigger-immutable and append-only; only `current -> superseded/stale` lifecycle transitions are allowed. Settings changes, root removal and detected root replacement mark the current snapshot stale in the same audit transaction; history is preserved. Audit payloads and CLI output carry counts/hashes/status only, never setting values.

Durable profiles (migration 0012) are derived only from stored snapshot summaries — reads never rescan or reread the project. Profile content is trigger-immutable with only lifecycle transitions (`current -> superseded/stale`), at most one current profile per project, and transactional audit events. Truncated sources yield partial, low-confidence profiles. Snapshot supersession, settings changes and root removal/replacement mark profiles stale without deleting history. Default CLI output carries hashes/status/counts only; evidence paths require `--evidence`.

ECS scores derive only from recorded facts (ADR-063): run evidence hashes never upgrade evidence quality beyond user-statement until artifact/tool provenance is actually persisted, applicability comes only from explicit hashed target context, and `verified` with V<1.0 is rejected — score rows/audit payloads contain components and hashes, never incident text. Retrieval (ADR-064) is read-only: queries/text never leave the machine or enter audit/logs, scores are matched by exact target-context hash or recomputed ephemerally (labelled, never persisted during search), project scope is enforced per source, and applicability exclusions are counted rather than silent. Reuse assessments (ADR-065) compare only profile-evidenced dimensions, hash the source solution instead of storing/printing it, fail closed on missing/stale/partial profiles, and always label verdicts as hypotheses requiring new verification. The optional PAM adapter (ADR-066) is off by default and consent-gated before any transport (C3 never sent; C2 needs a durable `pam` consent record): responses are strict-schema validated with snippets discarded, bounds/circuit breaker enforced, remote candidates labelled untrusted and scope-rechecked, and every failure falls back to local results with a safe notice — queries, text, tokens and bodies never enter logs/audit/output. The Obsidian projection (ADR-067) writes only beneath an explicitly configured `<vault>/EIS/` after link/escape checks, exports metadata-only summaries (no incident text, errors, solutions, queries or roots), refuses drifted/unrecorded files without per-file confirmation, archives instead of deleting, and never lets vault edits mutate SQLite. Skill packages (ADR-068) are inert until validated: hostile archives are inspected raw and quarantined without extraction outside the quarantine directory, strict SKILL.md/manifest schemas reject reserved/wildcard capabilities (metadata can never grant `project.write`), and reports/audit carry only hashes, counts, stages and codes. Activation (ADR-069) pins only validated declarative packages by registry ID/hash — executable/invalid packages are denied, switches/deactivation/revocation are atomic audited transitions effective on next lookup, and no capability is ever granted by activation. Grants (ADR-070) are triple-intersection (requested ∩ approved ∩ policy ceiling), policy-gated and default-deny, bound to one version hash and principal with expiry; effective capabilities are re-resolved on every check so revocation/version switches apply instantly and any inconsistency fails closed to empty. T2 evaluation of executable-trust packages (ADR-071) runs only in the fixed digest-pinned Linux container via a fixed trusted `/bin/sh` harness, read-only disposable workspace and filtered env (no host secrets), validates entrypoints as contained package content, and persists only append-only hashed/bounded metadata with atomic audit; passing evaluation never activates or grants, and hosts without T2 fail closed. Executable activation (ADR-073) is gated by a digest-bound A5 approval in the shared approvals table, proposed only against current passed T2 evidence and bound to package ID/hash, skill/version, requested/effective capabilities, grant-state hash, evaluation profile, policy decision/version/hash, explicit agent requester and short expiry; decisions and activation recheck all bound context and invalidate stale approvals with content-free audit events, ADR-074 adds explicit bounded T2 invocation with hash-only records, filtered disposable project copy, A5-capped grants and execution_unverified recovery; output cannot dispatch tools or write back, and reserved capabilities remain denied. Built-in declarative skills (ADR-072) are permissionless instructions-only resources pinned by SHA-256 and validated through the package rules; explicit selection adds bounded redacted guidance only to the in-memory model request while preserving consent/gateway/policy/tool-registry/approval boundaries. Append-only invocation records contain only safe IDs/hashes/counts/timestamps/status/reason codes, are audit-atomic, block on broken chains/audit failure, and never silently retry interrupted/cancelled/failed runs. Executable skill activation (ADR-073) additionally requires a digest-bound A5 approval in the shared approvals table bound to current passed T2 evidence, exact package/capability/grant/policy/profile fields, explicit agent requester and expiry; human decisions and activation recheck expiry/digest/context/policy, atomically invalidate stale approvals with content-free audit events, and consume the approval plus update only the global version pointer with audit-failure rollback.

Local incident search indexes only the five approved private incident text fields (migration 0015, FTS5 shadow tables inherit the same sensitivity and backup classification), and queries never leave the machine: safe literal-term grammar, parameterized SQL, project filter in SQL, 512-char/16-term/5-second/≤100-result bounds, metadata-only results, and no query persistence in audit/logs. Missing or corrupt indexes fail closed with content-free codes; no secret detection is claimed.

M3 incident text (titles, symptoms, captured errors, root causes, proposed fixes) is classified private local data and untrusted input: normalized deterministically, bounded, stored only locally, never executed, and never written to audit payloads or printed by default (`show --text` is explicit); signatures cover normalized signal fields only, capture starts `hypothesised`, and `verified` requires recorded verification evidence (run-based methods require an evidence hash) in the same audit transaction.

The hosted NFR-01 benchmark (`.github/workflows/nfr01.yml`, nightly/manual only) reads no secrets, persists no credentials, uploads only a small paths-free JSON result (never the generated fixture), and keeps timing gates out of pull-request CI; its synthetic fixture contains filenames/metadata only.

The M2 project API (`/api/v1/projects/...`) uses the existing single local bearer token (no per-project ACL exists or is claimed): every route requires it, projects resolve only by registered ID, schemas are strict, and responses carry only IDs/statuses/timestamps/versions/hashes/counts plus content-free codes — never absolute roots (root SHA-256/identity only), source/manifest contents, dependency or settings values, remotes or credentials. Evidence paths are relative, opt-in (`include_evidence=true`) and capped; list cursors are HMAC-signed and bound to project/kind/head; scans are explicit POSTs reusing the transactional services, and broken audit chains fail closed with no partial state.

Incremental rescan (`eis project scan --incremental`) never trusts timestamps: a fresh bounded walk is ground truth for additions/removals/renames, and only walker-admitted allowlisted manifests are read (through `safe_access`, under parser caps) and hashed; a baseline parse is reused only on an exact content-hash match with identical config/versions/root against a current non-truncated baseline, and every uncertainty falls back to the exact full scan. Excluded and out-of-root files are never read; snapshots bind baseline ID/summary hash in the summary block; audit failure rolls back with no partial state.

Retention is explicit and reversible only via backup: preview is read-only (counts/age ranges, no paths/content); purge requires project + cutoff + `--confirm-purge`, deletes only unreferenced superseded/stale snapshots/profiles, and preserves permanent tombstones (IDs/hashes/status/timestamps) plus one atomic audit event. Current records, retained references, settings, roots, audit-chain events and unrelated projects are never deleted. Audit failure rolls back the purge. Purged bodies are unrecoverable from the database.

The current privacy guard is a **repository** boundary, not a runtime file-access boundary. It scans tracked and untracked candidate files for private path patterns. The runtime path guard covers the four read-only tools described below plus the M2 metadata walker.

## Redaction

Secrets are classified **C3** and must never enter logs, artifacts, prompts or the database.

Planned pipeline:

1. **Detect** — pattern rules plus Gitleaks when available.
2. **Classify** — mark as C3.
3. **Redact** — replace with a typed placeholder.
4. **Store reference** — keep only the redacted form and detection metadata.
5. **Audit** — record the decision, never the value.

Redaction is best-effort. The planned design therefore blocks C3 from model context by classification, not merely filtering.

Current [`src/eis/privacy.py`](../src/eis/privacy.py) detects secret-shaped values in repository files. The runtime's [`src/eis/core/redaction.py`](../src/eis/core/redaction.py) applies narrow patterns for bearer/basic tokens, JWTs, PEM private-key blocks and headers, common API-key prefixes, environment-style assignments and credential-bearing URLs. `ModelGateway` applies it to the complete provider request immediately before transport; runtime goals, tool-call echoes, tool feedback and display previews are also redacted. Adapter errors never echo response bodies, and unexpected adapter failures become a fixed sanitized error with no cause chain. This is best-effort only: novel, encoded, split, truncated or unrecognized secrets and personal data may not match, and classification must still prevent known C3 content from entering context.

HTTP access logging uses [`src/eis/core/structured_logging.py`](../src/eis/core/structured_logging.py). It records only method, route path, status and a validated/generated correlation ID. It rejects credential-shaped field names and drops string values that change under redaction, so it never logs request bodies, provider output or recognized credentials. Correlation IDs help connect a request to an operational event; they do not authenticate a caller.

## Audit chain

An audit event answers: who did what, when, under which decision, and with what result.

Implemented properties:

- append-only through the application interface;
- database triggers reject update, delete, sequence gaps and broken previous-hash links;
- each event stores a stable ID, sequence, actor, event type, subject, decision, content-free payload, `prev_hash` and `hash`;
- `hash = SHA-256(prev_hash + canonical event JSON)`, starting from 64 zeroes;
- service-evaluated policy decisions, consent, egress/model calls, approval/execution transitions, project-root registration/removal and read-only tool outcomes append chain events;
- a tool decision and `tool_invocation_started` are persisted before the read; output/outcome audit includes hashes/status/byte count only;
- `eis audit verify` checks sequence continuity, canonical hashes and every previous-hash link;
- an integrity failure blocks further appends, provider calls and read-only tools; approval/execution checks remain as documented in the security architecture.

Not implemented as a scheduled job: a daily external anchor and startup integrity check. An optional S3 Object Lock adapter and explicit `eis anchor create`/`verify` commands exist and are tested with mocked clients, but no real bucket is configured or verified and nothing runs automatically. Without a real external anchor, truncating the tail of the chain is undetectable. This is **tamper-evident, not tamper-proof**. A privileged actor can rewrite the local chain after dropping triggers; a provisioned anchor and alert would make that detectable. The threat model states this limitation.

## Read-only project tools

The current registry contains only `project.list`, `project.list_files`,
`project.read_text` and `git.status`. Calls are explicit (`eis task invoke-tool`)
and use a strict schema with no extra fields or duplicate JSON keys. The
runtime-injected principal is evaluated by `PolicyService` before tool work;
neither the request nor model output can choose a principal.

Paths are relative to the registered root selected by the session's project ID.
Absolute paths, traversal, known secret files/directories, symlink/junction
components and non-regular files are rejected. The registry is durable and
re-checked per access; a missing, moved or replaced root is denied. POSIX uses a
descriptor walk with `O_NOFOLLOW`; Windows uses component checks plus
opened-handle identity comparison, leaving a documented residual swap window.
Listings scan at most 5000 entries and return at most 100; text reads are capped
at 32 KiB; Git status is a fixed no-shell command with a 5-second timeout and
64 KiB output limit. Git results are reduced to branch and status counts. Tool
and root audit stores hashes/status/byte counts/error codes only, and the
default CLI never prints file contents or absolute root paths. No writes,
arbitrary commands, network tools or provider-native tool calls are connected.

## Isolation tiers

| Tier | Mechanism | Use |
|---|---|---|
| T0 | In-process pure function, no I/O | Parsing, scoring, formatting |
| T1 | Subprocess with cwd jail, env scrub, timeout, output cap, no shell | Trusted scanners and project tests |
| T2 | Container, non-root, read-only mounts, no network, CPU/memory/PID limits | Untrusted code and executable skills |

**Windows T1 is not a security boundary.** A subprocess runs with the user's rights. For untrusted execution EIS requires T2 or refuses the operation. The current configuration records `untrusted_execution=require_t2_or_refuse`; no sandbox exists yet.

## Privacy and data flow

Data classes:

| Class | Meaning | Example |
|---|---|---|
| C0 | Public | Source code, docs, synthetic fixtures |
| C1 | Internal | Audit metadata, job status |
| C2 | Confidential | Private source, incidents, findings |
| C3 | Secret | Tokens, keys, passwords |

```mermaid
flowchart LR
    PRIV["Private repositories<br/>C2"] -->|registered read scope| CORE["EIS core"]
    CORE -->|redact and classify| LOCAL["Local SQLite and artifacts<br/>C2"]
    CORE -->|explicit provider config + consent| OPENCODE["External model gateway<br/>5 providers"]
    CORE -.->|optional, not required| OLLAMA["Ollama local model"]
    CORE -.->|not enabled| CLOUD["Other cloud providers"]
    CORE -.->|candidate retrieval only| PAM["PAM adapter<br/>planned"]
    CORE -.->|one-way redacted projection| OBS["Obsidian vault<br/>planned"]
    GUARD["Privacy guard and ignore rules"] -->|blocks paths, secrets, runtime data| PUB["Public repository<br/>C0"]
    LOCAL -->|never copied| PUB
    SEC["API key C3<br/>environment only"] -.->|read at request time, never logged| OPENCODE
    CORE -.->|no telemetry| NONE["No telemetry"]
```

Rules:

- Runtime data lives outside the repository.
- No provider is enabled by default. External providers require explicit environment configuration and consent.
- Provider API keys are C3, read from the environment, and never written to config, logs, errors or API responses.
- Ollama is optional, not the default.
- PAM is optional and candidate-only.
- Obsidian is a derived projection, never authoritative.
- Telemetry is not implemented.
- The privacy guard is one layer, not the only boundary.

## Current behavior

```powershell
uv run eis policy-check     # proves an unlisted action is denied
uv run eis privacy-check    # scans repository candidates
uv run eis doctor           # checks runtime path, roots, provider and retention defaults
uv run eis provider-check   # validates provider settings without a network call
```

What exists:

- typed, schema-validated exact-match deny-by-default policy;
- explicit deny precedence and deterministic policy/input hashes;
- policy and decision JSON Schemas;
- decision audit record and sink contract;
- five-provider registry and vendor-specific text adapters;
- provider-scoped consent gate with durable SQLite records and revoke/expiry;
- content-free SQLite egress/model-call audit records;
- append-only hash-chained audit events over policy decisions, consent, egress, model calls, approvals and executions;
- digest-bound, expiring, single-use A3 approvals for `project.write`;
- guarded project writes with root/path checks, backup and atomic replacement;
- fixed-profile T1 execution for trusted projects, with timeout and output caps;
- durable session/task lifecycle with content-free audit events and an untrusted human-review stop;
- five pinned instructions-only built-in skills with explicit task selection, redacted guidance-through-gateway path, and append-only/audit-atomic invocation records (hashes/counts only, no silent retry);
- explicit, bounded recovery of interrupted read-only plan steps after policy/root rechecks; no automatic startup resume;
- expanded best-effort credential redaction at the provider gateway and in structured logs, with documented limits, and structured API request logs with correlation IDs;
- environment-only API key handling with masked representations;
- no provider enabled by default; Ollama optional;
- repository privacy guard;
- platform runtime paths outside the repository;
- tests for policy, policy persistence, privacy, provider adapters, consent/audit, audit chain, repository boundary, digest-bound approval/execution routes and retry recovery (`tests/test_api_approvals.py`, `tests/test_task_approval_loop.py`).

What remains incomplete:

- full capability registry and decision obligations;
- generalized resource resolution and complete C3 classification/redaction coverage;
- real external audit-anchor deployment and startup integrity check;
- full plan/act session/task loop beyond the bounded read-only and task-bound write-approval slices (delegation and human-review continuation);
- model-directed tool execution beyond the four registered read-only tools;
- T2 on Windows or where the probe cannot demonstrate Linux-container protections; T1 profiles are restricted to application-registered commands and trusted projects, and T1 is not a Windows security boundary;
- approvals for operations beyond A3 project-file writes, including Git, delete and network actions.
- authenticated API actions beyond session/task and approval/audit read routes (approval decisions, execution, roots, bootstrap, SSE and cancellation); health and metadata remain public.

The current A3 write flow stores the exact diff/content locally, binds approval to its digest and file hashes, requires explicit grant, rechecks policy and chain integrity, backs up existing bytes, then atomically replaces the file. Review a proposal with `eis approval show <id>` before granting it. `eis policy-decisions` reads the content-free projection; the chained event remains the integrity source.

## Try it

```powershell
uv run eis policy-check
uv run eis policy-decisions
uv run eis audit verify
uv run eis approval --help
uv run pytest tests/test_approval_execution.py tests/test_policy_baseline.py tests/test_privacy.py -q
```

Then read [`docs/EIS_THREAT_MODEL.md`](../docs/EIS_THREAT_MODEL.md) and identify one attack path that the current code cannot stop. That gap is why M1 and M6 exist.

Next: [Agent runtime and skills](08-agent-runtime-and-skills.md).
 Dashboard API parity exposes only content-free metadata over bearer-authenticated loopback routes with strict query validation and SSE (ADR-103). The React/Vite dashboard keeps tokens in memory, uses Authorization-header SSE with reconnect, serves pinned local assets under strict CSP and never auto-approves consequential actions (ADR-104).
