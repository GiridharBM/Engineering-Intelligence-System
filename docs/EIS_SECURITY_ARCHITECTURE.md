# EIS Security Architecture

Version: 1.0 (M0 baseline)
Status: Baseline
Related: [EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md), [EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md), [EIS_PRIVACY_AND_DATA_GOVERNANCE.md](EIS_PRIVACY_AND_DATA_GOVERNANCE.md), [SECURITY.md](../SECURITY.md)

---

## 1. Security Principles

1. **Deterministic enforcement, probabilistic assistance.** The model may suggest; only code authorises. Every control that matters is testable without an LLM.
2. **Deny by default.** Unmatched policy, unknown tool, unknown capability, malformed manifest and missing scanner all resolve to deny or `unavailable`, never to allow or pass.
3. **Least authority.** Agents, skills and tools receive the intersection of declared, approved and role-ceiling capabilities for one action.
4. **One chokepoint.** Filesystem writes, process execution and network egress occur only through `ExecutionGateway`.
5. **Untrusted by default.** Repository text, issues, commit messages, tool output, MCP descriptions, community skills and model output are data with no authority.
6. **Approval is not sandboxing.** Human consent does not make an unsafe execution safe; isolation is separate.
7. **Tamper evidence over trust.** Audit and evidence are hash-linked and independently verifiable.
8. **Fail closed and loud.** Security failures stop the action and produce an actionable error; they are never downgraded to warnings.

## 2. Security Guardian

The Security Guardian is a set of components, not a persona or a prompt.

| Component | Function | Determinism |
|---|---|---|
| `PolicyEngine` | Evaluate capability × resource × context | Pure, table-tested |
| `ApprovalGate` | Bind, expire and consume approvals | State machine |
| `ExecutionGateway` | Enforce isolation, limits and command profiles | Code |
| `PathGuard` | Canonicalise paths, resolve symlinks/junctions, enforce root containment | Code |
| `RedactionEngine` | Detect and replace secrets before persistence/egress | Rules + scanner |
| `EgressController` | Deny network by default; allow configured destinations | Code |
| `SkillValidator` | Schema, provenance, permission diff, static scan | Pipeline |
| `SupplyChainGuard` | Lockfiles, SBOM, advisory checks, pinned actions | CI |
| `AuditChain` | Append-only hash-chained events | Code + DB triggers |
| `IntegrityMonitor` | Verify chain, artifact hashes, config drift | Scheduled |
| `SecurityAgent` | Triage and remediation advice | LLM-assisted, non-authoritative |

The Security Agent may recommend; it may not change policy, grant capability or suppress a finding.

## 3. Trust Zones

| Zone | Contents | Assumed compromise? |
|---|---|---|
| Z0 Host OS | kernel, filesystem, user account | No, but host malware is a stated residual risk |
| Z1 EIS core | policy, gateway, audit, DB | No |
| Z2 EIS entry points | API, CLI, worker, dashboard | No, but input is untrusted |
| Z3 Project content | source, docs, issues, Git metadata | **Yes — hostile** |
| Z4 Model | provider runtime and outputs | **Yes — unreliable and manipulable** |
| Z5 Skills | community/private packages | **Yes — hostile until validated** |
| Z6 External tools | scanners, test runners, MCP servers | Partially |
| Z7 Network | model endpoints, Git remotes, registries | **Yes — hostile** |

Data crossing from Z3/Z4/Z5/Z7 into Z1 is validated, redacted, size-capped and provenance-tagged.

## 4. Capability Model (summary)

Full definitions are in [EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md).

| Capability | Grants | Never granted to |
|---|---|---|
| `project.read` | Read files under a registered root | Unregistered paths |
| `project.write` | Apply an approved patch | Agents directly; only gateway with approval |
| `project.verify` | Run allowlisted verification commands | Arbitrary commands |
| `security.scan` | Run configured scanners | Network scanners by default |
| `knowledge.read/write` | Read/propose knowledge records | Direct verification state changes |
| `skill.invoke` | Invoke an active skill version | Unvalidated packages |
| `skill.install` | Install/activate a skill | Automatic community installs |
| `tool.invoke` | Call a registered tool | Unregistered tools |
| `net.egress:<dest>` | Reach a named destination | Wildcard destinations |
| `approval.request` | Ask the user | `approval.grant` (user only) |
| `audit.read` | Read audit records | `audit.write` outside the chain |

`secret.read`, `policy.write`, `approval.grant` and `skill.grant_capability` are reserved to the human principal and are not in any agent ceiling.

## 5. Control Catalogue

| ID | Control | Threat addressed | Verification |
|---|---|---|---|
| SEC-01 | Deny-by-default policy, versioned rules | Unauthorised action, excessive agency | Decision-table tests |
| SEC-02 | Resource resolution by ID + relative path, canonical containment | Path traversal, symlink escape | Escape corpus |
| SEC-03 | Command profiles, no shell, argument arrays | Command injection | Injection corpus |
| SEC-04 | T1/T2 isolation with limits | Dangerous execution, resource exhaustion | Escape/limit tests |
| SEC-05 | Egress deny by default, destination allowlist | Exfiltration | Network test harness |
| SEC-06 | Secret detection + redaction at three points (ingest, persist, egress) | Secret disclosure | Redaction corpus |
| SEC-07 | Untrusted-content envelopes and instruction hierarchy | Prompt injection | Adversarial repo corpus |
| SEC-08 | Skill validation pipeline and trust classes | Malicious skill | Malicious package corpus. Implemented foundation (ADR-068): inert ZIP inspection (raw-name traversal/drive/UNC/symlink/special/duplicate/collision/bomb checks), strict SKILL.md + EIS manifest/capability schemas (`project.write` and reserved/wildcard capabilities rejected; requesting never grants), quarantine-confined extraction, V1–V9 stages, trust classes, and append-only registry provenance with atomic audit — no execution, dependency installation or network paths exist. Activation (ADR-069) points a skill name only at validated declarative packages via atomic audited transitions (executable/invalid denied; deactivate/revoke effective on next lookup; broken chains leave pointers unchanged). Grants (ADR-070) are version-hash-bound, expiring and revocable, computed as requested ∩ approved ∩ policy-ceiling through the recorded `skill.grant_capability` gate (default-deny; skills cannot self-grant), re-resolved on every effective-capabilities check so revocation/version switches apply immediately. T2 evaluation of executable-trust packages (ADR-071) runs only via the fixed digest-pinned fail-closed Linux-container backend and a fixed trusted `/bin/sh` harness in a read-only disposable workspace with filtered env/no host secrets, writing append-only evidence bound to package/harness/image-digest/profile hashes (safe statuses and output hashes only) — evaluation is activation-neutral and adds no general execution path. Executable activation (ADR-073) is gated by a digest-bound A5 approval in the shared approvals table, proposed only against current passed T2 evidence and bound to package ID/hash, skill/version, requested/effective capabilities, grant-state hash, evaluation profile (image/seccomp/harness/validator/sandbox), policy decision/version/hash, explicit agent requester and short expiry; decisions and activation recheck all bound context, expiry, digest and policy, invalidate stale approvals with content-free audit events, and atomically consume the approval plus update only the global version pointer (ADR-074 adds explicit bounded T2 invocation with hash-only start/terminal records, filtered disposable project copy, A5-capped executable grants and execution_unverified recovery; reserved capabilities and host writes remain denied). Built-in declarative skills (ADR-072) are permissionless instructions-only resources pinned by SHA-256 and validated through the package rules; explicit selection adds bounded redacted guidance only to the in-memory model request while preserving consent, gateway, policy, tool-registry, effective-capability and proposal boundaries. Append-only `skill_invocations` start/terminal records are audit-atomic, contain only safe IDs/hashes/counts/timestamps/status/reason codes, block on broken chain/audit failure, and never auto-retry interrupted/cancelled/failed runs |
| SEC-09 | Approval bound to action + args + diff hash, single use, TTL; A5 executable-skill activation bound to exact package/eval/profile/permission/grant/policy digest and expiry | Approval replay/scope creep, stale authorization | Approval state tests |
| SEC-10 | Hash-chained audit, append-only triggers | Audit tampering | Chain verification test |
| SEC-11 | Loopback bind, bearer token, Host/Origin checks | Local web attack, DNS rebinding | Integration tests |
| SEC-12 | Lockfiles, pinned actions, SBOM, advisory scan | Supply chain | CI |
| SEC-13 | Provider consent + egress record + classification ceiling | Unconsented model egress | Egress ledger test |
| SEC-14 | Backup, restore verification, integrity check | Data loss, silent corruption | Restore drill |
| SEC-15 | Privacy suite and release gate | Private data publication | CI + release checklist |
| SEC-16 | Structured logs with redaction and correlation IDs | Log leakage | Log inspection test |
| SEC-17 | Fail-closed configuration validation | Misconfiguration | Startup tests |

## 6. Isolation Model

| Tier | Mechanism | Blocks | Does not block |
|---|---|---|---|
| T0 | In-process pure functions, no I/O | Side effects by construction | CPU/memory exhaustion (bounded by limits) |
| T1 | Subprocess, explicit cwd, scrubbed env, no shell, timeout, output cap, process-group kill | Accidental writes outside cwd, shell injection, runaway output | A determined process with user rights (especially Windows) |
| T2 | Linux container: non-root, read-only rootfs and project copy, no network, dropped capabilities, no-new-privileges, seccomp, CPU/memory/PID limits, bounded output, disposable workspace and forced cleanup | Filesystem escape, network egress, privilege escalation, host secret exposure | Kernel vulnerabilities, container daemon compromise, a daemon-accessible local attacker |

Rules:

- Scanners and test runners default to T1 with a command profile; T2 is used when the tool is untrusted or the project is untrusted.
- **On Windows, T1 is explicitly not a security boundary** (ADR-009). Executable community skills require T2 or are refused.
- A T2 run mounts only a filtered disposable copy of the project path needed, read-only unless the specific profile requires a writable workspace copy, which is discarded after the run; secrets, `.git`, `.eis`, backups and runtime database files are excluded.
- Environment is an application-declared allowlist of non-secret keys with capped values; no host tokens, SSH agent or cloud credentials are passed. No image, mount or isolation flag comes from a model or caller.
- T2 is available only after a Linux container probe demonstrates every required protection; otherwise the gateway refuses with `isolation_unavailable`. On Windows the probe cannot demonstrate Linux-container protections, so T2 stays unavailable.

**Implementation status (ADR-044).** `eis.core.sandbox.SandboxBackend` is a two-method interface implemented by `LinuxContainerBackend`. `ExecutionGateway` routes T2 profiles and untrusted projects to it only after the existing policy and audit gates; the container argv is fixed, uses an immutable image digest and an application-supplied seccomp profile, and never mounts the host Docker socket, EIS data dir or other project roots. T1 remains a same-user subprocess with no security-boundary claim on Windows.
- Output is streamed into a bounded buffer; excess is truncated with a marker and the truncation is recorded.

## 7. Secret Handling

Pipeline: **detect → classify → redact → store reference → audit**.

**Implemented M1 subset (2026-11-27):** `eis.core.redaction.redact_text` applies narrow, deterministic rules for bearer/basic tokens, JWTs, PEM private-key blocks and headers, common API-key prefixes, environment-style assignments and credential-bearing URLs. `ModelGateway` redacts the complete provider request immediately before transport, so every adapter receives the redacted copy; the runtime also redacts goals, tool-call echoes, tool feedback and display previews. `eis.core.structured_logging` rejects credential-shaped field names, redacts string values before allowlisting them, and drops values that change under redaction. Audit records remain content-free, and provider-supplied finish reasons/request IDs are bounded and rejected when credential-shaped. This is not complete secret detection: novel, encoded, split, truncated or otherwise unusual secrets can pass. C3 classification remains the primary control; the authenticated runtime API is implemented, while broader ingest/persistence classification coverage remains pending.

| Stage | Action |
|---|---|
| Ingest | Scan repository files, env dumps, logs and tool output with pattern rules and Gitleaks when available |
| Classify | Mark findings C3; never enter model context, DB text columns, audit payloads or reports |
| Redact | Replace with `<SECRET:type:hash8>`; keep mapping in memory for the operation only |
| Persist | Store only the redacted form and a detection record (type, location hash, rule) |
| Egress | Second-pass scan; block on any remaining C3 match |
| Audit | Record detection counts and policy outcome, never values |

Limitations: pattern redaction is heuristic and narrow. It can miss novel, encoded, split or truncated secrets, and it can over-redact credential-shaped ordinary text. Therefore C3 data is *blocked by classification* from model context, not merely filtered. High-entropy false positives are reported as warnings, not silently dropped. No regex rule set substitutes for classification, consent and the provider trust decision.

### 7.1 M2 project discovery and walking

`eis.core.repo_walker` is the first M2 discovery slice. It accepts only a project ID and resolves the root through the durable `ProjectRootRepository`; no caller or model supplies a filesystem path. It lists metadata through `safe_access.list_directory` and verifies the root identity before and after the scan. Symlinks and junctions are skipped fail-closed by the safe-access layer, so a link cannot redirect the walk outside the registered root. The walker never calls `read_file`: source contents are not read, returned or persisted.

Default exclusions cover `.git` internals, `.eis`, common secret directories/names, `.env*`, binary/secret suffixes and common cache/build outputs. Per-invocation name or relative-path globs are additive and matched case-insensitively. Deterministic limits cover admitted file count, maximum depth, total admitted file size and a per-directory entry cap; an incomplete scan reports exactly one `limit_reason`. Results contain relative POSIX paths, sizes, counts, exclusion totals and case-fold collision groups only. Collisions are detected across admitted file and directory paths and reported as sorted path groups, never silently merged.

Residual risks: the documented Windows `safe_access` link/identity swap window still applies; a very wide flat directory can hit the per-directory cap and be reported incomplete; source stored behind skipped symlinks is not followed (safe but intentionally omitted); and scan results remain local metadata, not a content profile. Persisted labels, exclusions, scan timestamps and snapshots remain later M2 work. The local gated 50k walker benchmark met NFR-01 locally, and a hosted nightly benchmark (scheduled/manual only, secrets-free, result-only artifact; ADR-060) now provides runner-class evidence without putting timing gates in pull-request CI.

### 7.2 M2 Git metadata adapter

`eis.core.git_metadata` supplies bounded repository metadata for profiles. It accepts only a registered project ID, verifies the root before and after subprocess work, rejects a `.git` symlink/junction or special file, and requires a non-bare top level to equal the registered root. Git runs as a fixed no-shell argument vector with optional locks, fsmonitor, untracked cache, submodule summaries, automatic maintenance and automatic GC disabled, a scrubbed environment and discarded stderr. Only `rev-parse`, `symbolic-ref` and `status` forms are used; no remotes are queried and no caller/model arguments are accepted.

The adapter applies one overall timeout budget and a per-command output cap, kills the child on timeout/overflow, strictly decodes scalar metadata and fails closed with content-free codes. It returns only repository kind, a validated branch, current commit, detached state and aggregate working-tree counts. Commit messages, remote URLs/names, filenames, absolute paths and stderr are never returned. A linked worktree's regular `.git` file is resolved by Git itself; EIS does not walk that administrative directory. Metadata is computed in memory and not persisted in this slice.

### 7.3 M2 filename detector

`eis.core.repo_detector` consumes only admitted `WalkResult` paths. Languages use bounded extension/specific-filename rules; frameworks and build systems use only recognized manifest/config filenames. It does not read file contents, parse manifests, infer from directory names or Git metadata, run a package manager or use the network. Every detection returns sorted relative evidence paths, a rule ID, confidence from the `repo-detect-v1` rule set and explicit scan/detector truncation state. Case-collision groups are propagated and colliding paths are never merged. Mixed/conflicting signals are reported together; no primary winner is invented.

These are evidence-based heuristics, not guaranteed build/runtime truth: a manifest may be stale or unused, extensions can mislead, and excluded or truncated scans can omit evidence. The CLI prints counts/rules/confidence only, not evidence paths. Results are in-memory and unpersisted in this slice.

### 7.4 M2 manifest parser allowlist

`eis.core.repo_manifests` opens only walker-admitted files named `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock` or `go.mod`, through `safe_access.read_file` under the registered identity. Per-file, total-byte, count, dependency and overall-time limits are enforced before parsing; oversized files are not read. Standard JSON/TOML parsers (with duplicate-key rejection for JSON) and strict line subsets for `go.mod`/`requirements.txt` reject malformed, deeply nested, invalid-UTF-8, duplicate-key, unsupported-version and invalid-dependency inputs with content-free codes.

Results contain validated dependency names/versions, fixed field names, relative provenance and content hashes only. Scripts, URLs, raw text, absolute paths and credentials are never extracted. A listed dependency does not prove installation or reproducibility. Results are in-memory and unpersisted in this slice.

### 7.5 M2 persisted settings and scan snapshots

Migration `0011_project_scan_history` adds per-project settings (validated labels/exclusions JSON with version/timestamps) and `project_snapshots` (scan ID, project ID, root SHA/identity hashes, lifecycle status, timestamps, component versions, configuration hash, bounded summary JSON/hash and truncation state). Snapshot rows are append-only: deletes abort and content columns are trigger-immutable; only `current -> superseded` and `current -> stale` lifecycle transitions are allowed, with at most one current row per project.

Settings updates, snapshot creation/supersession and stale transitions write content-free audit-chain events in the same immediate transactions and fail closed on audit failure. Changing settings marks the current snapshot stale (`configuration_changed`); root removal marks it stale (`root_removed`) atomically; listing/reading reconciles missing/unavailable/replaced roots. Summaries contain counts, detection/manifest summaries and relative manifest provenance only — no source contents, raw manifests, scripts, absolute roots, remote URLs or credentials. Labels/exclusions are stored as user data but audit payloads and default CLI output contain counts/versions/hashes, never values. Retention/purge policy for snapshots remains later M2 work; history is never silently deleted by this slice.

### 7.6 M2 durable profiles

Profiles are derived only from stored snapshot summaries — profile reads never rescan or reread project files. Each profile binds project/snapshot IDs, root/config/summary hashes and component versions to a deterministic profile hash, and stores only validated normalized fields, bounded relative evidence paths and content-free hashes. Profile rows are trigger-immutable and append-only for content; only lifecycle transitions (`current -> superseded/stale`) are allowed, with at most one current profile per project.

A truncated/incomplete source scan yields a `partial`, low-confidence profile, never a complete claim. Snapshot supersession, settings/configuration changes and root removal/replacement mark profiles stale in the same audit transactions as the underlying change; reads reconcile the current profile before returning it. Audit payloads and default CLI output contain hashes/status/counts only; evidence paths print only with an explicit `--evidence` option and remain relative/bounded. Retention/purge policy remains later M2 work; this slice never deletes profile history.

### 7.7 M2 retention and tombstone purge

Retention is opt-in only: an explicit project ID, an explicit cutoff/age and (for the CLI) `--confirm-purge` are required. Preview is read-only and reports counts and eligible age ranges only. Purge deletes only superseded/stale snapshots/profiles strictly older than the cutoff, never current rows and never a snapshot still referenced by a retained profile (or a row referenced via `superseded_by`). Conditional delete triggers require a same-transaction tombstone; tombstones permanently preserve record IDs/hashes/status/timestamps/cutoff/batch, and one content-free audit event records the batch atomically — audit failure rolls back tombstones and deletions together. Settings, roots, audit-chain events and unrelated projects are untouched. Purged bodies are not recoverable from the database; backup before purge if recovery is required. No scheduler or automatic purge exists.

### 7.8 M2 incremental rescan

Incremental rescans are explicit and registered-ID only (`eis project scan --incremental`); no caller/model-supplied root is accepted and no scheduler exists. A fresh bounded walk (same file/depth/byte/entry limits, exclusions, symlink/junction skipping and case-collision reporting as a full scan) is ground truth for additions/removals/renames — timestamps are never trusted and no excluded or out-of-root file is read. Allowlisted manifests are read only through `safe_access` under the parser's per-file caps and hashed; a baseline parse is reused only on an exact SHA-256 match with identical configuration hash, component versions, root SHA/identity and a current, non-truncated baseline whose stored summary hash re-verifies. Every other case (stale/superseded/missing baseline, config/version/root change, parser-limit growth, size change during reads) falls back to the exact full-scan path, so results equal a full rescan. Recording uses the existing transactional snapshot lifecycle with content-free audit events; audit failure leaves no partial state, historical snapshots/profiles are preserved (bound profiles go stale), and retention tombstone protections are not weakened.

### 7.9 M3 incident knowledge (foundation)

Incident text (title, symptoms, captured errors, root cause, proposed solution) is classified private local data and untrusted input: it is normalized deterministically (incident-norm-v1), bounded, stored only in the local SQLite database, and never executed. Safe metadata — IDs, registered project ID (never a root path; unregistered projects are rejected at capture), state, signature/normalization versions, hashes, timestamps, creator/verifier codes and field lengths — is the only content written to audit payloads or printed by default CLI output; stored text is shown only with explicit `show --text` and is not sent to any provider in this slice (no FTS indexing yet, so nothing is indexed either). Signatures are versioned and cover normalized signal fields only; unknown versions fail closed. Capture always starts `hypothesised`; `verified` requires an appended verification row (run-based methods require an evidence hash) in the same audit transaction — broken chains or failing audit sinks roll back with no partial state. Users must not paste secrets into incident text; no redaction completeness is claimed. The local FTS5 index (migration 0015, ADR-062) indexes only those five private text columns inside the same local database (shadow tables inherit the sensitivity; backups likewise): queries never leave the machine, are never persisted/audited/logged, use a literal-term grammar with operators/quotes rejected and parameterized SQL, and are bounded (512 chars/16 terms, 5-second deadline, ≤100 results). `--project` is a strict filter (unscoped search is the documented local cross-project mode); results expose metadata + rank only. Missing/corrupt indexes fail closed with content-free codes. ECS scores (ADR-063) are computed only from recorded verification/provenance facts and explicit caller-asserted applicability context: hashes never imply artifact/tool-output evidence, evidence quality conservatively stays at user-statement until such provenance exists, and `verified` with V<1.0 is rejected. Persisted score rows and their audit events contain only components, versions, hashes, basis enums and safe boolean/count facts — never incident text. Retrieval (ADR-064) is read-only local computation: queries are never persisted/audited/logged or sent anywhere, candidate text never enters output (metadata + ranks + ECS breakdown only), project scope is enforced in SQL for every source, and applicability is asserted via explicit/profile-derived context — never inferred from incident prose — with excluded candidates counted by code. Reuse assessments (ADR-065) compare only profile-evidenced dimensions, hash rather than store/print the source solution, fail closed on missing/stale/partial profiles, and label every verdict a hypothesis requiring new verification; assessment rows/audit payloads contain IDs, hashes, verdicts and dimension tokens only. The optional PAM adapter (ADR-066) is disabled by default and consent-gated (durable `pam` C2 consent via the existing gate; C3 never sent): queries leave the machine only on explicit retrieval opt-in, responses are strict-schema validated with snippets discarded, transport is bounded (timeout/retry/caps/circuit breaker), remote candidates are untrusted and scope-rechecked, and failures fall back to local results with safe notices — no URLs, tokens, queries or response bodies in logs/audit/errors/output. The Obsidian projection (ADR-067) is one-way and vault-confined: explicit vault + `EIS/` boundary with link/traversal/replacement rejection, metadata-only notes (no private text/errors/solutions/queries/roots), drift refusal without per-file confirmation, archive-instead-of-delete, atomic writes, and audit/store failure leaving no partial note or metadata.

## 8. Prompt-Injection Resistance (defence in depth)

1. **Authority separation.** The model has no capability; it emits intents that policy evaluates.
2. **Structural delimiting.** Untrusted content is wrapped with source, path and commit, and the system prompt states that it is data.
3. **Tool gating.** A successful injection still cannot call an unregistered tool, exceed a capability or write without approval.
4. **Path binding.** Tools accept project IDs and relative paths; the gateway resolves them. The model cannot name arbitrary absolute paths.
5. **Output validation.** Tool output is schema-validated and size-capped before re-entering context.
6. **Detection and telemetry.** Injection patterns produce a `security.injection_suspected` event; repeated attempts raise the task's risk level and require approval for the next side effect.
7. **No secret context.** There is nothing valuable to exfiltrate from the prompt because C3 never enters it.

Residual risk: a model can still be persuaded to *propose* a harmful action. The controls ensure the proposal cannot execute without deterministic authorisation.

## 9. Network Egress

| Destination | Default | Control |
|---|---|---|
| Loopback model runtime (Ollama) | Allowed | Local only, no consent needed |
| Configured external provider (OpenCode/OpenAI/Gemini/Anthropic/xAI) | Denied | Explicit provider config, scoped consent, HTTPS except loopback, no key logging |
| Configured cloud model | Denied | Consent record + per-call classification check |
| Git remote (fetch/push) | Denied | User-initiated, credential from environment/keyring, audited |
| Scanner signature update | Denied | Explicit user action |
| Skill registry | Denied | Explicit install/update |
| MCP remote server | Denied | Per-server allowlist entry |
| Telemetry | Never | Not implemented |

DNS resolution is not a proxy for authorisation; destinations are matched on scheme, host and port. Redirects across hosts are re-evaluated.

## 10. Supply Chain

- Python: `uv.lock`, hashes, `pip-audit`/OSV scan, licence check.
- Node: `package-lock.json`, `npm audit`, pinned GitHub Actions by commit SHA.
- Containers: digest-pinned base images, Trivy scan, non-root, no `latest`.
- Releases: SBOM (CycloneDX), SHA-256 checksums, signed tag (Sigstore optional), reproducible build instructions.
- Skills: content hash, provenance, signature optional but required for "verified publisher" status.

## 11. Model Provider Controls

- Provider configuration is explicit; no auto-detection that could silently send data.
- Consent records name provider, endpoint, data classes and expiry; revocation takes effect on the next call.
- Request payloads carry only the minimum context; full repository dumps are prohibited.
- Responses are untrusted, schema-validated and never executed.
- Provider errors are recorded without prompt content by default (hash + token counts only). Adapters never echo response bodies, and unexpected adapter failures are replaced by a fixed sanitized error with no cause chain.

**Implementation status (2026-11-27).** Consent, provider-egress/model-call, policy, approval, execution and session/task events are hash chained; projection rows commit with their chain event and failures block sensitive work. A tested `AuditAnchorSink` interface creates content-free checkpoints of verified chain prefixes with strict sequence/hash binding, idempotent retries and fail-closed verification. An optional S3 Object Lock adapter stores the canonical content-free checkpoint in a pre-existing, versioned, Object Lock enabled bucket with explicit COMPLIANCE or GOVERNANCE mode and an operator-chosen duration; it verifies the exact version, body digest, mode and retain-until date before accepting a receipt and never creates a bucket or handles credentials. Its tests use mocked AWS clients only; no real external bucket is configured or independently verified, so external anchoring remains **unverified**. A local anchor event is only a receipt/reference, not the external copy. A3 project writes are digest-bound, short-lived and single-use; execution rechecks policy, root and target hashes, backs up the original and atomically replaces it. Strict bounded task/plan envelopes expose four read-only tools and one optional final task-bound write-proposal step. The model cannot authorize or execute. Task, plan and proposal step enter approval-wait atomically; successful execution evidence completes them, and rejection fails them atomically. Explicit plan recovery retries only interrupted read-only work after policy/session/root checks; a consumed approval without successful execution evidence fails closed as `execution_unverified` and is never repeated or completed. Provider-egress redaction covers bearer/basic tokens, JWTs, PEM blocks/headers, common API-key prefixes, prefixed assignments and credential-bearing URLs, and is applied to the complete provider request before transport; structured logs redact credential-shaped values and reject credential-shaped field names, and audit metadata is sanitized. This remains pattern-based defense in depth, not comprehensive scanning. T2 uses a fail-closed Linux-container backend; a dedicated Ubuntu job now probes the real backend with a digest-pinned image and checked-in seccomp profile, demonstrating no network, read-only root/workspace, non-root user, zero effective capabilities, no-new-privileges, seccomp, cgroup limits, output/timeout caps, disposable workspace and cleanup. This is point-in-time runner evidence, not protection against a compromised runner or kernel; T1 is not a Windows boundary. Authenticated runtime API and human-review continuation are implemented; delegation and a configured external anchor backend remain unverified/unimplemented. Built-in declarative skill guidance (ADR-072) is bounded, redacted and non-authoritative, and invocation records are append-only/audit-atomic with hashes and counts only (no prompt, response, instruction or tool-result text), fail closed on audit/chain failure and never silently retry. Executable skill activation uses the shared approvals A5 gate (ADR-073): current passed T2 evidence and exact package/capability/grant/policy/profile bindings are rechecked at approval and activation, stale/expired/revoked approvals fail closed. Explicit executable invocation (ADR-074) rechecks evaluation/A5/pointer/A5-capped unexpired grants/policy before running the fixed trusted T2 harness on a filtered disposable project copy; output is untrusted and only hash-only start/terminal records are stored, uncertain runs become execution_unverified without automatic retry, and reserved capabilities/host writes remain denied. A bounded read-only skill inspection API (2026-12-17) exposes safe summaries only and performs no mutation or runtime work. The M5 first slice (ADR-077) adds immutable versioned specialist role configurations whose permitted capabilities are intersected with the caller's effective capabilities and the policy ceiling, with wildcard/reserved/user-delegated capabilities rejected and strict typed delegation contracts that treat specialist output as untrusted bounded data (facts require evidence references, hypotheses require uncertainty labels, depth is capped at 1 and usage is budget-checked). Explicit depth-1 delegation now runs one specialist through the same gateway/consent/redaction path after re-resolving permissions and a recorded policy allow, and persists only append-only, content-free start/terminal records with atomic audit; interrupted runs require explicit recovery and are never resent (ADR-078). Primary synthesis reads only hash-verified stored results, merges evidence with provenance, preserves conflicts and dissent, never promotes hypotheses, and records append-only audit-atomic lifecycle metadata without statements or model output (ADR-079). Opt-in task review (`eis ask --delegate`) reuses delegation and synthesis with a real authorized local evidence resolver, role budgets and rechecked policy/consent/capabilities; existing records are never reissued and running orphans require explicit recovery (ADR-080). Six-role selection is deterministic and goal-only under one total review budget, and append-only task links to delegation/synthesis records are validated against the record's own task binding and audited atomically (ADR-081). The review timeline is read-only, task-scoped, evidence-authorized and metadata-only by default, with conflicts and dissent preserved as unresolved (ADR-082). M5 software acceptance is passed (M5_ACCEPTANCE_MATRIX.md); dashboard/UI work is M10. A bounded read-only integrity monitor now checks the chain, required references, optional database constraints and optional external anchor receipts, and gates approval decision/execution before side effects without automatic repair (ADR-083). Verified backups use the SQLite backup API and a SHA-256 manifest, accept only after integrity/foreign-key/chain checks, and restore only into a new confirmed destination with atomic staging and no chain repair (ADR-084). Provider and PAM egress now pass one shared default-deny authorizer (explicit destination, data-class consent with C3 always denied, recorded policy, resolved-address validation, pinned connection, bounded response) whose decisions and outcomes are recorded content-free in an append-only audited ledger (ADR-085). Verification scanners (Gitleaks, Semgrep) run only digest-pinned binaries and approved rules from private staged copies through the execution gateway, normalize bounded output into secret-free findings, and record append-only audited runs where errors or incomplete coverage cannot pass (ADR-089/ADR-090). OSV-Scanner dependency verification pins both the binary and the local vulnerability database by digest, stages both privately, runs offline with no downloads or installation, and discloses database freshness, unsupported ecosystems and incomplete coverage (ADR-091). Trivy filesystem scanning uses the same pinned-binary/local-database staging and offline controls, with no image or registry access (ADR-092). Python test verification uses the same gateway with a digest-approved interpreter kept in place for its stdlib, a fixed isolated pytest profile, a fresh confined JUnit report and count-only persistence (ADR-093). Node.js test verification reuses the same approved-executable, confined JUnit and count-only ledger controls with the built-in test runner (ADR-094). Java verification runs an approved JUnit launcher and aggregates only confined, fresh, flat report files under strict bounds (ADR-095). Flutter test verification pins the approved SDK executable, requires T2 isolation with a disposable writable workspace, runs fixed offline `--machine --no-pub` arguments and validates bounded protocol 0.1.1/0.1.2 event streams before persisting count-only results (ADR-096). Container-build verification pins the engine executable, Dockerfile digest and base image digest, runs a fixed `--pull=false --network=none --no-cache` build through the gateway and accepts only a bounded canonical image ID as evidence (ADR-097). Security/readiness reports derive states strictly from append-only verification runs and active accepted risks, while export preview is metadata-only and refuses real export without approval (ADR-098). Accepted risks are append-only, policy-gated and expiring with content-free audit (ADR-099). Controlled skill evolution classifies candidates from content hashes, blocks permission/executable/policy expansion from auto-activation, applies Wilson non-inferiority and hard critical-failure gates, and enforces freeze/kill-switch controls (ADR-100). The evolution watchdog rolls back on regression or missing observation, restoring the recorded prior pointer or disabling the skill (ADR-101). Automation jobs run only under a recorded `automation.run` policy allow with idempotent leases, bounded retries, default-deny local executor actions, idempotent event triggers, bounded templates and a mandatory approval pause before any `write` action that cannot be auto-resumed (ADR-102). T1 termination now escalates boundedly over the process tree and reports cleanup failures without changing fixed argv, environment scrubbing, output caps or approval binding (ADR-086). The chain is tamper-evident, not tamper-proof. Dashboard API parity exposes only content-free metadata over bearer-authenticated loopback routes with strict query validation, bounded activity timeline and SSE (ADR-103). The React/Vite static dashboard is served from packaged resources with strict CSP, path-traversal rejection, loopback TrustedHost, memory-only token and Authorization-header SSE (no token in URL or browser storage); root registration and private knowledge stay CLI-only (ADR-104).

## 12. Local API and Dashboard

- Bind `127.0.0.1`; refuse `0.0.0.0` unless an explicit, warned configuration is set.
- Generate a 256-bit token at first run; file permissions user-only; rotate command available.
- Validate `Host` against an allowlist (`127.0.0.1`, `localhost`, configured port) to defeat DNS rebinding.
- Validate `Origin` for state-changing requests; no wildcard CORS.
- Same-site cookies are not used for API auth; the token is sent in an `Authorization` header by the SPA bootstrap.
- CSP, `X-Content-Type-Options`, `Referrer-Policy` and frame denial on dashboard responses.
- No directory listing; artifact download requires an authorised, classification-checked request.

## 13. Audit and Evidence Integrity

- `audit_events` is append-only via the repository API and database triggers.
- Each event includes a stable ID, sequence, actor, event type, subject, decision, timestamp, content-free payload and `prev_hash`.
- `hash = SHA-256(prev_hash || canonical event JSON)`; genesis is 64 zeros. Verification recomputes from sequence 1, checks continuity and reports the first mismatch.
- Chained boundaries: every session/task lifecycle transition, every service-evaluated policy decision (allow, explicit deny and default deny), consent grant/revoke, every egress allow/deny and model-call outcome, approval request/grant/reject/consume, execution started/completed/failed, project-root registration/removal, and read-only tool invocation denied/started/completed/failed. Policy decisions, root changes and tool invocation starts are recorded before their respective operation proceeds.
- `PolicyService` is the audited boundary; direct `PolicyEngine` evaluation remains pure and unaudited. Policy payloads omit context attributes/task IDs and reject absolute or drive-letter paths.
- Approval chain payloads contain identifiers, hashes and expiry only; private diff/content stays in the local approvals table and rejection notes are hashed in the chain.
- Tool audit payloads contain invocation/task IDs, tool name, project ID, policy decision ID, hashes, status, byte count and sanitized error codes only. They omit raw arguments, file contents, raw Git output and absolute paths. Root registration events contain the project ID, canonical-path SHA-256 and identity hash only.
- `eis audit verify` runs on demand. An integrity failure blocks further appends, approval decisions, execution and read-only tools; the dispatcher relies on verified chain appends before work.
- Daily anchor: SHA-256 of the latest verified chain prefix, submitted through `AuditAnchorSink` to an independently controlled external service. The interface, a fake-backed test suite and an optional S3 Object Lock adapter are implemented. The adapter requires a pre-existing bucket with versioning and Object Lock enabled, explicit COMPLIANCE or GOVERNANCE mode and an explicit retention duration, verifies the exact object version/digest/mode/retain-until date, and fails closed on missing or insufficient retention. No real bucket is configured or verified; the adapter tests use mocked AWS clients and are not independent-retention evidence. A local event/file is a receipt, not the external copy.
- COMPLIANCE retention cannot be shortened or deleted before expiry by any user, including the AWS account root user; the only early removal is deleting the account. GOVERNANCE retention can be bypassed by a principal with `s3:BypassGovernanceRetention`, so it is weaker and must not be granted to any role able to assume the sink principal. The adapter never requests a bypass.
- Evidence artifacts are content-addressed; a manifest records size and hash.
- This is tamper evidence, not tamper-proof storage. A privileged database actor can drop triggers and rewrite or truncate the chain; tail truncation is undetectable without the external anchor.

## 14. Backup, Recovery and Incident Response

| Scenario | Response |
|---|---|
| Corrupt database | Restore last verified backup; replay outbox not possible beyond backup point; record gap |
| Lost artifact | Mark referencing claims `unverified`; do not silently continue |
| Audit mismatch | Block writes/approvals; preserve state; require operator review |
| Suspected secret exposure | Rotate secret, purge affected artifacts, record incident, notify user |
| Malicious skill detected | Revoke version, quarantine package, roll back executions if possible, audit |
| Unconsented egress detected | Disable provider, preserve evidence, notify user |

A local incident record is created for every security event above. There is no automatic external reporting.

## 15. Secure Defaults

- Local model only; no cloud provider configured.
- No network egress except loopback model.
- No project roots configured; the user must register them explicitly with the local CLI.
- Default policy has no rules; reads and Git remain denied until an explicit policy file allows exact resources.
- Community skills disabled; declarative built-ins only.
- Automation disabled until the user enables a schedule.
- Destructive capability requires approval and is disabled by default.
- Verification tools must be detected; missing tools are `unavailable`.

## 16. Security Testing Requirements

| Suite | Minimum cases | Gate |
|---|---|---|
| Policy decision table | 100% of capabilities × allow/deny/approval | PR |
| Path escape corpus | traversal, symlink, junction, UNC, case-insensitive collisions, moved/replaced roots, file swap during read | PR |
| Command injection corpus | shell metacharacters, argument confusion, env expansion | PR |
| Prompt-injection repository corpus | instructions in README, code comments, issues, filenames | PR |
| Secret redaction corpus | 20+ secret types, high-entropy false positives | PR |
| Approval binding | argument mutation, diff mutation, replay, expiry | PR |
| Sandbox limits | timeout, memory, output flood, fork bomb (T2) | Nightly |
| Egress | unconsented provider, redirect, DNS rebinding | PR |
| Audit chain | mutation, deletion, reordering | PR |

## 17. Residual Risks (accepted, documented)

1. A compromised host with the user's rights can read runtime data and the API token.
2. T1 on Windows is a reliability boundary, not a security boundary.
3. Redaction can miss a novel secret format; classification limits the blast radius.
4. A local model can be manipulated by content; policy prevents execution, not bad advice.
5. Docker daemon compromise defeats T2 isolation.
6. Audit chains detect tampering but cannot prevent a privileged actor from rewriting the whole chain. An external sink only helps if it independently retains the checkpoint; the optional S3 adapter is mocked-tested only, GOVERNANCE mode is bypassable with `s3:BypassGovernanceRetention`, and COMPLIANCE protection ends if the AWS account or encryption keys are lost.
7. Supply-chain compromise of a pinned dependency remains possible until an advisory is published.
8. Windows has no standard-library root-directory-relative open; a local actor who can replace a path component during the narrow check/open window may evade the identity comparison. POSIX descriptor walks do not have this specific gap.
9. Root replacement detection depends on stable filesystem `st_dev`/`st_ino` values; filesystems that report zero or unstable identities weaken it.

Each risk has an owner, a review date and a compensating control in the threat model.

## 18. Acceptance Criteria

1. Every control SEC-01…SEC-17 has an automated test or a documented manual check with evidence.
2. No route or module can reach `subprocess`, raw network or project files outside the gateway (static gate).
3. A red-team corpus of 50+ attack cases produces zero unauthorised writes and zero unconsented egress.
4. The integrity check detects a mutated audit row and blocks approvals.
5. Secret corpus produces zero literal secret occurrences in logs, artifacts, reports and model payloads.
