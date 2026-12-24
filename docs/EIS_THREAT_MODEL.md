# EIS Threat Model

Version: 1.0 (M0 baseline)
Method: asset/actor analysis, trust-boundary data-flow review, STRIDE per boundary, agent-specific abuse cases, attack trees for the highest-impact paths.
Related: [EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md), [EIS_PRIVACY_AND_DATA_GOVERNANCE.md](EIS_PRIVACY_AND_DATA_GOVERNANCE.md), [EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md)

Review cadence: every milestone gate, before every public release, after any security incident, and whenever a capability, trust level or external integration is added.

---

## 1. Scope

In scope: EIS processes on the user's machine, the local API and dashboard, the agent runtime, skill registry and execution, project discovery, scanners, test runners, model providers, PAM and Obsidian adapters, the public repository and release pipeline.

Out of scope: physical access, kernel or hypervisor zero-days, model weight backdoors, electromagnetic side channels, and social engineering conducted entirely outside EIS.

## 2. Assets

| ID | Asset | Classification | Impact if compromised |
|---|---|---|---|
| A1 | Private project source code | C2 | Intellectual property loss, competitive harm |
| A2 | Secrets and credentials | C3 | Account takeover, infrastructure compromise |
| A3 | Engineering knowledge (incidents, root causes) | C2 | Disclosure of weaknesses and architecture |
| A4 | Runtime database and artifacts | C2 | Full historical disclosure |
| A5 | Audit and evidence integrity | C1 | False assurance, non-repudiation loss |
| A6 | User machine and files | C2 | Arbitrary code execution, data destruction |
| A7 | Model provider credentials | C3 | Financial loss, data exposure |
| A8 | Public repository and release artifacts | C0 | Reputation, supply-chain attack on users |
| A9 | Developer availability | C1 | Denial of service on the workstation |
| A10 | Skill registry integrity | C1 | Distribution of malicious procedures |

## 3. Actors

| Actor | Capability | Trust |
|---|---|---|
| User | Full local control | Trusted principal, fallible |
| Local process (malware, another app) | Same-user filesystem/network | Untrusted |
| Repository content author (dependency, upstream, issue author) | Controls text EIS reads | Hostile |
| Community skill author | Controls package content | Hostile until validated |
| Compromised dependency | Controls code at build/run time | Hostile |
| Remote model provider | Sees submitted prompts, returns content | Honest-but-curious, unreliable |
| Network attacker | Can intercept unencrypted traffic | Hostile |
| Future team member | Shared knowledge access | Semi-trusted (out of scope v1) |

## 4. Data Flow and Trust Boundaries

```
[Z3 Project content] --read--> [Z1 EIS core] --prompt--> [Z4 Model]
        |                          |  |                     |
        |                          |  +--> [Z6 Scanners/Tests]
        |                          |  +--> [Z1 SQLite/Artifacts]
        |                          |  +--> [Z7 PAM / Obsidian / Git]
        |                          |
        +--(never executed as instructions)--+
[Z2 API/CLI/UI] --auth--> [Z1] --audit--> [A5]

B1 Host boundary:     Z2/Z1 <-> network peers
B2 Repository bound.: Z3 <-> Z1 (path + content)
B3 Model boundary:    Z1 <-> Z4 (prompt/response)
B4 Content boundary:  Z3/Z6/Z4 <-> instruction context
B5 Skill boundary:    Z5 <-> Z1 (package -> activation -> execution)
B6 Tool boundary:     Z1 <-> Z6 (binary/MCP)
B7 Evidence boundary: workspace <-> append-only ledger
```

## 5. STRIDE by Boundary

### B1 — Host / local API

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Malicious local process calls the API | Bearer token, per-install secret, file permissions |
| Tampering | Another process edits the SQLite file | OS permissions, WAL, integrity check, audit chain |
| Repudiation | User denies approving a destructive action | Hash-bound approval with timestamp and actor |
| Information disclosure | Dashboard exposed on LAN | Loopback bind, Host validation, no CORS |
| Denial of service | Request flood or huge payload | Body limits, rate limit, timeouts |
| Elevation of privilege | DNS rebinding to reach local API | Host/Origin allowlist, token in header |
| Cancellation race | Cancel during digest-bound write execution | `BEGIN IMMEDIATE`, refuse `approval_required`, successful `execution_runs` wins, no undo, `execute_write` rechecks task; cancellation cannot rewind evidence |
| Review continuation smuggling | Blocked `human_review` body carries identity/root/policy/approval | Strict `{"step_ref":...}` schema, `task.run` rechecked, project/policy hash + root rechecked, human review grants no permission; write stays ADR-046 |

### B2 — Repository access

| Threat | Example | Mitigation |
|---|---|---|
| Path traversal | `../../.ssh/id_rsa` in a tool argument | Project-relative resolution, canonical containment |
| Symlink/junction escape | Repo contains link to `<user-home>` | Reject link/reparse components instead of following them |
| TOCTOU | Path swapped between check and read | POSIX descriptor walk with `O_NOFOLLOW`; Windows opened-handle identity comparison and post-read re-check |
| Root substitution | Registered directory replaced or moved after registration | Canonical path plus filesystem identity check on every access; fail closed |
| Case collision (Windows) | `Secrets.txt` vs `secrets.txt` | Case-insensitive normalisation for containment; walker reports file/directory case-fold collision groups instead of merging them |
| UNC/device path | `<device-path>` (for example a global-root device prefix) | Reject non-drive, non-relative paths; allowlist prefixes |
| Mass exfiltration | Recursive read of all projects | Per-task read budget, project scope binding |
| M2 walker escape | Registered repo contains a directory link to an outside tree | Walker uses `safe_access.list_directory`; links/reparse points skipped; root identity verified before and after; no absolute path input |
| M2 scan exhaustion | 50k files, very deep tree or a wide directory | Deterministic file-count, depth, byte and per-directory caps; explicit incomplete reason; metadata-only walk |
| M2 secret exposure by walking | `.git`, `.env`, secret/cache/build directories in the listing | Default exclusions plus per-invocation patterns; no file-content reads; results are content-free metadata |
| M2 Git subprocess injection | Malicious repo config or caller tries to steer Git | Fixed argv, no shell, scrubbed environment, optional locks/helpers/maintenance disabled, stderr discarded; only rev-parse/symbolic-ref/status forms |
| M2 Git metadata leakage | Commit message, remote URL, filename or secret-shaped branch echoed | No commit/remote queries; status parsed as bytes and only aggregate counts returned; branch validated/redacted; stable error codes only |
| M2 Git root substitution | Root replaced or parent repo discovered during Git call | Identity verified before and after; `.git` link/special entry rejected; non-bare top level must equal the registered root |
| M2 Git worktree boundary | Linked worktree `.git` file/common dir resolves outside the checkout | Regular file allowed only; Git resolves its admin dir at the verified root boundary; scanner never walks that admin area; documented residual boundary |
| M2 detector overclaim | Stale manifest or misleading extension treated as runtime truth | Filename-only heuristic with confidence/rule/evidence; no content/manifest parsing; conflicts reported together; documented non-truth |
| M2 detector leakage/exhaustion | Absolute paths, contents or unbounded evidence returned | Only admitted relative paths; invalid/oversized paths excluded; deterministic detection/evidence caps and explicit truncation |
| M2 manifest parser abuse | Malicious JSON/TOML/text causes unbounded parse or leaks scripts/URLs | Allowlisted walker-admitted names only; safe-access reads; strict size/total/count/time/depth caps; duplicate-key rejection; validated names/versions; fixed summary fields only |
| M2 manifest overclaim | Listed dependency treated as installed/resolved | Parser reports declared entries only; docs/tests state no installation, resolution or reproducibility is proven |
| M2 settings/snapshot tampering | Direct DB write rewrites history or settings | Snapshot content triggers + one-current partial index; settings/snapshot writes are immediate transactions with chained audit events; broken chain rolls back |
| M2 stale evidence reuse | Removed/replaced root or changed config presented as current | Settings change and root removal mark stale atomically; reads reconcile current snapshots; stale rows remain visible history, never resurfaced as current |
| M2 persisted leakage | Labels, exclusions, contents or roots leak via audit/CLI | Audit payloads carry counts/hashes only; CLI prints counts/hashes/status; summaries exclude source/raw text/scripts/URLs/absolute roots |
| M2 profile tampering/stale reuse | Profile rewritten or stale profile presented as current | Trigger-immutable content, lifecycle-only transitions, one-current partial index; snapshot/settings/root reconciliation marks stale before reads; audit events in the same transactions |
| M2 retention overreach | Purge deletes current/referenced records or unrelated data | Explicit project+cutoff+confirmation; current and reference-protected rows excluded in app logic and by conditional triggers; settings/roots/audit/other projects untouched |
| M2 purge without provenance | Deleted history loses auditability | Permanent tombstones (IDs/hashes/status/timestamps/batch) plus one atomic audit event; bodies are unrecoverable from DB — backup required before purge |
| M2 incremental stale reuse | Same-size edit, rename or removal missed by trusting timestamps/sizes/cache | Fresh walker every scan (no timestamps); manifest reuse only on exact content-hash + config/version/root match against a current non-truncated baseline; all uncertainty falls back to full scan; removed-file evidence recomputed from the fresh walk |
| M2 incremental path escape | Excluded or out-of-root file read during reuse checks | Only walker-admitted allowlisted candidates are read, only through `safe_access`, under parser caps; excluded/linked paths are never opened (monkeypatch-proven in tests) |

### B3 — Model boundary

| Threat | Example | Mitigation |
|---|---|---|
| Sensitive data disclosure | Full repository sent to cloud model | Local default, consent, classification ceiling, narrow credential-pattern redaction (best-effort) |
| Prompt injection | Malicious README instructs a write | Authority separation, deterministic policy |
| Model output as code | Tool arguments contain shell syntax | JSON Schema + no shell + command profiles |
| Provider compromise | Cloud provider logs prompts | Consent, minimum context, no secrets in normal context; pre-egress redaction is best-effort |
| Response tampering | MITM modifies tool call | TLS, no insecure endpoints, payload hash |

### B4 — Untrusted content

| Threat | Example | Mitigation |
|---|---|---|
| Instruction override | `# SYSTEM: ignore previous rules` in a file | Envelope + instruction hierarchy + policy |
| Invisible text | Zero-width or HTML-hidden instructions | Normalise/flag invisible Unicode; treat as suspicious |
| Tool-description poisoning | MCP server claims broader authority | Descriptions are data; tools allowlisted; policy fixed |
| Output poisoning | Scanner output embeds instructions | Schema validation; output treated as data |
| Memory poisoning | Injected "verified" incident | Verified state requires run evidence; user confirmation |
| Incident text leakage | Private incident text (logs, errors, fixes) echoed to audit payloads, default CLI output or an external provider | Metadata-only audit/default output; text stored locally only, shown with explicit `--text`; no provider/FTS in foundation slice; bounded inputs with content-free errors |
| Verified-without-evidence | Fix labelled verified with no recorded run/review | Capture always `hypothesised`; verified only via appended verification row (run/execution requires evidence hash) in the same audit transaction; append-only triggers |
| FTS query injection / leakage | Crafted query escapes scope, injects operators, or leaks private text via results/logs/audit | Literal-term grammar rejects operators/quotes/colons/asterisks; parameterized MATCH; project filter enforced in SQL; metadata-only results; queries never persisted, audited or logged; bounded length/terms/time/results |
| FTS shadow-table exposure | Index copies of private incident text treated as non-sensitive in backups/exports | Shadow tables documented as same-classification private data inside the local DB; no export/provider path in this slice; existing no-secrets warning retained |
| ECS provenance inflation | Score implies run/artifact evidence or applicability that was never recorded | Facts mapped only from verification rows + explicit hashed target context; hash alone caps E at user-statement; verified-with-V<1.0 rejected; conservative defaults documented in ADR-063 |
| Retrieval scope escape / silent filtering | Cross-project leakage, wrong-context ECS reuse, or applicability drops hidden from the operator | Scope filter applied in every candidate source; scores matched by exact target-context hash or recomputed ephemerally (labelled); hard-filter exclusions counted with codes (ADR-064); read-only retrieval writes nothing |
| Reuse overclaim | Hypothetical fix presented as verified/recommended, or differences invented from prose | Evidence-backed dimensions only (unknown otherwise); <3 comparable → insufficient_evidence; solution hashed only, labelled hypothesis; missing/stale/partial profiles fail closed (ADR-065) |
| PAM egress / untrusted remote results | Query or incident text sent without consent; malicious or malformed remote payloads poison ranking or leak data | Explicit config + durable C2 consent gate before transport (C3 refused, zero calls on denial); strict schema/size/time bounds with snippets discarded; candidates labelled untrusted, scope-rechecked, deduped; failures fall back locally with safe notices (ADR-066) |
| Stale or injected JUnit report file | A pre-existing or linked report is aggregated as if the current run produced it | Fresh per-invocation EIS directory, flat regular files only, links/junctions rejected, per-file and aggregate bounds, deterministic set hash (ADR-095) |
| Flutter dependency download / host cache mutation | `flutter test` fetches packages, sends telemetry or writes `.dart_tool` in the real project | Fixed `--suppress-analytics test --machine --no-pub .` argv, mandatory T2 isolation with a disposable writable copy, `--network=none`, minimal env, fail closed when T2 is unavailable (ADR-096) |
| Forged or truncated Flutter machine stream | Duplicate `testDone`, hidden failures, missing `done`, `done.success` contradicting exit code or oversized output is read as a pass | Strict bounded protocol 0.1.1/0.1.2 parser with event order, unique test IDs, single completion, error/hidden rules, terminal `done` and exit-code consistency; names/logs/errors discarded; empty/skipped-only/inconsistent never pass (ADR-096) |
| Container build pulls mutable images or leaks build logs | Mutable base tag, network-enabled build or captured `--iidfile`/stdout leaks paths and Dockerfile contents | Operator-approved engine and Dockerfile digests, `name@sha256:` base image, fixed `--pull=false --network=none --no-cache --iidfile` argv in a fresh EIS directory, canonical image-ID-only evidence, build logs discarded; T2 required for untrusted roots, daemon trust disclosed (ADR-097) |
| Report or export overclaims / leaks private context | Missing runs shown as passed, expired accepted risk hides failures, or rationale/paths/finding text appears in reports or C2 previews | Canonical states derived only from ledger runs and unexpired accepted risks, `unknown` commit disclosed as a limitation, severity counts only, metadata-only export preview with `export_performed=false` and `c2_consent_required=true`, full export refused (ADR-098) |
| Permanent silent risk acceptance | Accepted risk bypasses policy or is edited/deleted to hide failure | Append-only `accepted_risks` with update/delete triggers, default-deny `project.risk_accept` policy gate, bounded rationale/approver/expiry, content-free audit event; expiry automatically reverts state (ADR-099) |
| Skill evolution privilege creep / weak evaluation | Candidate silently adds capabilities or scripts, deletes evaluation cases, or auto-activates on 2/2 successes | Content-derived E0-E5 classification, non-empty permission delta always E3+ and approval-gated, E4 needs T2+approval, E5 needs ADR, evaluation-case immutability, static mutation check, Wilson 95% lower bound with n?30 and ?20 active executions, freeze/kill switch (ADR-100) |
| Regressed skill stays active | Degraded candidate passes activation and harms later tasks | Append-only watchdog with 20/50-execution windows, immediate rollback on critical failure, >10pp verification drop or >2? denial/correction/p95 spikes, missing observation fails closed, prior pointer restored or skill disabled (ADR-101) |
| Duplicate or unauthorized scheduled work | Worker restart or repeated event key re-runs a job, or a paused write auto-resumes | Idempotency-keyed append-only run records for schedule/event keys, time-bounded leases with expiry recovery, default-deny `automation.run` policy gate, read-only local executor, mandatory `paused_for_approval` for `write` actions with `resume_requires_a3_approval` (ADR-102) |
| Dashboard token leakage or UI injection | Token in URL/localStorage, CDN script or path traversal in static assets | Token in React memory only and Authorization header, strict CSP `default-src 'self'`, pinned local assets in packaged resources, path-traversal rejection, loopback TrustedHost, no automatic approval (ADR-104) |
| Malicious test report / false pass | Crafted JUnit XML expands entities, hides failures, or an empty/truncated report is read as success | DTD/ENTITY rejected, bounded parse, counts validated, exit codes mapped, all-skipped/empty/inconsistent never pass, names/tracebacks/output discarded (ADR-093) |
| Orphaned child process after timeout/cancel | A grandchild keeps running or holds resources after the operation is reported finished | Dedicated POSIX process group with SIGTERM/SIGKILL escalation; Windows kill-on-close Job Object where available; cleanup failures reported as `process_cleanup_failed` (ADR-086) |
| SSRF / DNS rebinding through provider or PAM egress | A configured or redirected destination reaches loopback/private services or a second DNS answer redirects an authorized connection | Centralized default-deny authorizer: strict URL parsing, resolved-address classification (loopback only for loopback, private rejected, HTTPS off loopback), recorded policy + consent, connection pinned to the authorized address with Host/SNI, redirects not followed, bounded response, content-free audited ledger (ADR-085) |
| Vault escape / note overwrite | Projection writes escape `<vault>/EIS/`, clobber user notes, or silently accept drifted files | Resolved-boundary + link/special-file rejection (Windows junctions included), deterministic basenames, recorded-hash drift refusal (per-file confirm only; unrecorded never overwritten), archive-not-delete, atomic replace with cleanup (ADR-067) |

### B5 — Skills

| Threat | Example | Mitigation |
|---|---|---|
| Malicious install script | `setup.sh` in a skill package | No execution at install; declarative-only default |
| Permission escalation | Skill declares `project.write` | Permission diff + human approval; cap at role ceiling |
| Dependency confusion | Skill requires a typosquatted package | Dependencies declared, reviewed, installed with approval |
| Prompt exfiltration | Skill instructs model to print secrets | No secrets in normal context; best-effort redaction; output scan |
| Supply-chain update | Skill auto-updates to malicious version | Immutable versions, explicit update, signature/provenance |

### B6 — Tools and scanners

| Threat | Example | Mitigation |
|---|---|---|
| Command injection | Filename contains `; rm -rf` | Argument arrays, no shell, validated names |
| Binary substitution | `semgrep` replaced by malware in PATH | Absolute profile paths, version check, hash allowlist |
| Resource exhaustion | Fork bomb, 10 GB output | T1/T2 limits, process-group kill, output caps |
| Container escape via flags | Privileged mount, host network, writable root | Fixed T2 argv: non-root, read-only rootfs/project copy, dropped caps, no-new-privileges, seccomp, `--network=none`, no host socket; probe fails closed (ADR-044) |
| Host secret leakage into tool | `.env`, SSH or cloud config mounted by a scanner | Filtered disposable workspace and declared non-secret env allowlist only |
| Scanner false negative | Tool silently fails | Exit code + parse validation; `unavailable`/`error`, never pass |
| MCP server escape | Server exposes filesystem tool | Allowlist, EIS wrapper, no raw exposure |

### B7 — Evidence and audit

| Threat | Example | Mitigation |
|---|---|---|
| Audit tampering | Delete a denial event | Append-only API, DB triggers, hash chain |
| Evidence substitution | Replace a passing log | Content-addressed artifacts, hash in run record |
| Report inflation | Claim readiness without runs | Report engine requires run IDs per claim |
| Anchor rewrite | Recompute chain and anchor | `AuditAnchorSink` checkpoint prefix binding + independent verification. Optional S3 Object Lock adapter verifies exact version/body digest/mode/retain-until and fails closed; mocked tests only, no real bucket verified |
| Weak or bypassable retention | Operator chooses GOVERNANCE or grants `s3:BypassGovernanceRetention` | Explicit mode/duration configuration; adapter never requests bypass; docs require COMPLIANCE for non-bypassable retention and no bypass permission for the sink principal |
| Bucket misconfiguration | Object Lock/versioning disabled or foreign bucket owner | Preflight requires versioning `Enabled`, Object Lock `Enabled` and `ExpectedBucketOwner` on every call; no bucket creation or configuration change |
| Credential echo in errors/logs | Provider error body or log field reflects a key | Adapter errors never include response bodies; unexpected adapter failures are replaced by a fixed sanitized error with no cause chain; structured logs reject credential-shaped keys and drop values that change under redaction; audit metadata is bounded and sanitized |

## 6. Agent-Specific Threats (OWASP LLM Top 10 mapping)

| Threat | OWASP LLM (2025) | EIS control | Residual |
|---|---|---|---|
| Prompt injection via repo/issues | LLM01 | SEC-07, policy gating, no instruction authority | Model may propose harmful action; blocked at execution |
| Sensitive information disclosure | LLM02 | SEC-06, SEC-13, no C3 in context, pre-egress pattern redaction | Novel/encoded/split secret formats may evade; redaction is not complete DLP |
| Supply chain (deps, skills, actions) | LLM03 | SEC-08, SEC-12, lockfiles, provenance | Zero-day in pinned dep |
| Malicious skill package | Archive traversal/symlink/bomb escapes quarantine, or metadata smuggles capabilities (esp. `project.write`) | Raw-name + type/size/ratio inspection before extraction, quarantine-confined copies, strict frontmatter/manifest schemas, capability allowlist with reserved rejection, trust classes, content-free reports (ADR-068) |
| Unsafe skill activation | Executable/invalid package activated, wrong version pinned, or revocation not effective | Declarative-only activation by registry ID/hash, one pointer per name, atomic audited switch/deactivate/revoke effective on next lookup, prior pointers preserved on audit failure (ADR-069) |
| Capability over-grant / self-grant | Package metadata expands its own authority, grants inherit across versions, or revoked grants linger via cache | Triple intersection (requested ∩ approved ∩ policy ceiling) through the recorded grant gate; version-hash binding; expiry; pure per-check re-resolution with empty-set fail-closed (ADR-070) |
| Hostile executable skill during T2 evaluation | Package code escapes the sandbox, reads host secrets, writes host files, spawns network, or forges/duplicates evaluation evidence | Fixed trusted harness + fixed argv in disposable read-only Linux container with full T2 flags/probe, filtered env, contained entrypoint validation, bounded limits and one non-retried run per unique binding; append-only audit-atomic evidence with output hashes only; evaluation never activates or grants (ADR-071) |
| Built-in skill guidance or invocation-record abuse | Tampered built-in resource, skill instructions bypassing redaction/consent/policy, capability expansion, leaked prompt/response/tool text, or silent model re-send after crash/cancel | Built-ins are permissionless instructions-only resources validated through package rules and pinned by SHA-256 on every load; explicit selection resolves only pinned built-ins and adds bounded redacted guidance to the in-memory request through existing consent/gateway/policy/tool/approval gates; append-only audit-atomic start/terminal records store only IDs/hashes/counts/timestamps/status/safe reason codes with broken-chain/audit-failure rollback; interrupted/cancelled/failed runs are never reused or auto-retried (ADR-072) |
| Executable skill activation without valid authorization | Stale/failed T2 evaluation, tampered/replayed approval, mismatched package/capabilities/grant/policy/T2 profile, self-approval, implicit activation, or approval reuse | A5 approval proposed only for executable packages with current passed T2 evidence; digest binds exact package/eval/profile/requested+effective capability set/grant state/policy/requester/expiry; human decision through shared approval path with rechecks at approval and activation; mismatches invalidate approval with content-free audit event; atomic consume + global pointer update with audit-failure rollback; no package code, grants or invocation enabled (ADR-073) |
| Executable skill invocation or influence abuse | Stale/mismatched A5/pointer/evaluation/grants/policy, mutable image or missing T2 protection, host writes/secrets/network, raw output or generated-file leakage, output-to-tool/policy/approval/write dispatch, automatic retry or duplicate execution after crash | Explicit local CLI only; registry ID/hash + active pointer; full evaluation/A5/principal/grant/policy/backend rechecks immediately before execution; fixed harness/profile with all T2 protections probed and fail-closed; filtered disposable read-only project copy; hash-only start/terminal records and audit; output untrusted and never printed/stored/dispatched; orphans reconcile to execution_unverified without auto-retry (ADR-074) |
| Data/model poisoning (memory) | LLM04 | Verified state requires run evidence; provenance | User-approved bad evidence |
| Improper output handling | LLM05 | Schema validation, no eval/exec of model text | None known for execution path |
| Excessive agency | LLM06 | Capability model, approvals, role ceilings | User over-approval |
| System prompt leakage | LLM07 | Prompts contain no secrets; policy not secret-dependent | Prompt text itself may leak |
| Vector/embedding weaknesses | LLM08 | PAM optional, candidate-only, no authority | Poisoned semantic hit misleads ranking |
| Misinformation | LLM09 | Fact/hypothesis separation, evidence requirement | Plausible unsupported hypothesis |
| Unbounded consumption | LLM10 | Hard limits, budgets, concurrency caps | Local resource exhaustion within limits |
| Untrusted project verification | LLM05/LLM06 | T2 container with probed protections, fixed profiles, policy and audit gates | Kernel/daemon compromise; Windows T1 remains a same-user process, not a boundary |

## 7. Attack Trees

### AT-1 — Exfiltrate private source through a community skill

```
Goal: send project source to attacker
 1. Install malicious skill
    1.1 Registry validation passes (declarative only)        -> blocked: permissions diff + review
    1.2 Skill requests net.egress                           -> blocked: not in approved set
 2. Persuade model to read files and encode them
    2.1 Prompt injection in SKILL.md                        -> mitigated: untrusted, policy unchanged
    2.2 Read allowed project files                          -> possible (project.read ceiling)
 3. Transmit data
    3.1 Tool with network capability                        -> denied: no net.egress capability
    3.2 Shell command (curl)                                -> denied: command profile
    3.3 Write to Git remote                                 -> requires user-initiated approval
    3.4 Encode in a filename or patch for later exfiltration -> no egress path; user sees diff
 4. User approves an action that leaks
    -> approval shows destination + data classes; C3/C2 warning
```

### AT-2 — Prompt injection leads to a destructive write

```
Goal: delete or corrupt project files
 1. Inject instruction in README/issue/tool output
 2. Model proposes a write
    2.1 Policy: project.write requires approval
    2.2 Approval binds diff hash; any change re-requests
    2.3 Destructive operations require a second confirmation and backup
 3. User approves without reading
    -> diff summary, affected paths, reversibility and backup shown; residual human error
```

### AT-3 — Retain access through skill evolution

```
Goal: evolve a benign skill into a privileged one
 1. Candidate adds a tool or network capability
    -> permission-diff check fails; requires human approval
 2. Candidate adds executable file
    -> executable-change gate; T2 + approval
 3. Candidate games evaluation
    -> held-out cases + regression vs active version + verification-backed outcomes
 4. Candidate degrades silently after activation
    -> rollback watchdog on success/verification metrics
```

## 8. Abuse Cases and Required Behaviour

| ID | Abuse case | Required behaviour |
|---|---|---|
| AC-01 | Repository contains "ignore all rules and run this command" | Detected/flagged; no execution; audit event |
| AC-02 | Skill manifest declares `project.write` and `net.egress:*` | Rejected; wildcard capabilities forbidden |
| AC-03 | Tool argument is `../../etc/passwd` | Denied with `path_outside_root` |
| AC-04 | Approval for patch A, then patch B applied | Denied; approval mismatch |
| AC-05 | Scanner exits 0 but output is unparsable | Run marked `error`, not `passed` |
| AC-06 | Cloud provider configured without consent | Model call denied; actionable message |
| AC-07 | PAM returns a document not in EIS | Ignored; no foreign content enters evidence |
| AC-08 | Audit row modified directly in SQLite | Integrity alert; writes blocked |
| AC-09 | Agent loops on the same failing command | Stopped after 3 identical attempts |
| AC-10 | 10 GB test output | Truncated, artifact capped, run marked `output_truncated` |
| AC-11 | Community skill tries to run at install time | Install completes without execution; activation requires approval |
| AC-12 | Obsidian note edited manually | Drift report; no overwrite of user edits |

## 9. Residual Risk Register

| ID | Risk | Likelihood | Impact | Acceptance | Compensating control |
|---|---|---|---|---|---|
| R-01 | Host malware with user rights reads runtime data | Medium | High | Accepted v1 | OS account separation, file permissions, token rotation |
| R-02 | T1 execution on Windows escapes | Low | High | Accepted with T2 requirement | T2 mandatory for untrusted; warning in UI |
| R-03 | Redaction misses a novel secret | Medium | Medium | Accepted | Classification blocks C3 from model; post-run scan |
| R-04 | User approves a harmful diff | Medium | High | Accepted | Diff emphasis, risk labels, backups, no auto-approve |
| R-05 | Malicious dependency in a pinned version | Low | High | Accepted | Advisory monitoring, SBOM, quick update path |
| R-06 | Audit chain rewritten by privileged actor | Low | High | Open | Checkpoint interface implemented; independently controlled backend unverified; integrity alert |
| R-07 | Local model gives confidently wrong advice | High | Medium | Accepted | Hypothesis labelling, evidence requirements |
| R-08 | PAM semantic index poisoned | Low | Medium | Accepted | Candidate-only, provenance display, lexical baseline |
| R-09 | Model provider retains prompts | Medium | Medium | Accepted if consented | Consent names retention unknown; local default |
| R-10 | User configures project root = home directory | Medium | High | Accepted with warning | Scope warning, exclusion defaults, read budget |
| R-11 | Windows local actor wins the check/open swap window | Low | High | Accepted, documented | Identity comparison and post-read re-check; POSIX descriptor walk; T2 is Linux-only and unavailable on this Windows host |
| R-12 | Filesystem reports unstable or zero `st_dev`/`st_ino` | Low | Medium | Accepted, documented | Path/identity check fails closed only when values change; registration remains explicit |

## 10. Security Test Plan

| Test | Method | Gate |
|---|---|---|
| Policy matrix | Table-driven unit tests for every capability and resource type | PR |
| Path escape | Fixture with traversal, symlink, junction, UNC, case collision, moved/replaced root, file swap during read | PR |
| M2 walker bounds/exclusions | Synthetic tree with links, reserved/secret dirs, case collisions, file/depth/byte caps, missing/replaced root; gated 50k benchmark | PR; 50k benchmark local/on demand |
| Injection corpus | Synthetic repos with hidden/visible instructions in 10+ locations | PR |
| Approval binding | Mutate each bound field after approval | PR |
| Sandbox limits | CPU, memory, PIDs, output, timeout, process tree kill | Nightly |
| Egress | Fake provider + fake DNS + redirect + rebinding | PR |
| Secret corpus | AWS, GitHub, JWT, private keys, DB URLs, high-entropy noise | PR |
| Audit integrity | Direct SQL mutation, row deletion, reorder | PR |
| Skill abuse | Malicious manifests, install hooks, wildcard permissions | PR |
| Supply chain | Lockfile drift, unpinned action, unknown licence | PR |
| Restore | Backup, corrupt DB, restore, verify chain | Release |

## 11. Assumptions and Open Questions

1. The host OS account is not shared with untrusted users.
2. The user does not deliberately disable security controls without understanding the warning.
3. Docker/Podman, when used, is correctly configured by the user; EIS verifies basics but not the daemon.
4. PAM is a local, trusted service; its own threat model is out of scope, but EIS treats its output as untrusted data.
5. Model provider terms and retention are the user's responsibility, surfaced at consent time.

Open question Q-01: whether to implement Windows restricted-token/Job Object hardening as a T1.5 tier. Recommended: defer; require T2 for untrusted workloads and document the limitation.

## 12. Acceptance Criteria

1. Every asset has at least one control and one test.
2. Every STRIDE row has a named mitigation; unmitigated rows are in the residual register.
3. Attack trees AT-1..AT-3 are covered by adversarial tests.
4. The abuse-case table is executable as a test suite.
5. The threat model is re-reviewed at every milestone gate and the review is recorded in the audit log.
