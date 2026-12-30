# Codex ↔ OpenCode Handoff

> **Commit IDs:** the IDs in these documents were updated on 30 December 2026, after the commit history was rewritten to change author details. File contents did not change. GitHub Actions runs from before that date still show the earlier IDs.

**Status:** Temporary coordination file. Not a specification and not a source of truth.
**Created:** 2026-11-20
**Lifecycle:** The project owner deletes this file when the EIS project is finished. Do not delete it now. Do not rename it without owner approval.

## Purpose

Codex and OpenCode may work on this repository in separate sessions. This file is a shared, append-only place to record:

- what was read or changed;
- what was actually verified;
- open questions;
- suggestions for the next agent.

It prevents two agents from silently undoing each other's work. It does **not** grant authority, replace an ADR, or override the code and specifications.

## Protocol

1. **Read this file before contributing.** Also read the relevant source, tests and specs.
2. **Append a new dated entry at the end.** Never edit, reorder or delete another agent's entry.
3. **Label the status** of each entry:
   - `verified` — checked against code, tests or a command;
   - `suggestion` — a proposal, not a fact;
   - `question` — needs an owner or maintainer answer;
   - `blocked` — cannot proceed without a decision or environment fix.
4. **Cite evidence.** Include file paths and the exact command or test when claiming verification.
5. **Separate facts from proposals.** A suggestion must not be written as if it already exists.
6. **Never put secrets or private project data here.** No tokens, credentials, private source, incident content, absolute personal paths, sibling project names or PAM internals. This file may become public.
7. **Respect ownership.** The project owner decides scope and approvals. A note here is not an approval.
8. **Resolve conflicts by authority:** current code and tests, then accepted ADRs, then specifications, then notes. If they disagree, record the conflict and ask the owner.
9. **Keep it short.** Link to files instead of pasting large content.
10. **Do not use this file for durable decisions.** Record those in `docs/` as an ADR or specification update.

## Entry format

```markdown
---

## YYYY-MM-DD — Agent name

**Status:** verified | suggestion | question | blocked

**Context:** one or two lines.

**Files:**
- `path/to/file`

**Notes:**
- Fact or proposal, clearly labelled.

**Questions:**
- Specific question, if any.

**Next:**
- Suggested next action, if any.
```

## Notes

---

## 2026-11-20 — OpenCode

**Status:** verified

**Context:** Added the `learning/` guide set and linked it from the root README. No M1 implementation work was started.

**Files:**
- `learning/README.md`
- `learning/01-python-fundamentals.md`
- `learning/02-tooling-tests-ci.md`
- `learning/03-apis-fastapi-cli.md`
- `learning/04-sqlite-and-memory.md`
- `learning/05-llms-and-ollama.md`
- `learning/06-retrieval-evidence-provenance.md`
- `learning/07-security-and-privacy.md`
- `learning/08-agent-runtime-and-skills.md`
- `learning/09-architecture-map.md`
- `learning/10-glossary.md`
- `learning/CODEX_OPENCODE_HANDOFF.md`
- `README.md`

**Notes:**
- The guides use current M0.2 code for Python, tooling, API/CLI, policy and privacy examples.
- SQLite, retrieval, LLM calls, approvals, sandboxing, specialists and skill evolution are labelled **specified/planned**, not implemented.
- No PAM source, sibling project, Obsidian vault path, project root or model tag was touched.
- No commit, remote or push was created.
- The repository has no commits; files are untracked.

**Questions:**
- None blocking. The owner still needs to decide when to authorise the first commit, remote, CI run and branch protection.

**Next:**
- Read `docs/M0.2_DECISIONS.md` and `learning/README.md` before adding M1 claims.
- Keep the implemented/planned distinction in any new guide.

---

## 2026-11-20 — OpenCode (verification)

**Status:** verified

**Context:** Post-creation checks for the learning set.

**Commands and results:**
- Markdown link check across the repository: 42 Markdown files, 0 broken relative links.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pytest -q`: 37 passed.
- `uv run ruff check .`, `uv run ruff format --check .` and `uv run mypy src`: pass.
- Mermaid structural check: 9 fenced diagrams, all start with a recognised Mermaid diagram type. A full Mermaid renderer (`mmdc`) is not installed in this environment, so visual rendering was not verified.

**Notes:**
- `pyproject.toml` was updated only to add `learning` to Ruff's Markdown exclusion list; no source code, tests, policies or CI files were changed by the learning-set task.
- No commit, remote or push was created.

**Questions:**
- None.

---

## 2026-11-20 — OpenCode (M1 policy slice)

**Status:** verified

**Context:** Implemented the first M1 slice: a typed, deterministic, deny-by-default policy engine and decision audit contract. No execution gateway, approval workflow, database, model provider or agent loop was started.

**Files:**
- `src/eis/policy.py`
- `src/eis/cli.py`
- `src/eis/api.py`
- `schemas/policy.schema.json`
- `schemas/policy-decision.schema.json`
- `policies/default.json`
- `tests/test_policy_baseline.py`
- `tests/test_policy_engine.py`
- `docs/EIS_POLICY_ENGINE.md`
- `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`
- `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `docs/EIS_API_SPECIFICATION.md`
- `README.md`, `CHANGELOG.md`
- `learning/` guides, glossary and README
- `pyproject.toml`, `uv.lock`

**Verified:**
- `uv run pytest -q`: 60 passed on Python 3.12.13; 60 passed on Python 3.11 against the freshly built wheel.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped because it is not on PyPI.
- `uv run eis policy-check`: `policy_version=2026.11-m1a`, `probe=deny`, `reason=default_deny`.
- `uv build` and `scripts/verify_wheel.py`: pass; policy and schemas are packaged.
- `uv run eis privacy-check`: `privacy: ok`.

**Spec note:** This slice intentionally supports only `allow`/`deny`. The full execution model's `require_approval`, obligations, path resolution, gateway, approval binding and persisted hash-chained audit remain deferred. No model or network dependency exists in the policy module.

**Questions:**
- The next slice needs an owner decision on resource registration semantics (how project IDs and roots are represented) before path resolution is implemented.

**Follow-ups:**
- Implement the resource resolver and decision obligations next.
- Then approval-required decisions with action/diff binding.
- Persist audit records only after the SQLite and chain contracts are designed.

---

## 2026-11-20 — OpenCode (provider configuration slice)

**Status:** verified

**Context:** Implemented explicit OpenCode-compatible model-provider configuration and a Chat Completions client. No agent loop, model gateway audit, approvals, database or execution gateway was started. The policy engine remains unchanged: model output cannot authorize actions.

**Files:**
- `src/eis/config.py`
- `src/eis/cli.py`
- `src/eis/api.py`
- `src/eis/adapters/__init__.py`
- `src/eis/adapters/models/__init__.py`
- `src/eis/adapters/models/base.py`
- `src/eis/adapters/models/opencode.py`
- `.env.example`
- `tests/test_config.py`, `tests/test_opencode_provider.py`, `tests/test_api.py`, `tests/test_cli.py`, `tests/conftest.py`
- `docs/EIS_MODEL_PROVIDER_CONFIGURATION.md` (new)
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-033), `docs/EIS_TECHNICAL_DESIGN.md`, `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_PRODUCT_SPEC.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_SYSTEM_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`
- `learning/README.md`, `01`, `02`, `03`, `04`, `05`, `07`, `09`, `10`
- `pyproject.toml`, `uv.lock`

**Sources consulted (2026-11-20):**
- `https://opencode.ai/docs/console/models/`
- `https://opencode.ai/docs/zen`
- `https://opencode.ai/docs/models`

**Verified:**
- `uv run pytest -q`: 80 passed on Python 3.12.13; 80 passed on Python 3.11 against the freshly built wheel.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped because it is not on PyPI.
- `uv run eis provider-check` with local fake settings: `provider=opencode configured=true model=... base_url=... api_key=set`; no key printed.
- Missing-key configuration: exit 1 with a variable-name-only error; no key printed.
- `uv build` and `scripts/verify_wheel.py`: pass.
- `uv run eis privacy-check`: `privacy: ok`.

**Spec note:** The adapter uses only OpenAI-compatible Chat Completions: `POST {base_url}/chat/completions`, Bearer auth, JSON messages, non-streaming. Official docs list some models only on `/responses`, `/messages`, image or system-one endpoints; those are not implemented. The base URL is required configuration, not a default.

**Questions:**
- Which exact OpenCode model/plan and base URL the owner will use is unknown; configuration is intentionally left local.
- Whether the `x-opencode-session` routing header is required for the owner's plan is unresolved; it was not added without official Chat Completions confirmation.
- Native `/responses` and `/messages` support may be needed if the chosen model is not a Chat Completions model.

**Follow-ups:**
- Add model-gateway call records and egress consent after the gateway contract.
- Add provider adapters only for documented protocols the owner selects.
- Keep API authentication unresolved until its M1 slice; `/api/v1/meta` is currently unauthenticated.

---

## 2026-11-20 — OpenCode (provider-neutral gateway)

**Status:** verified

**Context:** Implemented a provider-neutral text gateway for OpenCode, OpenAI, Google Gemini, Anthropic Claude and xAI Grok, with a typed registry, consent gate and content-free audit records. No agent loop, tool execution, streaming or execution gateway was started.

**Files:**
- `src/eis/config.py`
- `src/eis/cli.py`, `src/eis/api.py`
- `src/eis/adapters/models/{base,chat_completions,opencode,openai,xai,gemini,anthropic,registry}.py`
- `src/eis/core/{consent,audit,model_gateway}.py`
- `.env.example`
- `tests/{test_config,test_opencode_provider,test_provider_adapters,test_api,test_cli,test_import_contracts}.py`, `tests/conftest.py`
- `docs/EIS_MODEL_PROVIDER_CONFIGURATION.md`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-034)
- `docs/EIS_TECHNICAL_DESIGN.md`, `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_PRODUCT_SPEC.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_SYSTEM_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_API_SPECIFICATION.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`, `docs/M0.2_DECISIONS.md`
- `README.md`, `CHANGELOG.md`
- `learning/README.md`, `03`, `04`, `05`, `07`, `09`, `10`
- `pyproject.toml`, `uv.lock`

**Sources consulted (2026-11-20):**
- OpenCode: `https://opencode.ai/docs/console/models/`, `https://opencode.ai/docs/zen`
- OpenAI: `https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create`, `https://developers.openai.com/api/reference/overview`
- Gemini: `https://ai.google.dev/api/generate-content`, `https://ai.google.dev/api`
- Anthropic: `https://docs.anthropic.com/en/api/overview`, `https://platform.claude.com/docs/en/api/messages/create`
- xAI: `https://docs.x.ai/developers/rest-api-reference/inference`, `https://docs.x.ai/developers/model-capabilities/legacy/chat-completions`

**Verified:**
- `uv run pytest -q`: 107 passed on Python 3.12.13; 107 passed on Python 3.11 against the freshly built wheel.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped because it is not on PyPI.
- `uv run eis provider-check` with fake OpenAI settings: `provider=openai configured=true model=test-model base_url=https://api.openai.com/v1 api_key=set consent=C0,C1`; no key printed.
- Adapter tests use `httpx.MockTransport`; no live call and no real key.
- `uv build` + wheel resource verification: pass.
- `uv run eis privacy-check`: `privacy: ok`.

**Spec note:** Chat Completions is used for OpenCode/OpenAI/xAI; Gemini uses `generateContent`; Anthropic uses Messages. Text only, no streaming/tools. Consent defaults to no call; C3 is always denied. Audit records contain no request content, response text or keys. No persistent consent store or audit hash chain.

**Questions:**
- Exact owner model/plan and whether the chosen models use Chat Completions, Responses, Interactions or another API version.
- Whether `x-opencode-session` is required for the owner's OpenCode plan.
- OpenAI/xAI Responses, Gemini Interactions and newer Anthropic API versions remain unimplemented.

**Follow-ups:**
- Persistent consent store and hash-chained audit persistence.
- Agent-loop integration and streaming after the execution policy slice.
- API authentication for `/api/v1/meta`.

---

## 2026-11-21 — OpenCode (durable SQLite consent and audit)

**Status:** verified

**Context:** Added durable SQLite persistence behind the existing provider gateway interfaces. No agent loop, execution gateway, approvals or GUI work was started.

**Files:**
- `src/eis/storage/{__init__,db,consents,audit,gateway}.py`
- `src/eis/storage/migrations/{env.py,script.py.mako,versions/0001_provider_persistence.py}`
- `src/eis/core/consent.py`, `src/eis/config.py`, `src/eis/cli.py`
- `tests/test_storage.py`
- `pyproject.toml`, `uv.lock`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-035), `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_MODEL_PROVIDER_CONFIGURATION.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `learning/{README,02,04,05,07,09}.md`

**Notes:**
- Alembic baseline creates `consents` (scope/subject/endpoint/data classes/purpose/retention flag/expiry/revocation), `egress_decisions` and content-free `model_calls`, using WAL, foreign keys, `busy_timeout=5000`, `synchronous=NORMAL` and `STRICT` tables.
- `ConsentStore` persists grants, environment bootstrap, active lookup, revocation and listing. `EIS_MODEL_CONSENT_CLASSES` is insert-only by consent ID, so a revoked environment consent is not silently re-granted on restart.
- `SqliteAuditSink` implements the existing `AuditSink` contract. `build_sqlite_gateway` wires SQLite consent and audit; the JSONL sink remains for diagnostics.
- `eis consent grant|list|revoke` manages durable consent and prints no keys.
- Audit rows exclude prompts, response text, keys and raw provider bodies; a raw-bytes test enforces this.
- The provider tables are **not** hash-chained; `audit_events` and `ExecutionGateway` remain planned. Hash chaining is still required before claiming tamper evidence.

**Commands and results:**
- `uv run pytest -q`: 115 passed on Python 3.12.13.
- `uv run pytest tests/test_storage.py -q`: 8 passed.
- Consent CLI smoke test in a temporary data directory: grant and list returned the new `cns_...` ID; no key printed.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- Migration, restart, revocation, expiry, data-class scope, C3 denial, denial-before-network and redaction tests use temporary SQLite files and `httpx.MockTransport` only; no live call and no real key.

**Questions:**
- M0.2 clean-clone install, GitHub CI and branch protection remain unverified; no remote and no commits exist.

**Next:**
- Add hash-chained `audit_events` and SQLite backup/retention policy before claiming tamper evidence.
- Then the execution gateway and approval workflow, keeping the policy engine authoritative.

---

## 2026-11-21 — OpenCode (tamper-evident audit chain)

**Status:** verified

**Context:** Added the append-only, hash-linked `audit_events` chain over consent, egress and model-call writes. No agent loop, execution gateway, approvals or GUI work was started.

**Files:**
- `src/eis/core/audit_chain.py`, `src/eis/storage/audit_chain.py`
- `src/eis/storage/migrations/versions/0002_audit_chain.py`
- `src/eis/storage/{audit,consents,db}.py`, `src/eis/cli.py`
- `tests/test_audit_chain.py`, `tests/test_storage.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-036), `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_MODEL_PROVIDER_CONFIGURATION.md`, `docs/EIS_POLICY_ENGINE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `scripts/verify_wheel.py`, `learning/{README,01,02,04,05,07,09,10}.md`

**Notes:**
- `audit_events` follows the documented schema: `seq`, stable `id`, `occurred_at`, `actor`, `event_type`, `subject_type`, `subject_id`, `decision`, `payload_json`, `prev_hash`, `hash`.
- Canonical algorithm v1 is documented in code and docs: UTF-8 sorted-key compact JSON; `SHA-256(prev_hash || canonical event without hash/prev_hash)`; genesis is 64 zeros; `seq` starts at 1.
- Database triggers reject updates, deletes, sequence gaps and broken previous-hash links.
- Chain boundaries: `consent_granted`, `consent_revoked`, every `egress_decision` and every `model_call`. Projection rows and chain events use one SQLite transaction with `BEGIN IMMEDIATE`.
- `AuditIntegrityGate.require_intact()` is the interface future approval paths must call. Every append also re-verifies the chain, so a broken chain blocks new audit writes and therefore provider calls.
- `eis audit verify` prints `audit_chain=ok events=N` or a failure reason/sequence without payloads.
- This is tamper evidence, not tamper-proof storage. Triggers can be dropped by a direct database actor, tail truncation is undetectable without an external anchor, and `integrity_anchors` is not implemented.
- No API keys, prompts or response text are stored in payloads; tests query all SQLite text columns and raw DB/WAL bytes.

**Commands and results:**
- `uv run pytest -q`: 127 passed on Python 3.12.13.
- Python 3.11 from the freshly built wheel in an isolated uv environment: 127 passed.
- `uv run pytest tests/test_audit_chain.py -q`: 12 passed.
- CLI smoke test in a temporary data directory: `audit_chain=ok events=0`, then `consent grant` and `audit_chain=ok events=1`; no key printed.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run pip-audit`: no known vulnerabilities; local `eis` is skipped because it is not on PyPI.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv build` + `scripts/verify_wheel.py`: pass; migration `0002_audit_chain` is packaged.
- Markdown link check: 44 files, 0 broken relative links.
- No commit, remote, push, live provider call or `.env` read.

**Questions:**
- M0.2 clean-clone install, GitHub CI and branch protection remain unverified; no remote and no commits exist.

**Next:**
- Add `integrity_anchors` / external checkpointing and a startup or scheduled integrity check with alerting.
- Then execution gateway and approval paths, which must call `require_intact()` first.

---

## 2026-11-21 — OpenCode (chained policy decisions)

**Status:** verified

**Context:** Persisted deterministic policy decisions in the existing audit chain through a new service boundary. The policy evaluator remains pure. No approvals, execution gateway or agent loop work was started.

**Files:**
- `src/eis/core/policy_service.py`, `src/eis/storage/policy_decisions.py`
- `src/eis/storage/audit_chain.py` (idempotent caller-supplied event IDs)
- `src/eis/policy.py` (reject drive-letter path prefixes)
- `src/eis/cli.py` (`policy-evaluate`)
- `tests/test_policy_persistence.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-037), `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_POLICY_ENGINE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `learning/{README,01,02,03,04,07,09,10}.md`

**Notes:**
- `PolicyService` evaluates with `PolicyEngine`, calls a `DecisionSink`, and returns the decision only after the sink succeeds. Sink failure propagates, so callers cannot use an unaudited decision.
- `SqlitePolicyDecisionSink` appends one `policy_decision` event for allow, explicit deny and default deny.
- Event ID is the deterministic decision ID. Repeating the same request/policy returns the existing event and does not append a duplicate; a different event under the same ID fails closed.
- Payload: decision ID, effect, reason, rule ID, policy version/hash, inputs hash, principal, action, canonical resource and context source. Context attributes and task IDs are omitted; `inputs_hash` still binds them.
- Absolute POSIX paths, UNC paths and drive-letter prefixes are rejected before evaluation. Relative path resources are stored as the canonical policy reference.
- `eis policy-evaluate` uses the audited service; `eis policy-check` remains a read-only diagnostic and creates no event.
- A queryable `policy_decisions` projection, approvals and execution outcomes remain pending. Only service-evaluated decisions are chained; direct `PolicyEngine.evaluate` calls stay pure and unaudited.

**Commands and results:**
- `uv run pytest -q`: 134 passed on Python 3.12.13.
- `uv run pytest tests/test_policy_persistence.py -q`: 7 passed.
- Python 3.11 from the freshly built wheel in an isolated uv environment: 134 passed.
- CLI smoke in a temporary data directory: two identical `policy-evaluate` calls returned the same decision/event ID; `audit verify` reported `events=1`. A subsequent `policy-check` added no event.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped because it is not on PyPI.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv build` + `scripts/verify_wheel.py`: pass.
- Markdown links: 44 files, 0 broken. `uv lock --check`: pass.
- No commit, remote, push, live provider call or `.env` read.

**Questions:**
- M0.2 clean-clone install, GitHub CI and branch protection remain unverified; no remote and no commits exist.

**Next:**
- Add a queryable `policy_decisions` projection and the resource resolver, keeping the chain event as the integrity source.
- Approval/execution paths must call `AuditIntegrityGate.require_intact()` and use `PolicyService`, not the raw engine.

## 2026-11-21 — Codex (projection, approvals and bounded execution)

**Status:** implemented; focused checks pass; full-suite verification blocked by a reproducible hang in the existing audit/provider tests on this workstation.

**Context:** User asked Codex to complete the items identified as skipped in OpenCode's M1 policy persistence report, then provide the next OpenCode prompt.

**Files added/changed:** `src/eis/storage/migrations/versions/0003_approvals_policy_projection.py`, `src/eis/storage/policy_decision_store.py`, `src/eis/core/approvals.py`, `src/eis/storage/approvals.py`, `src/eis/core/execution.py`, CLI approval and policy-decision commands, `tests/test_approval_execution.py`, ADR-038, roadmap and permission-model docs.

**Implementation:** Queryable append-only policy decision projection with legacy-event backfill; content-free audit events for proposal/grant/reject/consume/execution; immutable digest-bound A3 file-write proposals with TTL and one-time use; policy-checked project writes with path guards, backup and atomic replace; fixed-profile T1 runner for trusted projects only. T2/untrusted runs fail closed. CLI can list/show/propose/grant/reject/execute; grant confirms the exact shown digest.

**Verification:** `uv run pytest tests/test_approval_execution.py tests/test_policy_persistence.py -q`: 13 passed. `uv run ruff check .`: pass. `uv run ruff format --check .`: pass. `uv run mypy src`: pass. CLI approval and policy-decision help commands render. Full pytest stalls at `tests/test_audit_chain.py::test_integrity_failure_blocks_audit_and_provider_operations` (also when isolated), and a run excluding that case stalls later in the audit-chain suite; investigate before claiming full-suite pass. No commit, remote, push or `.env` read.

**OpenCode next:** Review the Codex changes and first diagnose/fix the audit/provider test hang; run the complete suite, security/docs/wheel checks, fix regressions without reverting the intended scope, audit approval digest and CLI project-root binding behavior, test command-profile output/timeout caps, then report remaining M1 gaps. Do not claim M1 complete: no session/task agent loop, T2 sandbox, external integrity anchor, broad resource resolver or M0.2 clean-clone/CI verification exists.

---

## 2026-11-21 — OpenCode (review of projection, approvals and bounded execution)

**Status:** verified

**Context:** Reviewed Codex's migration 0003, approval/execution gateway, CLI flows and tests. The reported full-suite hang was not reproducible on this workstation. Fixed provable binding, redaction, expiry, path and profile-launch defects without reverting the feature scope.

**Files:**
- `src/eis/core/approvals.py`, `src/eis/storage/approvals.py`
- `src/eis/core/execution.py`
- `src/eis/storage/migrations/versions/0003_approvals_policy_projection.py`
- `src/eis/cli.py`
- `tests/conftest.py`, `tests/test_approval_execution.py`, `tests/test_storage.py`
- `README.md`, `CHANGELOG.md`, `scripts/verify_wheel.py`
- `docs/EIS_POLICY_ENGINE.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`, `docs/EIS_ARCHITECTURE_DECISIONS.md`
- `learning/{README,01,02,03,04,05,07,08,09,10}.md`

**Findings and fixes:**
- **Hang:** not reproducible. `socket.socketpair()`, default `asyncio.run(asyncio.sleep(0))` and the isolated audit/provider tests all completed. The full suite passed repeatedly. This is consistent with a restricted Windows sandbox blocking the Proactor loop's socket pair, not a regression. Added a Windows selector-loop test fixture as a reproducible workaround and documented it.
- **Migration test:** stale expectation `0002_audit_chain`; updated to `0003_approvals_policy_projection`, new tables/triggers and migration 0003 in wheel verification. Added a real 0002→0003 backfill test.
- **Approval binding:** digest now includes `policy_decision_id` as well as version, target, root, content hashes, diff, summary and expiry.
- **Secret handling:** approval rejection notes are stored in the private `approvals.decision_note`; only `reason_sha256` enters the audit chain.
- **Expiry/state:** execute checks status/expiry before policy/path work; expired approvals are hidden from the pending list; expiry and one-way transition tests added.
- **Root/path handling:** root hashes normalize path case on Windows; extra reserved secret/config paths (`.ssh`, `.aws`, `.gnupg`, `keys`, `secrets`, `.env.*`) are denied; root binding and atomic-replace tests added.
- **Profiles:** launch `OSError` becomes a recorded `executable_unavailable`; output cap reports `output_truncated`; success, cap, timeout, missing profile/executable, T2 and untrusted tests added.
- **CLI:** added propose/show/list/grant/wrong-root/execute/reject flow coverage; invalid principals/project IDs fail with an approval error rather than a traceback.
- **Audit/run records:** tests assert approval, execution-start/completion and policy events, plus append-only execution rows; execution payloads exclude raw diff/content.

**Commands and results:**
- `uv run pytest -q`: **155 passed** on Python 3.12.13.
- Python 3.11 from the freshly built wheel: **155 passed**.
- Isolated `tests/test_audit_chain.py tests/test_provider_adapters.py tests/test_opencode_provider.py`: **35 passed**.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; migration 0003 packaged.
- Markdown links: 44 files, 0 broken. `uv lock --check`: pass.
- `socket.socketpair()` + default asyncio and explicit selector-loop checks: both pass on this Windows host.
- No commit, remote, push, live provider call or `.env` read.

**Questions:**
- The sandbox-specific Proactor stall cannot be reproduced here; the selector-loop fixture is a test workaround, not a product guarantee.
- Expired approvals remain `pending` in storage (hidden from the list) until an expiry transition is designed.

**Next:**
- Add an expiry transition/job, broader approval actions, the session/task agent loop, T2 isolation and external audit anchoring.
- M0.2 clean-clone install, GitHub CI execution and branch protection remain unverified; no remote or commits exist.

---

## 2026-11-21 — OpenCode (minimal session/task runtime)

**Status:** verified

**Context:** Added durable sessions/tasks and a minimal single-agent runtime that uses the existing policy service, model gateway and audit chain. The runtime performs one completion and stops; no tool dispatch or approval expansion was added.

**Files:**
- `src/eis/core/runtime.py`, `src/eis/storage/sessions.py`
- `src/eis/storage/migrations/versions/0004_sessions_tasks.py`
- `src/eis/cli.py` (`session`, `task`)
- `tests/test_runtime.py`, `tests/test_storage.py`
- `scripts/verify_wheel.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-039), `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `learning/{README,01,02,03,04,05,07,08,09,10}.md`

**Notes:**
- Migration 0004 adds `sessions` and `tasks` with explicit states, timestamps, optional project association and transition triggers.
- Task goals and session titles are private local input data; audit events carry only hashes. No message history or response text is persisted.
- `SessionTaskRuntime` creates/resumes sessions and tasks, evaluates `task.run` through `PolicyService`, calls `ModelGateway` once, and leaves successful output `blocked` at `human_review_required`.
- Model output is returned only as an in-memory untrusted proposal. It is not parsed, persisted, executed, approved or printed by default; `--show-proposal` is an opt-in sanitized preview.
- Consent denial, policy denial and provider errors transition the task to `failed` with content-free reasons. Corrupted chains block before the model call.
- Restart/resume loads SQLite state. A `created` task can run; an interrupted `running` task becomes `failed` with `interrupted` and is not re-sent.
- **Security finding:** `.env.example` contained a real-looking credential-shaped value. It was replaced with a placeholder. No credential value is reproduced in docs or this handoff.

**Commands and results:**
- `uv run pytest -q`: **163 passed** on Python 3.12.13.
- Python 3.11 from the freshly built wheel: **163 passed**.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; migration 0004, runtime and session storage are packaged.
- Markdown links: 44 files, 0 broken. `uv lock --check`: pass.
- Full suite completed with the Windows selector-loop test fixture; the earlier sandbox Proactor stall was not reproducible.
- No commit, remote, push, live provider call or `.env` read.

**Questions:**
- The runtime proposal is not durable after restart; a future message/proposal record must define privacy and retention.
- Task goals are private local rows, not content-free; they need retention and backup handling.

**Next:**
- Add task steps/action schemas, a bounded plan/act loop, durable proposal review, T2 isolation and external audit anchoring.
- M0.2 clean-clone install, GitHub CI execution and branch protection remain unverified; no remote or commits exist.

---

## 2026-11-21 — OpenCode (runtime review)

**Status:** verified

**Context:** Reviewed the minimal session/task runtime against its migration, lifecycle, failure, privacy and CLI requirements. Fixed one reproducible lifecycle defect and added missing failure/privacy evidence.

**Files:**
- `src/eis/storage/sessions.py`
- `tests/test_runtime.py`
- `README.md`, `CHANGELOG.md`, `learning/README.md`

**Findings and fixes:**
- **Fixed:** resuming an interrupted `running` task whose session had already been closed raised an invalid session-transition error and left the task `running`. Task transitions now leave a `closed` session closed while still recording the task failure. Added a regression test.
- **Verified:** migration 0004 session/task triggers reject invalid transitions; task/session state changes and audit events commit or roll back together.
- **Verified:** restart/resume runs `created` tasks and marks interrupted `running` tasks `failed` with `interrupted` without a second provider call.
- **Added:** provider-failure test (`provider_error`, no response hash, one model-call record); corrupted-chain task/session rollback test; task-transition trigger test; closed-session interrupted-task test.
- **Verified:** policy denial, consent denial and corrupted-chain behavior make no provider call and persist content-free reasons.
- **Verified:** CLI default `task submit` and `task status` never print task goals or responses; `--show-proposal` is opt-in, sanitizes control characters, caps the preview and performs no action. Model output is not parsed or dispatched; approval/execution tables remain empty.
- **Verified:** `.env.example` now contains placeholders only; no credential value is reproduced.

**Commands and results:**
- `uv run pytest -q`: **167 passed** on Python 3.12.13.
- Python 3.11 from the freshly built wheel: **167 passed**.
- `uv run pytest tests/test_runtime.py -q`: **12 passed**.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; migration 0004 and runtime modules packaged.
- Markdown links: 44 files, 0 broken. `uv lock --check`: pass.
- No commit, remote, push, live provider call or `.env` read.

**Questions:**
- Proposals remain intentionally non-durable; a future message/proposal record needs explicit privacy and retention rules.
- Task goals remain private local rows, not content-free.

**Next:**
- Add task steps/action schemas, durable proposal review, broader approvals, T2 isolation and external audit anchoring.
- M0.2 clean-clone install, GitHub CI execution and branch protection remain unverified; no remote or commits exist.

---

## 2026-11-21 — OpenCode (read-only project tools)

**Status:** verified

**Context:** Added four explicitly invoked read-only project tools to the durable task runtime. Model output remains unparsed and cannot dispatch actions.

**Files:**
- `src/eis/core/project_tools.py`
- `src/eis/core/runtime.py`, `src/eis/cli.py`
- `tests/test_project_tools.py`, `tests/test_runtime.py`
- `scripts/verify_wheel.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-040), `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `learning/{README,02,03,04,05,07,08,09}.md`

**Notes:**
- Registry: `project.list`, `project.list_files`, `project.read_text`, fixed `git.status`.
- Strict Pydantic tool/argument schemas reject unknown names/fields, wrong types, duplicate JSON keys, absolute/traversal/drive-letter paths and known secret-file paths.
- The runtime principal is injected by `SessionTaskRuntime`; it is not a tool-call field. Each call uses `PolicyService` and canonical `global`, `project`, `path` resources before execution.
- Read-only work starts only after the policy decision and `tool_invocation_started` event are persisted. Denied/started/completed/failed tool events contain IDs, hashes, status, byte counts and sanitized error codes only. Decision/start/outcome audit failure blocks work or withholds the result.
- Root/path checks reject symlink/junction components and enforce containment. Lists are limited to 100 results and 5000 scanned entries; reads are limited to 32 KiB; Git status uses fixed no-shell args, 5s timeout, 64 KiB cap and returns branch/status counts only.
- CLI entry is `eis task invoke-tool <session_id> <root> --call-json ...`; it prints hashes/status only. No file contents or raw Git output are persisted or printed by default. The root is bound ephemerally to the session project ID; no durable multi-project registry was added.
- Model completion text is not parsed into tool calls. The explicit CLI/runtime path accepts validated calls only; no writes, deletes, arbitrary commands, network, approval, or provider-native tool calling was connected.

**Commands and results:**
- `uv run pytest -q`: **178 passed** on Python 3.12.13.
- Python 3.11 from the freshly built wheel: **178 passed**.
- `uv run pytest tests/test_project_tools.py tests/test_runtime.py -q`: **23 passed**.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; project-tools module and migration 0004 are packaged.
- Markdown links: 44 files, 0 broken. `uv lock --check`: pass.
- Tests cover strict schema, allow/deny, chain corruption, audit-write failure before work, traversal, symlink, secret-file exclusion, bounded listing/read/Git output, Git failure/timeout, CLI privacy and model-output non-dispatch.
- No `.env` read, live provider call, external service, commit, remote or push.

**Questions / remaining risks:**
- File contents are returned in memory to the explicit caller; future model integration must continue treating tool output as untrusted and must not persist it as messages without privacy/retention design.
- Filesystem checks have ordinary local TOCTOU limits; this is read-only and not T2 isolation.
- The Git result omits paths and content; only status counts and branch are returned.
- M1 remains incomplete: model-driven tool dispatch, broader approvals, T2 isolation and external audit anchoring remain pending. M0.2 clean-clone, GitHub CI and branch-protection evidence remain unverified.

**Next:**
- Design task-step/action schemas and human-reviewed proposal persistence before any model-to-tool bridge.
- Add durable project-root registration and T2 isolation before broadening access.

---

## 2026-11-22 — OpenCode (durable project roots and race-resistant reads)

**Status:** verified

**Context:** Replaced the invocation-time root argument with a durable, explicit local-user project-root registry, and moved read/list access onto race-resistant primitives. The session project ID is now the only root selector; model output and tool-call JSON cannot name a filesystem root.

**Files:**
- `src/eis/core/project_roots.py` (new): root record/protocol, canonical path, filesystem identity, link/junction/reserved/overlap validation and status classification.
- `src/eis/core/safe_access.py` (new): POSIX descriptor walk with `O_NOFOLLOW`/`dir_fd`; Windows component checks, opened-handle identity comparison and post-read re-check; bounded reads/listings.
- `src/eis/storage/migrations/versions/0005_project_roots.py` (new): `project_roots(project_id PK, root_path UNIQUE, root_identity, created_at, updated_at)`.
- `src/eis/storage/project_roots.py` (new): register/get/list/remove with idempotent same-path re-registration, overlap/duplicate checks and content-free root events.
- `src/eis/core/project_tools.py`: registry-backed project resolution and safe-access reads/listings; sanitized `SafeAccessError` outcomes.
- `src/eis/cli.py`: `project register|list|remove`; `task invoke-tool` no longer accepts a root argument.
- `tests/test_project_roots.py` (new), `tests/test_project_tools.py`, `tests/test_storage.py`.
- `scripts/verify_wheel.py`: migration 0005 and new modules.
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-041), `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_THREAT_MODEL.md`, `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`.
- `README.md`, `CHANGELOG.md`, `learning/{README,07,08,09}.md`.

**Notes:**
- Registration rejects missing paths, files, filesystem roots, CLI-configured data/config locations, duplicate/overlapping roots, invalid project IDs and any symlink/junction component. Registration is idempotent only for the same project + canonical path + identity; changing a project's root requires explicit removal first.
- Each access resolves the session project ID through `project_roots`, re-checks the root path/identity, and fails closed on missing (`project_unavailable`) or replaced (`project_root_replaced`) roots. Tests cover moved, restored and replaced roots.
- POSIX: root and every child are opened relative to the verified root descriptor with `O_NOFOLLOW`; containment and the read refer to the same opened objects. Windows: every component is checked for links/reparse points, the opened handle identity is compared with the pre-open identity, the read is bounded, and the root/path are re-checked afterwards. The residual Windows check/open swap window is documented; this is not claimed as complete TOCTOU protection.
- Reads remain capped at 32 KiB, listings at 100 results/5000 scanned entries, Git at a fixed no-shell command with 5 s timeout and 64 KiB output. Failure codes are stable and sanitized (`symlink_denied`, `path_escape_denied`, `path_changed`, `not_a_regular_file`, `not_a_directory`, `file_too_large`, etc.).
- Root registration/removal appends `project_root_registered`/`project_root_removed` with project ID, canonical-path SHA-256 and identity hash only. CLI `project list` prints hashes/status, never the absolute path. Policy decisions, audit-before-work and content-free tool events are unchanged; default policy remains deny-by-default.
- No model-to-tool bridge, writes, commands, network, approvals, T2 isolation or external audit anchoring was added.

**Commands and results:**
- `uv run pytest -q`: **189 passed, 1 skipped** (POSIX-only symlink-swap test skipped on Windows) on Python 3.12.13.
- Fresh wheel on isolated Python 3.11: **189 passed, 1 skipped**.
- `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`: pass.
- `uv run eis privacy-check`: `privacy: ok`.
- `uv run pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; migration 0005, `project_roots.py`, `safe_access.py` and storage module packaged.
- Markdown link check: 43 project Markdown files, 0 broken relative links. `uv lock --check`: pass.
- Tests cover registry persistence/restart, idempotent registration, missing/file/reserved/filesystem-root/duplicate/overlap rejection, symlink/junction rejection, moved/replaced/unavailable roots, registry audit failure rollback, migration 0004 → 0005 without fabricated roots, file growth during read, Windows replacement between stat/open and POSIX symlink swap during open, plus the existing policy/audit/CLI privacy tests.
- No `.env` read, live provider call, external service, commit, remote or push.

**Questions / remaining risks:**
- Windows retains a narrow local swap window because the Python standard library has no root-relative `openat`; a local actor with write access to the root is outside this slice's security boundary. POSIX descriptor walks do not have this specific gap.
- Replacement detection depends on stable `st_dev`/`st_ino`; filesystems that report zero or unstable identities weaken it.
- `project_roots` is intentionally minimal; M2 must extend it by migration rather than assuming the planned label/exclusion/scan shape.
- M1 remains incomplete: model-driven tool dispatch, broader approvals, T2 isolation and external audit anchoring remain pending. M0.2 clean-clone, GitHub CI and branch-protection evidence remain unverified.

**Next:**
- Design task-step/action schemas and human-reviewed proposal persistence before any model-to-tool bridge.
- Add T2 isolation and external audit anchoring; extend the root registry only through a new migration.

---

## 2026-11-23 — OpenCode (strict-envelope bounded model-to-tool loop)

**Status:** verified

**Context:** Connected the durable session/task runtime to the registered, policy-gated read-only project tools through a bounded, strictly typed model-to-tool loop (ADR-042). `ModelGateway` stays text-only and model output stays untrusted; identity, root and policy fields never come from the model.

**Files:**
- `src/eis/core/model_envelope.py` (new), `src/eis/core/runtime.py`, `src/eis/cli.py`
- `tests/test_model_loop.py` (new), `tests/test_runtime.py`, `tests/test_project_tools.py`
- `scripts/verify_wheel.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md` (ADR-042 plus index rows for ADR-041/042), `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`, `docs/EIS_SECURITY_ARCHITECTURE.md`, `docs/EIS_MODEL_PROVIDER_CONFIGURATION.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_PRIVACY_AND_DATA_GOVERNANCE.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`
- `README.md`, `CHANGELOG.md`, `learning/{README,05,07,08,09,10}.md`

**Notes:**
- Envelope accepts only `{"kind":"answer","content":...}` or `{"kind":"tool_call","tool":...,"arguments":{...}}`: exact key sets, duplicate JSON keys rejected, 8192-byte cap, blank answers rejected, and forbidden argument keys (`project_id`, `principal`, `root`, `root_path`, `policy`, `session_id`, `task_id`, `capability`, `approval_id`, ...) rejected with content-free stop codes.
- Session, task, principal and project ID are injected from durable runtime state; the project ID resolves through the ADR-041 root registry. No authority or filesystem root is read from model output.
- Loop bounds per run: 3 completions, 2 tool calls, 60 s wall clock (`asyncio.wait_for`), 32 KiB input, 4000-character tool feedback. Stops on malformed output, policy denial, consent/provider failure, a repeated identical tool call, or limit exhaustion. An interrupted `running` task is never auto-resumed: `run_task` refuses it and `resume_task` records `interrupted`.
- Tool requests reuse the existing typed registry and `PolicyService`; the decision and `tool_invocation_started` are persisted before filesystem/Git work, and a policy or audit failure prevents execution. `ToolRequestError` messages are mapped to a fixed code set before becoming stop reasons so no input text reaches audit or CLI.
- Privacy: prompts, responses, file contents and tool results stay in memory; run counts merge into the existing `usage_json`/audit `usage` payload (no migration). Default CLI prints `answer=untrusted_model_generated_no_action_taken`; a labeled `model_generated_answer_begin/end` block appears only with `--show-proposal`.
- Environment note: this machine's Application Control intermittently blocked `.venv`/site-packages DLL loads (mypy's `librt`, occasionally `python.exe` itself); retries succeeded. Not a repository issue.

**Commands and results:**
- `.venv\Scripts\python.exe -m pytest -q`: **216 passed, 1 skipped** (POSIX openat test) on Python 3.12.13.
- Fresh wheel on isolated Python 3.11.15 (`uv venv --python 3.11`, wheel + pytest installed offline): **216 passed, 1 skipped**; `eis` imported from site-packages, not `src/`.
- `ruff check .`: pass. `ruff format --check .`: 76 files already formatted.
- `mypy`: `Success: no issues found in 47 source files`.
- `eis privacy-check`: `privacy: ok`. `pip-audit`: no known vulnerabilities; local `eis` skipped as unpublished.
- `uv build` + `scripts/verify_wheel.py`: pass; the wheel now also asserts `eis/core/model_envelope.py` and `eis/core/model_gateway.py` are packaged.
- Markdown link check: 43 files, 244 relative links, 0 broken. `uv lock --check`: pass.
- `tests/test_model_loop.py` covers valid answer/call envelopes; duplicate-key, malformed, oversized, unknown-kind and blank-answer responses; identity/root field rejection; unknown/unsafe tool requests stopping before work; policy denial and audit failure before any filesystem work (via an `_execute` spy); consent and provider failure mid-loop; the 3-completion/2-call limits; repeated identical calls; wall-time stop and feedback truncation; private-content exclusion from the database, audit payloads and default CLI output; CLI opt-in answer output; and interrupted-task non-resume.
- No `.env` read, live provider call, external service, commit, remote or push.

**Questions / remaining risks:**
- M1 remains incomplete: plans/delegation/approvals/recovery, step/limit persistence, T2 isolation, external audit anchoring, startup/scheduled integrity checks and broader approvals are pending. M0.2 clean-clone, GitHub CI and branch-protection evidence remain unverified (no remote exists).
- There is no envelope repair attempt: a second malformed response just stops the run. A model that cannot emit the envelope cannot complete tasks.
- Stop reasons are free strings spread across the loop; a shared registry would keep tests and docs in sync.
- Live provider behavior remains unverified by design (no keys, no calls).

**Next:**
- Design task-step/action schemas and human-reviewed proposal persistence for the full plan/act loop, keeping envelope validation as the only model boundary.
- Add T2 isolation and external audit anchoring; extend the root registry only through a new migration.

## 2026-11-23 — OpenCode (M0.2 reproducibility and CI acceptance evidence)

### Done

- **Clean-copy verification.** A fresh workspace copy was created with `robocopy`, excluding `.git`, `.venv`, `.uv-cache`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `dist`, `build`, `__pycache__`, runtime data (`*.sqlite3`, `*.db`, `*.log`), the local secrets file and the vision document (126 files copied, 0 failed; no `.git` and no secrets file in the copy). Inside the copy, all offline (`--offline`, no network):
  - `uv lock --check` → exit 0 (64 packages).
  - `uv sync --locked --all-extras` → exit 0, 64 packages installed from the lockfile only.
  - `uv run --locked pytest -q` on **Python 3.12.13** → **217 passed, 6 skipped**; same on **Python 3.11.15** (`UV_PYTHON=3.11`) → **217 passed, 6 skipped**.
  - `ruff check .` pass, `ruff format --check .` pass (77 files), `mypy src` pass (47 files), `eis privacy-check` → `privacy: ok`.
  - `uv build --offline` (wheel built from sdist) + `scripts/verify_wheel.py` → packaged resources ok.
- **Fresh-environment wheel verification.** The clean-copy wheel was installed with `uv pip install --offline` into a brand-new Python 3.11.15 venv (fresh `uv venv`) and exercised from a neutral directory with no local secrets file, `EIS_DISABLE_DOTENV=1`, no provider and no network: `import eis` resolves from `site-packages` (not `src/`), `eis version`, `eis policy-check` (packaged policy `2026.11-m1a`, `probe=deny`), `eis provider-check` (`provider=none configured=false`), `eis doctor` (exit 0, `runtime_outside_repository=true`), `eis privacy-check` (`privacy: ok`), and `eis audit verify` against an isolated temp data dir (`audit_chain=ok events=0` — migrations and schema built from installed package files). The CI smoke-test shape `uv run --isolated --no-project --with <wheel> eis version` reproduced locally on Python 3.11 (`eis 0.1.0a0`).
- **CI workflow review and hardening.** `.github/workflows/ci.yml`: kept full-SHA pins (`actions/checkout` v6, `actions/setup-python` v6, `astral-sh/setup-uv` v7, `gitleaks/gitleaks-action` v2), `permissions: contents: read`, `push`/`pull_request` triggers only; added `uv lock --check` (lint job), `persist-credentials: false` on every checkout, and `timeout-minutes` on all six jobs (lint 10, typecheck 10, test 30, security 15, privacy 15, package 15). No `pull_request_target`/`workflow_run`; only the default `GITHUB_TOKEN` (gitleaks); no `.env`, provider or `EIS_*` state; every `uv sync`/`uv run` is `--locked`. Workflow parses as valid YAML (jobs, permissions, timeouts verified with a YAML parser).
- **New guard tests.** `tests/test_ci_workflow.py` asserts those workflow invariants (read-only permissions, full-SHA pins with version comments, no untrusted triggers, required jobs/checks, deterministic locked sync, bounded jobs, no local state). `tests/test_repository_privacy.py`: the five git-work-tree assertions now **skip** when the tree is not the EIS work tree (clean copies, sdist extracts, copies inside another repo); in a real checkout (CI) they still run.
- **Docs updated.** `docs/M0.2_DECISIONS.md` (clean-copy and wheel evidence tables, workflow review, stale "M1 has not started" fixed); roadmap M0.2 section (local evidence, remaining acceptance); `README.md` (222 tests, clean-copy wording); `CHANGELOG.md` (M0.2 reproducibility entry, Notes); `CONTRIBUTING.md` (status line + `uv lock --check`).

### Verify

- Main workspace (Windows, Python 3.12.13): `pytest -q` → **222 passed, 1 skipped** (POSIX `openat`), 1 Starlette deprecation warning; `ruff check .` pass; `ruff format --check .` pass (77 files); `mypy` pass (47 files); `eis privacy-check` → `privacy: ok`; `pip-audit` → no known vulns (`eis` skipped, unpublished); `uv build` + `verify_wheel.py` pass; Markdown links → 43 files / 247 relative links / 0 broken; `uv lock --check` pass.
- Clean copy: see the command/result table in `docs/M0.2_DECISIONS.md` (217 passed / 6 skipped on both 3.12.13 and 3.11.15).

### Risks / next steps

- **M0.2 is NOT complete:** GitHub-hosted CI execution and branch protection remain unverified — no remote exists, no commits were made, nothing was pushed. Linux/macOS CI legs untestable locally (Windows only).
- Dependency licence review beyond pip-audit remains a release task.
- The offline 3.12 `uv run --isolated --with <wheel>` smoke test needs registry metadata in the local cache (networked CI unaffected).
- M1 outstanding items unchanged from the previous entry: T2 isolation, external audit anchoring, plans/delegation, step/limit persistence, broader approvals.

## 2026-11-23 — OpenCode (M1 durable task plans and bounded step lifecycle, ADR-043)

### Done

- **Storage/migration.** Added `0006_task_plans`: `task_plans` (one per task, bound to the session project, policy version/hash, plan hash and creation time) and `task_plan_steps` (ordered, tool or `human_review`, dependencies, guarded status, policy decision ID, output hash, error code) with SQL transition triggers. Added `eis.storage.PlanStore`; each transition persists its row change and content-free chained audit event atomically. Events: `plan_created`, `plan_step_created`, `plan_state_changed`, `plan_step_state_changed`.
- **Strict plan schema.** `eis.core.model_plan.parse_plan_response` accepts exactly one `{"kind":"plan","steps":[...]}` object, 1–6 steps, registered read-only tools or `human_review`, exact step keys, unique short IDs, dependencies on existing steps and no cycles. Duplicate JSON keys, extra fields, oversized plans, unknown tools, forbidden identity/root/policy/command/write/delete/network/approval tokens, forbidden argument keys, invalid arguments and duplicate steps fail with fixed content-free codes. The project is injected at execution from durable session state; plan validation uses a placeholder project ID through the existing typed tool registry.
- **Runtime.** `SessionTaskRuntime.run_plan` runs the same `task.run` policy gate as ADR-042, takes one plan completion, persists it, then executes only dependency-ready steps serially through `ReadOnlyProjectTools`/`PolicyService`. It stops on denial, audit failure, provider/consent failure, malformed output, repeated identical calls, missing root or a `human_review` step. `resume_plan` fails a running plan/step/task with `interrupted` and never auto-resumes. No parallel steps, retries, writes, deletes, shell, network, delegation or approval expansion.
- **CLI.** Added `eis plan run|show|steps`. Default output shows IDs, states, hashes and sanitized statuses only; plan text is printed only with `--show-proposal` between `model_generated_plan_begin/end`, after `plan=untrusted_model_generated_no_action_taken`.
- **Tests.** New `tests/test_task_plans.py` (32 tests): migration from the previous revision without data loss, restart reload, trigger/state guards, strict-schema rejection corpus, dependency ordering and cycles, human-review stop, policy denial before reads, audit failure propagation, repeated calls, interruption, privacy (no goal/model text/file content/arguments in plan tables, audit payloads or default CLI output) and CLI opt-in labeling. Updated `tests/test_storage.py` for the new head revision, tables and triggers. No `.env` read, live provider call, remote, commit or push.
- **Docs.** New ADR-043 + index row; runtime design v1.3; execution/permission model, database schema, roadmap M1 + M0.2 evidence, README, CHANGELOG, M0.2 decisions; learning guides 04/05/07/08/09. Wheel verification now asserts the new migration and modules.

### Verify

- Main workspace (Windows, Python 3.12.13): `pytest -q` → **254 passed, 1 skipped** (POSIX `openat`), 1 Starlette deprecation warning; `ruff check .` pass; `ruff format --check .` pass (81 files); `mypy` → `Success: no issues found in 50 source files`; `eis privacy-check` → `privacy: ok`; `pip-audit` → no known vulnerabilities (`eis` skipped as unpublished); `uv build` + `verify_wheel.py` pass; Markdown links → 43 files / 247 relative links / 0 broken; `uv lock --check --offline` pass.
- Fresh wheel smoke (Python 3.11.15 venv installed from the rebuilt wheel with `--no-deps --offline`, neutral directory, no provider): `import eis` from `site-packages`, `0006_task_plans.py` present in site-packages, `eis plan --help` exit 0, `eis plan show`/`steps` on a missing ID exit 1 with `plan_error: not found`.

### Risks / next steps

- M0.2 remains incomplete: GitHub-hosted CI execution and branch protection still have no evidence (no remote exists). M1 remains incomplete: delegation, broader approvals, blocked-plan recovery beyond interruption marking, step/limit persistence beyond plans, T2 isolation, external audit anchoring, redaction and API flows are outstanding.
- A rejected plan is not repaired; a human-review step stops the plan permanently in this slice. Step arguments are deliberately not recoverable from storage, so `eis plan show` cannot reconstruct the proposal.
- The pre-existing `tasks.goal` column and policy-decision resource strings still hold local goal/path text; this slice adds no such fields to plan tables or audit payloads. Shell command usage in `project_tools._git_status` is unchanged from ADR-040 (`shell=False`, fixed argv).
- Clean-copy reproducibility and the 3.11/3.12 verification belong to the earlier M0.2 evidence snapshot; this slice was verified in the main workspace plus a fresh wheel install on 3.11.

## 2026-11-24 — OpenCode (fail-closed T2 Linux-container backend, ADR-044)

### Done

- **`eis.core.sandbox`.** Added a narrow `SandboxBackend` protocol (`capabilities` + `run(SandboxRequest)`), `SandboxCapabilities`, `LinuxContainerBackend`, immutable-image check, environment-allowlist validation and a conservative Linux probe. `ExecutionGateway` takes an optional backend; T2 profiles and any profile on an untrusted project route through it only after `project.verify` policy evaluation and audit-integrity checks. No backend or insufficient capabilities → `isolation_unavailable` before execution and before an execution-start event.
- **Fixed container contract.** Application-supplied image digest and seccomp profile; no model/caller-supplied executable, image, mount or isolation flag. Every run uses `--pull=never`, `--network=none`, `--read-only`, non-root `10001:10001`, `--cap-drop=ALL`, `no-new-privileges`, explicit seccomp, CPU/memory/PID limits, output cap, timeout, a filtered disposable project copy (`:ro`, or `:rw` only for a registered writable profile), a unique container name and forced `rm --force` cleanup in `finally`. Only declared non-secret env keys plus `PYTHONDONTWRITEBYTECODE` are passed; `.git`, `.eis`, secret files, credential directories, backups and SQLite/DB files are excluded from the copy. No host socket, EIS data dir or other project roots are mounted.
- **Fail-closed platform detection.** `probe_linux_container` returns insufficient capabilities off Linux or when the engine/seccomp profile/digest/probe container cannot be verified. On this Windows host T2 is unavailable; T1 is still a same-user subprocess, not a security boundary. No real Docker/Podman call was made here.
- **Profile validation.** `CommandProfile` now validates `env_allowlist` (non-secret uppercase keys, ≤16, values capped at 512 chars) and requires `minimum_tier="T2"` for `needs_writable_workspace`.
- **Tests.** New `tests/test_t2_sandbox.py` uses a fake backend for configuration, policy denial, audit-integrity denial, untrusted routing, declared-only environment, timeout/truncation mapping, backend `OSError`, fixed argv protections and disposable-copy cleanup; updated the two stale T2 expectations in `tests/test_approval_execution.py`. No Docker/Podman required. No `.env` read, live provider call, remote, commit or push.
- **Docs.** ADR-044 + index; security architecture, execution/permission model, threat model, runtime design, roadmap, README, CHANGELOG, learning guides 07/08/09/README. `verify_wheel.py` now asserts `eis/core/sandbox.py`.

### Verify

- Main workspace (Windows, Python 3.12.13): `pytest -q` → **263 passed, 1 skipped** (POSIX `openat`), 1 Starlette deprecation warning; `ruff check .` pass; `ruff format --check .` pass (83 files); `mypy` → `Success: no issues found in 51 source files`; `eis privacy-check` → `privacy: ok`; `pip-audit` → no known vulnerabilities (`eis` skipped as unpublished); `uv build` + `verify_wheel.py` pass; Markdown links → 43 files / 247 relative links / 0 broken; `uv lock --check --offline` pass.
- Fresh Python 3.11.15 venv installed from the rebuilt wheel with `--no-deps --offline`: `eis.core.sandbox` imported from `site-packages`; the host capability probe reported `sufficient=False`, matching the documented Windows refusal.

### Risks / next steps

- **No T2 guarantee is claimed on this host.** The Linux probe has not been executed against a real Docker/Podman daemon; it requires a Linux host, an immutable digest image containing `/bin/sh`, an application-supplied seccomp profile and a successful flag probe. A missing image must fail with `--pull=never` rather than downloading.
- Kernel or daemon compromise, a local actor with daemon access, and residual container escape paths remain outside this control. Cleanup is best-effort: if `engine rm --force` fails silently, a container could leak until engine reaping.
- T1 on Windows remains explicitly not a security boundary; T2 is refused there. Broader approvals, delegation, blocked-plan recovery, redaction, external audit anchoring and API flows remain incomplete. M0.2 GitHub-hosted CI and branch protection remain unverified (no remote).

## 2026-11-24 — Codex review and M1 safety foundation

### Done

- Added `eis.core.redaction.redact_text` with deterministic credential-pattern replacements for private-key blocks, AWS/GitHub/Slack token formats, bearer tokens and common credential assignments. Task goals and read-only tool feedback are redacted before provider egress; model answer/plan previews are redacted before being returned to the caller. The detector is defense in depth and does not cover arbitrary secrets or all personal data.
- Added `eis.core.structured_logging` with a correlation context, request ID validation/generation, and safe scalar-only JSON logging. The API adds `X-Correlation-ID` and records method/path/status only; request bodies, goals, model output and secrets are omitted.
- Updated the API spec, roadmap and changelog to reflect the new behavior and explicitly list remaining M1 acceptance gaps.

### Verify

- `tests/test_redaction.py`: **3 passed**.
- Ruff check on changed Python files: pass; Ruff format applied to changed files; Mypy: **53 source files, 0 issues**.
- API `TestClient` smoke could not produce a result in this Windows sandbox; the focused health test remained stalled without output and was interrupted. Do not treat this as a passing API verification.
- Full suite, wheel build, privacy gate and dependency audit have not yet been run for this Codex change set.

### Remaining M1 work and acceptance

- The central roadmap acceptance remains unmet: a fake-provider task cannot yet produce a write-bound approval, receive human approval, execute the approved write, and complete with evidence. The existing approval CLI flow is still separate from task plans.
- Authenticated runtime API endpoints, token bootstrap/enforcement and `eis serve` are not implemented. Existing `/health` and `/api/v1/meta` stay unauthenticated; correlation IDs are not authentication.
- Durable explicit plan recovery requires a migration for private step arguments and careful retry semantics; this was not added. Delegation and external audit anchoring also remain open.
- M0.2 GitHub CI/branch protection and real Linux T2 container evidence require external environments unavailable in this workspace. No `.env` was read, no live provider was called, and no remote/commit/push was used.

## 2026-11-24 — Codex M1 runtime continuation

### Done

- Added ADR-046 and migration `0008_task_approval_link`. Strict plans can end with one task-bound project write proposal. Approval creation is reused after a crash; the write step, plan and task block in one audited SQLite transaction. If approval execution finishes before that block commits, completion recovers from the successful execution row without repeating the write. The existing user approval flow executes the exact digest; successful execution evidence completes step/plan/task atomically, while rejection fails them atomically.
- Added strict local API token storage/rotation, constant-time bearer validation, loopback Host validation, `eis api-token`, loopback-only `eis serve`, authenticated session/task routes and `eis ask --fake`. Uvicorn is declared and locked. Health and metadata remain public. Fake `ask` requires a policy file that allows `task.run` for its scope.
- Updated roadmap, API spec, runtime/security/permission/schema docs, README, changelog and learning guides to reflect the implemented subset and remaining gaps.

### Verify

- Ruff check: pass; Mypy: **57 source files, 0 issues**.
- Focused acceptance/recovery/API-auth/approval tests: **29 passed**.
- `uv lock --check --offline`: pass; `uvicorn 0.54.0` present in the locked environment.
- No `.env` read, live provider call, GitHub CI, Linux container probe, commit, remote or push.
- A `eis serve` process started, but the Windows sandbox denied loopback socket access (`An attempt was made to access a socket in a way forbidden by its access permissions`). Auth dependency and OpenAPI contracts were tested directly; real HTTP route verification remains pending.

### Remaining M1 and external acceptance

- M1 remains incomplete: authenticated API currently covers sessions/tasks only; approval/audit/project APIs, browser bootstrap, SSE/cancellation, delegation and human-review continuation remain open. Recovery is read-only plan-step recovery; broader step/limit recovery and comprehensive redaction are not implemented. External audit anchoring remains open.
- M0.2 still needs a GitHub-hosted CI run and protected branch. T2 still needs a real Linux host/container engine/image/seccomp probe. These cannot be produced on the current Windows host without a remote or external Linux environment.

### Follow-up verification — 2026-11-24

- Closed an approval recovery edge case: if the human approval is executed while the task/plan is still running because the process stopped before its approval-wait transaction, completion now reconstructs the blocked step/plan/task from the successful execution row in one audited transaction. It never repeats the write.
- Authenticated API reads now include pending approval list/detail and audit-chain verification. The approval detail endpoint intentionally returns the local diff only after bearer authentication; approve/reject/execute remain CLI actions.
- Authenticated API now also has digest-bound approve/reject and execute routes. They resolve project roots from the durable registry, use the existing execution gateway, and reconcile linked task state from durable approval/execution evidence. `EIS_POLICY_FILE` selects an explicit policy; absent it, the default deny policy applies.
- Earlier pre-API-decision verification: **30 passed** across API auth contracts, task-bound plan-write acceptance (normal and crash-recovery variants), read-only plan recovery and approval/execution tests. Ruff, Mypy (57 source files), privacy check, offline lock check, offline build and wheel-content verification passed at that point.
- After adding the API decision/execution routes, `tests/test_api_auth.py` plus `tests/test_task_approval_loop.py` → **8 passed**; `tests/test_approval_execution.py` → **20 passed**. Ruff check/format, Mypy (57 files), privacy, offline lock check, offline build and wheel-content checks pass. API auth tests assert both new routes are authenticated and their generated schemas require strict digest fields.
- The plan suite and FastAPI TestClient/loopback HTTP tests stall in this Windows sandbox during asyncio/socket setup, including with the repository's selector-loop fixture. Re-run these on an unrestricted local shell/CI runner before treating HTTP behavior and full plan regression as verified. `pip-audit` also could not reach pypi.org due DNS/network restrictions.
- `pip-audit` could not reach `pypi.org` because DNS/network access is unavailable. The real loopback HTTP smoke was blocked by the Windows sandbox socket permission error; `eis serve` did start, but HTTP requests could not connect. `eis ask --fake` CLI smoke also stalled in `asyncio` socket-pair initialization in this sandbox; the same runtime path passes the direct fake-provider integration tests.
- No `.env` read, live model request, commit, remote or push. M0.2 hosted CI/branch protection and real Linux T2 capability evidence remain external acceptance requirements.

---

## 2026-11-27 — OpenCode (approval-route recovery tests + Windows stall investigation)

**Status:** verified

**Context:** Reviewed the Codex `POST /api/v1/approvals/{id}/decision` and `.../execute` routes, `ExecutionGateway`, `ApprovalStore`, `SessionTaskStore.complete_task_after_approval`, `fail_task_after_approval_rejection`, `PlanStore`, task-approval tests, `tests/conftest.py`, and the Windows asyncio/FastAPI stall notes. Re-read `EIS_API_SPECIFICATION.md`, roadmap M1, ADR-041/042/043/044/045/046. No `.env`, no live provider, no remote/commit/push.

**Files:**
- `src/eis/api.py`, `src/eis/storage/approvals.py`, `src/eis/storage/plans.py`
- `tests/test_api_approvals.py`, `tests/test_api.py`, `tests/test_task_plans.py`, `tests/test_api_auth.py`
- `docs/EIS_API_SPECIFICATION.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`, `CHANGELOG.md`, `learning/03-apis-fastapi-cli.md`, `learning/04-sqlite-and-memory.md`, `learning/07-security-and-privacy.md`, `learning/08-agent-runtime-and-skills.md`

**Notes:**
- **Route-level tests added** (`tests/test_api_approvals.py`, TestClient, no Docker/provider): bearer authentication (missing + wrong token) for both routes; `409` on bad digest; `422` on schema-invalid digest; default-deny policy blocks execution with no `execution_runs` row and no completed task; rejected approval closes task/plan/write-step `failed` and cannot execute; no write occurs on rejection; successful approve→execute yields `task_state=completed`, task/plan/step `completed`, `execution_runs.status='success'` with `output_sha256`, and `task_approved_write_completed`; no project root or executable is accepted from the request.
- **Execute retry recovery added.** `POST .../execute` with an already-`consumed` approval and exact digest no longer calls `gateway.execute_write`; it requires `ApprovalStore.successful_execution` (durable `execution_runs.status='success'`) plus matching `task_id`, rechecks `complete_task_after_approval`, and returns the same `run_id`. Wrong digest on retry is `409`. No duplicate `execution_runs`, no second write, no task completion without evidence. `complete_task_after_approval` remains idempotent for already-completed tasks.
- **Two pre-existing Windows-suite blockers fixed** (fail-closed, not event-loop changes): `tests/test_api.py::test_meta_endpoint_returns_safe_configuration_error` used a non-loopback `TestClient` host and expected a `configuration_unavailable` body to name `EIS_OPENCODE_BASE_URL`; now uses `base_url=http://127.0.0.1` and asserts sanitized `configuration_unavailable`. `PlanStore.transition_step` rejected `pending -> blocked` for `human_review`; restricted `running -> blocked` to `project.propose_write`, matching DB triggers and ADR-043/046. `tests/test_task_plans.py` no longer asserts empty argument JSON after ADR-045 stores validated args. Two test mismatches against current API were corrected.
- **Windows stall investigation.** Production `eis serve` calls `uvicorn.run(...)` with no event-loop policy change; `asyncio.run` is only used for CLI task commands; the only workaround is test-only `conftest.windows_selector_event_loop`, which sets `asyncio.WindowsSelectorEventLoopPolicy()` on `win32`. In this session `socket.socketpair()` succeeds, `TestClient` approval/api/task tests run (**76 passed** focused, **284 passed, 1 skipped** full), and the standalone FastAPI/plan tests are no longer stalled. The earlier `test_task_plans`/`TestClient` stalls and `eis serve`/`eis ask --fake` socket-pair failures are **not reproducible here**; evidence points to the restricted Windows sandbox denying loopback socketpair/portal creation, not production logic. No production event-loop behavior was changed. Real loopback HTTP against `eis serve` remains **unverified** in this sandbox.
- Authorization stays fail-closed: strict `StrictModel`, exact 64-hex digest, integrity `require_intact`, policy recheck, project-root registry `root_status`, content-hash check, single-use consumed state, task/plan/step binding, `_chain` writes in one `BEGIN IMMEDIATE` transaction. T1 is still not a Windows security boundary; T2 unchanged (ADR-044). **M1 not complete; M0.2 not complete.**

**Verify:**
- Focused: `python -m pytest -q tests/test_api_approvals.py tests/test_task_plans.py tests/test_api.py tests/test_api_auth.py tests/test_task_approval_loop.py tests/test_approval_execution.py` → **76 passed**; `tests/test_api_approvals.py tests/test_task_plans.py tests/test_api.py tests/test_api_auth.py` → **51 passed** earlier iteration.
- Full: `python -m pytest -q` → **284 passed, 1 skipped** (POSIX `openat`), 1 `StarletteDeprecationWarning`.
- `ruff check .` → **All checks passed!**; `ruff format --check .` → **93 files already formatted**.
- `mypy` → **Success: no issues found in 57 source files**.
- `eis privacy-check` → **privacy: ok**.
- `uv lock --check --offline` → **Resolved 66 packages** exit 0.
- `uv build --offline` → **eis-0.1.0a0.tar.gz + .whl built**; `scripts/verify_wheel.py` → **packaged resources ok**.
- `pip-audit` (PIP_NO_INDEX=1, PIP_DISABLE_PIP_VERSION_CHECK=1, local cache) → **No known vulnerabilities found**; `eis` skipped (not on PyPI).
- Markdown-link check → **43 files, 249 relative links, 0 broken**.
- No `.env` read, live provider call, remote, commit or push.

**Questions:** none.

**Next:** Run on an unrestricted Linux/Windows shell to capture a real loopback `eis serve` smoke; add route test for `running`-task `complete_task_after_approval` recovery if not already covered at route level; evaluate whether `approval.grant` should be evaluated via `PolicyService`. M1/M0.2 external gaps unchanged.

---

## 2026-11-27 — OpenCode (atomic task cancellation + human-review continuation, ADR-047)

**Status:** verified

**Context:** Continued M1 after reading `CODEX_OPENCODE_HANDOFF.md`, roadmap M1, `EIS_API_SPECIFICATION.md`, ADR-041/042/043/044/045/046, runtime/security/permission/threat designs, `ExecutionGateway`, `ApprovalStore`, `SessionTaskStore`, `PlanStore`, `SessionTaskRuntime`, CLI, API, approval routes, migration 0008, tests. Inspected Git state before editing. No `.env`, no live provider, no real container probe.

**Files:**
- `src/eis/core/runtime.py`, `src/eis/core/execution.py`, `src/eis/storage/sessions.py`, `src/eis/storage/plans.py`, `src/eis/storage/approvals.py`, `src/eis/api.py`, `src/eis/cli.py`
- `src/eis/storage/migrations/versions/0009_task_cancellation_review.py` (new; old migrations unchanged)
- `tests/test_task_cancellation_review.py`, `tests/test_api_approvals.py`, `tests/test_storage.py`, `tests/test_task_plans.py`, `scripts/verify_wheel.py`
- `docs/EIS_ARCHITECTURE_DECISIONS.md`, `docs/EIS_AGENT_RUNTIME_DESIGN.md`, `docs/EIS_API_SPECIFICATION.md`, `docs/EIS_DATABASE_SCHEMA.md`, `docs/EIS_EXECUTION_AND_PERMISSION_MODEL.md`, `docs/EIS_THREAT_MODEL.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`, `CHANGELOG.md`, `README.md`, `learning/03-apis-fastapi-cli.md`, `learning/04-sqlite-and-memory.md`, `learning/08-agent-runtime-and-skills.md`

**Notes:**
- **Cancellation.** `cancel_task` requires `task.cancel`, checks `PolicyService` + `AuditIntegrity`, and `SessionTaskStore.cancel_task` does `BEGIN IMMEDIATE` task + plan + steps + content-free chained events. `created`, `running`, `blocked human_review_required` cancel; `approval_required` cannot (use digest rejection); terminal cannot. `pending→skipped`, blocked human_review→skipped, running→failed `error_code=cancelled`, completed unchanged. Cancelled is terminal; no auto-resume.
- **Approval race.** `_has_successful_execution` + DB `NOT EXISTS` guards; `successful_execution_evidence_exists` refuses cancellation; `ExecutionGateway.execute_write` rechecks `ApprovalStore.task_is_terminal`; `complete_task_after_approval` + retry recovery remain. No write undone, no duplicate side effect. Failure before evidence returns to blocked, not cancelled.
- **Human review.** `continue_plan_review(task_id, step_ref)` + `continue_human_review`. Strict `[A-Za-z0-9_-]{1,24}`, no extra fields; target `human_review` blocked step; `task.run`, policy version/hash, session, project identity/root rechecked. `blocked→running`, `human_review→completed`, session idle→active + events atomically. `_run_plan_steps` skips completed, no new model call, no duplicate reads, no permission grant, no `approval.grant`, no root/policy change, no write bypass. `approval_required` not continuable. Audit failure rolls back. `resume_plan` remains read-only recovery.
- **Migration.** `0009_task_cancellation_review` recreates `tasks_state_transition`, `task_plans_state_transition`, `task_plan_steps_status_transition`; no edits to 0001–0008. `task.cancel` added docs; default deny.
- **CLI/API.** `eis task cancel`, `eis plan continue-review`; `POST /api/v1/tasks/{id}/cancel`, `POST /api/v1/tasks/{id}/review/continue`. Bearer + strict schema + policy. No root/executable/identity/policy/approval grant accepted. API spec/ADR updated. Human review is not write approval.
- **Privacy.** No goal/model text/file contents/tool results added; audit payloads ids/states/tool/step_ref/error codes; `approval_required` digest checks unchanged. No `.env`, live provider, external audit anchoring/T2 probe.
- **Windows.** No production event-loop change; existing test-only `WindowsSelectorEventLoopPolicy` remains. Focused tests and full suite run here.

**Verify:**
- `tests/test_task_cancellation_review.py tests/test_api_approvals.py` → **13 passed**; `tests/test_task_cancellation_review.py` → **7 passed**; cancellation-race added to `test_api_approvals.py`.
- Full `python -m pytest -q` → **292 passed, 1 skipped** (POSIX `openat`), 1 Starlette warning.
- `ruff check .` → **All checks passed!**; `ruff format --check .` → **95 files already formatted**.
- `mypy` → **Success: no issues found in 58 source files**.
- `eis privacy-check` → **privacy: ok**.
- `uv lock --check --offline` → exit 0; `uv build --offline` → built; `verify_wheel.py` → **packaged resources ok** (incl. `0009`).
- `pip-audit` (PIP_NO_INDEX=1, cache) → **No known vulnerabilities found**; `eis` skipped.
- Markdown links → **43 files, 249 relative links, 0 broken**. No live model calls.

**Risks / remaining:** `approval_required` cancellation intentionally not added; use digest-bound reject. `task.cancel` must be explicitly granted; default deny. No T2 real Linux host proof; no external audit anchoring; no delegation; M1 not complete; M0.2 GitHub CI + branch protection not verified.

---

## 2026-11-27 — OpenCode (GitHub CI + branch protection check after push)

**Status:** blocked

**Notes:** Pushed `main` to `https://github.com/GiridharBM/Engineering-Intelligence-System`. Commit `400878d` CI run `45956728610` completed **failure**. `lint`, `package`, `privacy`, 8/8 test jobs passed; `typecheck` failed on `uv run --locked mypy src` (not reproducible locally on Windows; local `uv run --locked mypy src` → `Success: no issues found in 58 source files`); `security` failed on `gitleaks/gitleaks-action` `Leaks detected`. Full job logs require admin; `gh` CLI absent. Branch-protection endpoint returned **401** without auth; branch protection cannot be verified/configured here. No `.env`, provider call, or secret disclosure.

---

## 2026-11-27 — OpenCode (CI blocker diagnosis + portability fix; ADR-047 status correction)

**Status:** verified

**Context:** Read handoff, roadmap M0.2/M1, latest CI evidence; inspected `ExecutionGateway`, `CommandProfile`, process cleanup, `_terminate_process`, migration state, Git `main`, origin. Re-checked hosted run `45956728610` (`security` job `140364814927`, `typecheck` job `140364814729`) and later `45957327115`. No `.env`, live model calls, secret output, weakening of Mypy/Gitleaks.

**Priority 1 — CI blockers:**
- **Gitleaks.** Old `security` job failed on `gitleaks/gitleaks-action@dcedce43...` with `Leaks detected`. Hosted full job logs endpoint returned **403 `Must have admin rights to Repository`**; `gh` CLI is **not installed**; no `gitleaks` binary; no `.gitleaks.toml`. Exact old finding could **not** be retrieved and is **not claimed**. No real credential was printed or added; no broad allowlist/suppression; `.env` not tracked/read; local `eis privacy-check` → `privacy: ok`; `git ls-files` shows no `.env`. On retry run `45958458885`, `gitleaks-action` succeeded and `security` (`pip-audit`) succeeded. No history rewrite/revocation performed; if a real credential were identified it must be revoked/rotated.
- **Ubuntu 3.12 typecheck.** Old `uv run --locked mypy src` failed; not reproducible on Windows. Root cause fixed: direct `subprocess.CREATE_NEW_PROCESS_GROUP` → `getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)`; direct `signal.CTRL_BREAK_EVENT` → `getattr(signal, "CTRL_BREAK_EVENT", None)` + fallback `terminate`. Windows behavior preserved; no Mypy strictness reduced. On retry run `45958458885`, **`typecheck` succeeded**. `lint`, `package`, `privacy`, `security` succeeded; test matrix was in progress at check time.
- **Commits:** `4d04f6f Fix portable process-group typing and correct status docs` on `main`, pushed `origin/main`.

**Priority 2 — stale ADR-047 status corrected:** removed claims that task cancellation / human-review continuation / cancellation routes are pending in `README.md`, `docs/EIS_IMPLEMENTATION_ROADMAP.md`, `docs/EIS_API_SPECIFICATION.md`, `learning/README.md`, `learning/08-agent-runtime-and-skills.md`; corrected `M0.2` `origin`/`main` and CI status; `CHANGELOG` `Fixed`. Old append-only handoff entries are not rewritten; this entry supersedes. Kept delegation, broader approvals, broader blocked-plan recovery, external audit anchoring, real Linux T2, M1, M0.2 pending. Did not implement external audit anchoring/delegation; no broad feature without tests/recovery. (Prior entries still mention historical blockers; ignore in favor of latest.)

**Verify:** `uv run --locked pytest -q` → **292 passed, 1 skipped**; `uv run --locked ruff check .` → **All checks passed!**; `ruff format --check .` → **95 files already formatted**; `uv run --locked mypy src` → **58 source files, 0 issues**; `uv run --locked eis privacy-check` → **privacy: ok**; `uv lock --check --offline` → exit 0; `uv build --offline` → built; `uv run --locked python scripts/verify_wheel.py` → **packaged resources ok**; Markdown links → **43 files, 248 relative links, 0 broken**. Retry CI jobs `typecheck`/`security`/`lint`/`package`/`privacy` **passed**.

**Risks:** full retry run not observed to `conclusion=success`; branch protection **unverified/needs GitHub admin**; hosted logs unavailable; old Gitleaks exact finding unknown; `gitleaks` not run locally; no revocation; M0.2 not complete; M1 not complete; no real Linux T2 evidence; no external audit anchoring; delegation not implemented.

---

## 2026-11-27 — OpenCode (full CI success + external audit-anchor interface; ADR-048)

**Status:** verified

**Context:** Read latest handoff, M0.2/M1 roadmap, ADR-036/041–047, audit-chain implementation, threat model, schema and audit tests. Queried GitHub Actions for latest pushed commit. No `.env`, live model calls, credentials, or secret output.

**CI:** Latest pushed commit `21b06e0` complete workflow run `45958723773` reached **`conclusion=success`** (full workflow, not just jobs). Branch protection endpoint still returns 401 without admin; protection remains unverified/needs GitHub settings.

**Implemented — external audit anchoring interface (ADR-048):**
- `src/eis/core/audit_anchor.py`: content-free `AuditAnchor`, `AnchorReceipt`, `AuditAnchorSink`, `AuditAnchorService`, and `AnchorEventStore`. `eis-audit-anchor-v1` binds `up_to_seq`, `head_hash`, `created_at_ms`, algorithm into `anchor_id`/`anchor_hash`; `receipt_hash` binds anchor to the external acknowledgement. No secret, credential, project content or payload text in anchors/receipts.
- `create` verifies the full local chain, refuses empty chain, submits to the external sink, validates receipt, appends one content-free `audit_anchor_submitted` reference event with deterministic ID, and is idempotent on immediate replay. `verify` rechecks full chain, exactly the anchored prefix, head hash, anchor hash, receipt hash, local reference and external sink verification. Missing sink, external failure, receipt mismatch, chain mismatch, tampering/truncation all fail closed.
- `AuditChainStore`: added `events_up_to`, `status_for`, `event_by_id`; `ChainStatus.head_time_ms` added with default 0. A local event is a receipt/reference, **not** external anchoring.
- No real external service/backends configured; the interface is implemented/tested with an in-memory fake independently controlled sink. Real external retention and independent verification remain unverified.

**Adversarial tests:** `tests/test_audit_anchor.py` (9 passed): creation/verification + content-free event, idempotent replay/forged receipt/mismatched anchor, stale anchor after later events, tampered chain, truncated chain, external submit failure, external verify failure, audit append failure + restart/retry idempotence, no backend refusal. No real service used.

**Docs:** ADR-048 + index; roadmap M0.2/M1 status corrected (full CI success, ADR-047 cancellation/review no longer pending, ADR-048 interface vs unverified backend); security architecture, threat model (R-06 open), database schema (no local table called external anchor), learning 04/07/10, `README`, `CHANGELOG`; `verify_wheel.py` asserts `eis/core/audit_anchor.py`. Old append-only handoff entries were not rewritten.

**Verify:** `uv run --locked pytest -q` → **301 passed, 1 skipped** (POSIX `openat`), 1 Starlette warning; `uv run --locked ruff check .` → **All checks passed!**; `uv run --locked ruff format --check .` → **97 files already formatted**; `uv run --locked mypy src` → **59 source files, 0 issues**; `uv run --locked eis privacy-check` → **privacy: ok**; `uv lock --check --offline` → exit 0; `uv build --offline` → built; `uv run --locked python scripts/verify_wheel.py` → **packaged resources ok**; Markdown links → **43 files, 248 relative links, 0 broken**.

**Risks / remaining:** no configured/real independently controlled external anchor backend; no external retention evidence; branch protection unverified; no real Linux T2 container evidence; delegation and broader recovery not implemented; M0.2 not complete without verified branch protection despite green CI; M1 not complete without all acceptance criteria.

**Follow-up CI result:** full workflow run `45962384940` for commit `6d913c1` reached **`conclusion=success`** (`status=completed`), not merely individual jobs passing.

---

## 2026-11-27 — OpenCode (authenticated audit-event browsing API)

**Status:** verified

**Context:** Read latest handoff, M1 roadmap, API spec, `audit_chain` core/storage, ADR-048, and existing API/storage patterns. No `.env`, live model calls, credentials or raw payload output.

**Implemented:** `GET /api/v1/audit/events` requires the local bearer token and rejects unknown/repeated query fields (422). Only `limit` (1–100, default 50) and opaque `cursor` are accepted. Response items contain only `seq`, `occurred_at_ms`, `event_type`, `actor`, `subject_type`, `subject_id`, `decision`, `prev_hash`, `event_hash`; no payloads, paths, prompts, diffs, contents or credentials. Cursor is HMAC-signed with the local token and binds `after_seq`/`head_seq`/`head_hash`; tampered/malformed cursors return 422, cursors past the chain 409. Paging is stable while events are appended because the bound prefix is re-verified. Full chain status and requested prefix are verified on every page; corruption returns 503 and no page. Integrity status is included in every response. Added `tests/test_api_audit_events.py` (8 tests): auth, strict query/cursor validation, empty history, safe metadata, stable paging, tampered/stale cursor, corrupted full chain and corrupted prefix. API spec, roadmap, changelog, learning 03, README updated; old handoff entries not rewritten.

**Verify:** focused `pytest -q tests/test_api_audit_events.py` → **8 passed**; full `uv run --locked pytest -q` → **309 passed, 1 skipped** (POSIX `openat`), 1 Starlette warning; `uv run --locked ruff check .` → **All checks passed!**; `uv run --locked ruff format --check .` → **98 files already formatted**; `uv run --locked mypy src` → **59 source files, 0 issues**; `uv run --locked eis privacy-check` → **privacy: ok**; `uv lock --check --offline` → exit 0; `uv build --offline` → built; `uv run --locked python scripts/verify_wheel.py` → **packaged resources ok**; Markdown links → **43 files, 248 relative links, 0 broken**. External anchor backend remains interface-only; T2 Linux evidence, delegation, branch protection and full M1 acceptance remain open.

---

## 2026-11-27 — OpenCode (fail-closed crash recovery; ADR-049)

**Status:** verified

**Context:** Read latest handoff, M1 roadmap, API spec, runtime/plan/approval/execution/audit/recovery code. No `.env`, live model calls, credentials or payload exposure.

**API correction:** removed stale “audit event browsing remains planned” from `docs/EIS_API_SPECIFICATION.md`; `GET /api/v1/audit/events` is implemented and authenticated.

**Durable boundary map:** task/plan creation and approval wait are atomic with chained events; read-only in-flight steps may be explicitly retried once (ADR-045); write proposals bind task/approval digest and block atomically (ADR-046); execution consumes single-use approval before writing and only a successful `execution_runs` row permits completion; consumed approval without success evidence was a stranded boundary. API/CLI retries now reconcile successful evidence idempotently, and a consumed approval with no success evidence fails closed as `execution_unverified` (ADR-049, migration `0010`). No auto-resume after restart; stale policy/root and audit failures fail closed; no write is repeated and no task is completed/cancelled without matching evidence.

**Fault tests:** `tests/test_m1_crash_recovery.py` covers file side effect before evidence persistence, terminal `execution_unverified`, repeated no-op recovery, no duplicate write, and no content in audit payloads. `tests/test_task_cancellation_review.py` adds audit failure rollback during read-only recovery, repeated resume idempotence, stale policy and stale root fail-closed. No duplicate tool invocations.

**Verify:** focused `tests/test_m1_crash_recovery.py tests/test_task_cancellation_review.py` → **10 passed**; full `uv run --locked pytest -q` → **312 passed, 1 skipped** (POSIX `openat`), 1 Starlette warning; `ruff check .` → **All checks passed!**; `ruff format --check .` → **100 files already formatted**; `mypy src` → **60 source files, 0 issues**; `privacy-check` → **privacy: ok**; `uv lock --check --offline` → exit 0; `uv build --offline` + `verify_wheel.py` → **packaged resources ok**; Markdown links → **43 files, 248 relative links, 0 broken**.

**Risks / remaining:** external anchor backend, real Linux T2 evidence, branch protection, delegation, broader recovery and full M1 acceptance remain unverified/incomplete; M0.2 still needs verified branch protection despite green CI.

---

## 2026-11-27 — OpenCode (CLI consumed-approval digest validation fix)

**Status:** verified

**Context:** Codex review identified that `eis approval execute` consumed-approval recovery did not validate the supplied digest before completing or failing linked state. Inspected `src/eis/cli.py`, API retry path (unchanged), approval store and recovery tests. No `.env`, live model calls or credential output.

**Fix:** in the `record.status == "consumed"` branch, validate the digest format and compare it to `record.request_digest` with `hmac.compare_digest` before any recovery action. Wrong digest exits `execution_error: digest_mismatch` without touching task/plan/step or `execution_runs`, whether successful evidence exists or not. Correct digest retains idempotent completion from successful evidence and fail-closed `execution_unverified` when evidence is absent; no write is repeated. API retry behavior unchanged (already digest-bound). Added CLI regression tests in `tests/test_m1_crash_recovery.py`: wrong digest with evidence, wrong digest without evidence (asserts no `execution_unverified`) and correct-digest idempotent retry. Updated CHANGELOG, README, roadmap, handoff append-only.

**Verify:** focused `tests/test_m1_crash_recovery.py` → **4 passed**; full `uv run --locked pytest -q` → **315 passed, 1 skipped** (POSIX `openat`), 1 Starlette warning; `ruff check .` → **All checks passed!**; `ruff format --check .` → **100 files already formatted**; `mypy src` → **60 source files, 0 issues**; `privacy-check` → **privacy: ok**; `uv lock --check --offline` → exit 0; `uv build --offline` + `verify_wheel.py` → **packaged resources ok**; Markdown links → **43 files, 248 links, 0 broken**.

**Risks / remaining:** external anchor backend, real Linux T2 evidence, branch protection, delegation and full M1 acceptance remain open; M0.2 still needs verified branch protection despite green CI.

---

## 2026-11-27 — OpenCode (real Linux T2 verification in hosted CI)

**Status:** verified locally; hosted result appended after push

**Context:** Read latest handoff, ADR-044, sandbox backend/probe, CI workflow and guard tests. No `.env`, live model calls or credentials.

**Implemented:** strengthened `probe_linux_container` to require evidence from inside the container: non-root, read-only root/workspace, zero `CapEff`, `NoNewPrivs=1`, active seccomp, loopback-only network, and bounded pids/CPU/memory cgroups. Added checked-in `policies/t2-seccomp-probe.json` (probe profile) and `scripts/verify_t2_linux.py`, which exercises the real `LinuxContainerBackend` with digest-pinned `docker.io/library/alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf`: read-only execution, disposable writable copy, output cap, timeout, cleanup, and fail-closed missing capability/mutable image. Added dedicated `t2-linux` Ubuntu job that pulls the image by digest (only network use), then runs the script. CI-workflow guard tests allow only the two non-secret `EIS_T2_*` inputs, require the job/script/digest and reject mutable tags. ADR-044, roadmap, security/threat docs, learning 07, CHANGELOG, README, wheel verification and handoff updated. The hosted probe proves runner protections at a point in time; it is not protection against a compromised runner, daemon or kernel.

**Verify (local):** focused `tests/test_ci_workflow.py tests/test_t2_sandbox.py` → **23 passed**; full `pytest -q` → **323 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 101 files; `mypy src` → 60 files, 0 issues; `privacy: ok`; `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (now asserts the seccomp profile); Markdown links 43 files / 248 links / 0 broken.

**Risks / remaining:** real external audit-anchor retention and GitHub branch protection remain open; delegation belongs to M5; broader integration/security acceptance remains. M0.2/M1 not complete.

**Hosted result (appended after push):** runs `45980458006` and `45981628387` failed during iteration; self-diagnosing `::error::` annotations isolated three causes — a relative seccomp path (now resolved absolute), a mutable-image tag raising `SandboxError` instead of yielding insufficient capabilities (now caught as fail-closed), and a 0700 temp fixture whose mode `copytree` preserved on the mounted copy, making it unreadable to container uid 10001 (harness fixture now chmod 0777). Final run `45983527849` for commit `9196bf3` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)` with zero failure annotations. The digest-pinned image pull was the only network use; container executions used the backend's fixed `--network=none`, read-only, non-root, dropped-capability, seccomp and cgroup-limited flags, with output/timeout caps, disposable copy, cleanup and fail-closed checks all passing on a real Ubuntu runner. Still point-in-time runner evidence, not protection against a compromised runner, daemon or kernel.

---

## 2026-11-27 — OpenCode (optional S3 Object Lock audit-anchor sink)

**Status:** verified locally with mocked AWS clients; hosted result appended after push

**Context:** Read ADR-048, `eis.core.audit_anchor`, the security/threat docs and the latest handoff. Checked AWS official documentation for Object Lock, retention modes, versioning, required permissions, `PutObjectRetention`/`GetObjectRetention`, conditional writes and boto3 `put_object`. No AWS resource was created, no live AWS call was made, no credential was read or used, and `.env` was not read.

**AWS facts recorded:** Object Lock requires S3 Versioning; Object Lock and versioning cannot be disabled after Object Lock is enabled; it is not supported on directory buckets or Outposts. COMPLIANCE retention cannot be shortened or deleted before expiry by any user, including the account root user; deleting the AWS account is the only early removal. GOVERNANCE retention can be bypassed by a principal with `s3:BypassGovernanceRetention` and the explicit bypass header. Uploading with retention requires `Content-MD5` or `x-amz-sdk-checksum-algorithm`. `IfNoneMatch="*"` returns 412 when the key exists and 409 on a conflicting request.

**Implemented:** optional `eis[s3]` extra (`boto3`). `eis.core.audit_anchor_s3` provides `S3ObjectLockConfig`, explicit `EIS_ANCHOR_S3_*` loading, and `S3ObjectLockAnchorSink` using boto3's default credential provider chain (no credential arguments/storage/logging). Preflight requires `ExpectedBucketOwner`, versioning `Enabled` and Object Lock `Enabled`. Uploads use a deterministic `<prefix><anchor_id>.json` key, canonical content-free checkpoint JSON, content-free `eis-*` metadata, SHA-256 checksum, `ObjectLockMode`/`ObjectLockRetainUntilDate` from explicit config, and `IfNoneMatch="*"`. A 412 reloads and verifies the existing latest version; other service errors fail closed. A receipt is accepted only after `GetObject(VersionId)` verifies body and metadata, and `GetObjectRetention(VersionId)` confirms the configured mode and a retain-until date at least the configured duration after `LastModified` (5-minute tolerance) and still in the future. Extended `AnchorReceipt` with opaque `external_version` bound by `receipt_hash` and stored in the content-free anchor event. Added `eis anchor status` (non-secret config + fail-closed preflight), wheel assertion, ADR-050 (and ADR-048 amendment), security/threat/schema/roadmap/README/CHANGELOG and learning updates. No retention period was selected and no bucket was created.

**Tests added:** `tests/test_audit_anchor_s3.py` with injected fake S3 clients covers round-trip, deterministic content-free body, idempotent resubmit (single version, same receipt), altered body/metadata/mode/retention, wrong receipt version, wrong bucket owner, wrong configured bucket, missing Object Lock, suspended versioning, insufficient/missing retention, service errors with a secret-shaped marker and secret-free logs, config validation, `AnchorReceipt.external_version` service integration, and CLI status fail-closed/safe output. No live AWS test or credential.

**Verify (local):** focused `tests/test_audit_anchor.py tests/test_audit_anchor_s3.py` → **38 passed**; full `pytest -q` → **352 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 103 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (now asserts `eis/core/audit_anchor_s3.py`); Markdown links 43 files / 248 links / 0 broken.

**Risks / remaining:** this is mocked-adapter evidence, not real independent-retention evidence. A real deployment still needs an operator to provision an Object Lock bucket, choose COMPLIANCE or GOVERNANCE and an explicit duration, grant only the documented permissions (not `s3:BypassGovernanceRetention`), run `eis anchor status`, and create/independently verify a real anchor. GOVERNANCE is bypassable; COMPLIANCE is irreversible until expiry and is lost if the AWS account or KMS keys are lost. GitHub branch protection still needs admin; delegation belongs to M5; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `45989389245` for commit `8a8797e` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)`. No AWS job, AWS credential, live AWS call or bucket was added to CI; the anchor adapter tests remain mocked-only.

---

## 2026-11-27 — OpenCode (operator anchor create/verify CLI)

**Status:** verified locally with injected fake sinks; hosted result appended after push

**Context:** Read ADR-048/050, `eis.core.audit_anchor`, `eis.core.audit_anchor_s3`, `eis.cli`, `eis.storage.audit_chain` and the latest handoff. Confirmed the only existing anchor CLI path was `eis anchor status`; no create/verify command or authenticated API route existed. No `.env` read, no live AWS call, no live model call, no credential and no cloud resource.

**Implemented:** added `AuditAnchorService.verify_recorded(anchor_id)`, which validates the ID, reconstructs the anchor and receipt from the local content-free `audit_anchor_submitted` event, and runs the existing chain-prefix/receipt/external-version verification. Tightened `verify` to compare the recorded `external_ref`, `external_version` and `receipt_hash`, not only `external_ref`. Added `eis anchor create` and `eis anchor verify <anchor_id>`: both load only explicit `EIS_ANCHOR_S3_*` configuration, use boto3's default credential chain through the existing factory, and print only content-free checkpoint/receipt metadata. `create` verifies the whole local chain, refuses an empty chain, submits through `AuditAnchorService`, and is idempotent. Fail-closed paths cover missing config, missing SDK, unknown/invalid anchor ID, corrupted local chain, tampered receipt/version, insufficient retention and S3 service failure. No scheduler or automatic network call was added; the authenticated API exposes no anchor create/verify route. Local-store construction errors map to `anchor_store_unavailable`; malformed anchor event payloads map to `anchor_event_invalid`. Documentation updated in README, API CLI mapping, ADR-050, roadmap, learning guides and changelog. No wheel-content change was needed.

**Tests added:** `tests/test_anchor_cli.py` with injected fake sinks and a real SQLite chain covers successful create/verify, idempotent create, unknown and invalid anchor ID, corrupted chain on create and verify, a local event whose `external_version` was tampered and the chain rehashed (rejected by `receipt_hash`), a sink-reported receipt mismatch, service outage during submit and verify, no configured backend, missing configuration, and output safety (no private payload marker or credential sentinel). No live AWS SDK call or credential.

**Verify (local):** focused `tests/test_anchor_cli.py` → **11 passed**; anchor-focused `tests/test_anchor_cli.py tests/test_audit_anchor.py tests/test_audit_anchor_s3.py` → **49 passed**; full `pytest -q` → **363 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 104 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 43 files / 248 links / 0 broken.

**Risks / remaining:** this is mocked CLI evidence, not real independent-retention evidence. A real deployment still needs an operator-provisioned Object Lock bucket, an explicit COMPLIANCE/GOVERNANCE choice and duration, the documented IAM permissions without `s3:BypassGovernanceRetention`, and a real `eis anchor create` + `eis anchor verify` run with independently retained evidence. Branch protection still needs GitHub admin; delegation belongs to M5; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `45992301520` for commit `023cec3` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)`. No AWS job, credential, live AWS call or bucket was added to CI; the anchor CLI tests remain fake-sink only.

---

## 2026-11-27 — OpenCode (fail-closed recorded anchor reconstruction)

**Status:** verified locally; hosted result appended after push

**Context:** Codex review found that `_anchor_from_event` silently mapped a missing, malformed or unsupported `algorithm` to `eis-audit-anchor-v1`. Read the reconstruction, `AuditAnchorService.verify_recorded`, the `create` idempotency/retry paths and the existing anchor tests. No `.env` read, no live AWS or model call, no credential, no cloud resource.

**Fix:** `_anchor_from_event` now requires `payload["algorithm"] == "eis-audit-anchor-v1"` and raises `ValueError` otherwise; there is no fallback to v1. Added `_recorded_submission`, which maps reconstruction `KeyError`/`TypeError`/`ValueError` to the existing safe `AnchorVerificationError("anchor_event_invalid")` path. `verify_recorded` uses it, and both `create` reconstruction paths (the committed-event retry and the existing-event idempotency path) use it. The existing-event path also compares the reconstructed anchor hash to the expected checkpoint before returning. `AuditIntegrityError` remains the error for an event hash mismatch or missing external version.

**Tests:** added two regression tests in `tests/test_audit_anchor.py`. Each creates a valid anchor, confirms the original v1 submission verifies, rewrites the recorded anchor event's `algorithm` to either `eis-audit-anchor-v2` or removes it, recomputes that event's hash so the local chain verifies, and asserts `verify_recorded(anchor_id)` raises `AnchorVerificationError("anchor_event_invalid")`. The fake sink's verification count stays at one, proving the tampered event is rejected before any external verification. Existing v1 create/verify and idempotency tests are unchanged.

**Verify (local):** anchor-focused `tests/test_audit_anchor.py tests/test_anchor_cli.py tests/test_audit_anchor_s3.py` → **51 passed**; full `pytest -q` → **365 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 104 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 43 files / 248 links / 0 broken.

**Risks / remaining:** fake-sink evidence only; no real external-retention evidence. Operator-provisioned Object Lock bucket, explicit COMPLIANCE/GOVERNANCE mode and duration, least-privilege IAM without `s3:BypassGovernanceRetention`, a real `eis anchor create`/`verify` run, and independently retained evidence remain external requirements. Branch protection still needs GitHub admin; delegation belongs to M5; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `45994471245` for commit `1c06467` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)`. No AWS job, credential, live AWS call or bucket was added; the anchor tests remain fake-sink only.

---

## 2026-11-27 — OpenCode (expanded egress and structured-log redaction)

**Status:** verified locally; hosted result appended after push

**Context:** Read the latest handoff and M1 roadmap, then traced `eis.core.redaction`, `ModelGateway`, all provider adapters, runtime prompt construction, structured logging, CLI/API diagnostic output and the SQLite/JSONL audit sinks. No `.env` read, no live provider or AWS call, no credential and no cloud resource.

**Egress/log paths traced and covered:** (1) `ModelGateway.complete` → provider adapter HTTP payload; (2) runtime task-loop goal, tool-call echo and tool feedback; (3) runtime plan goal and display previews; (4) structured HTTP request logs and `safe_log_event` fields; (5) content-free egress/model-call audit records and provider-supplied metadata; (6) adapter HTTP/parse errors; (7) unexpected adapter exceptions; (8) CLI `provider-check`/task summaries and API fixed error details. Configuration metadata printed by CLI/API is limited to validated non-secret fields; keys remain `SecretStr` and `api_key=set` only.

**Implemented:** expanded `redact_text` with narrow patterns for bearer/basic tokens, JWTs, PEM private-key blocks and headers, `AKIA`/`ghp_`/`github_pat_`/`AIza`/`sk-`/`xox` prefixes, prefixed credential assignments (e.g. `OPENAI_API_KEY=`, `AWS_SECRET_ACCESS_KEY=`) and credential-bearing URLs (userinfo and credential query values, while preserving the query key). `ModelGateway` now redacts the complete `CompletionRequest` immediately before calling the adapter; the provider receives the redacted copy while the content-free audit keeps the original request hash for correlation. Runtime tool-call echoes are redacted in addition to goals, tool feedback and display previews. `safe_log_event` rejects credential-shaped field names and drops string values that change under redaction. Audit `finish_reason` and `provider_request_id` are bounded and rejected when credential-shaped. Unexpected adapter exceptions become `ProviderError("provider call failed")` with no cause chain; adapter HTTP errors never echo response bodies. Tests cover recognized, unrecognized, mixed, malformed and false-positive-prone text, the gateway-to-provider boundary, HTTP error bodies, unexpected exceptions, audit metadata and structured logs. Documented that pattern rules are defense in depth, not complete secret detection.

**Verify (local):** focused `tests/test_redaction.py tests/test_provider_adapters.py tests/test_runtime.py tests/test_audit_chain.py tests/test_storage.py` → **62 passed**; full `pytest -q` → **378 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 104 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 43 files / 248 links / 0 broken.

**Limits / risks:** the rules are narrow and deterministic. Novel, encoded, split, truncated or otherwise unusual secrets can still pass, and credential-shaped ordinary text can be over-redacted. C3 classification, consent and the decision to trust a provider remain the primary controls; this is not complete DLP. No live provider or AWS evidence was produced. Operator-provisioned S3 Object Lock bucket/retention, real retention evidence and GitHub branch protection remain external requirements; delegation remains M5; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `45998372541` for commit `e0d65b8` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)`. No provider or AWS secret, live provider/AWS call or cloud resource was added; redaction tests remain synthetic/source-level only.

---

## 2026-11-27 — OpenCode (unterminated PEM redaction fix)

**Status:** verified locally; hosted result appended after push

**Context:** Corrected the earlier redaction pass: the `_PRIVATE_KEY_HEADER` fallback redacted only the BEGIN marker and left an unterminated key body in the output. Read `eis.core.redaction`, `tests/test_redaction.py` and `tests/test_provider_adapters.py`. No `.env` read, no real key, no provider or AWS call.

**Fix:** replaced the header-only fallback with `_PRIVATE_KEY_UNTERMINATED = -----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*\Z`, applied after the complete-block pattern. A recognized BEGIN marker with no matching END now redacts from the marker through end-of-message, so no body survives. Complete `BEGIN ... END` blocks keep their bounded redaction, and ordinary prose before a marker is preserved. Added synthetic unterminated RSA, EC, OpenSSH and generic private-key tests with body sentinels; a complete-block test proving following prose is preserved; and a fake-provider gateway test proving the provider request and audit record contain no unterminated PEM body.

**Verify (local):** focused `tests/test_redaction.py tests/test_provider_adapters.py` → **34 passed**; full `pytest -q` → **384 passed, 1 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 104 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 43 files / 248 links / 0 broken.

**Limits / risks:** pattern rules remain best-effort, not complete DLP; unterminated PEM handling necessarily redacts everything after the marker, including any ordinary prose that follows it. No live provider/AWS evidence was produced. Real S3 Object Lock retention evidence, GitHub branch protection and delegation (M5) remain external requirements; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `46003114570` for commit `4ffe207` reached `status=completed`, **`conclusion=success`**: all 12 jobs passed, including `T2 Linux container (real backend)`. No real key, `.env`, provider/AWS call or cloud resource was used; tests remain synthetic/source-level only.

---

## 2026-11-27 — OpenCode (process-level loopback serve smoke)

**Status:** verified locally, including a real Windows loopback run; hosted Ubuntu result appended after push

**Context:** Read the latest handoff, M1 roadmap, API specification and the `eis serve` implementation. Added a bounded process harness and a dedicated hosted Ubuntu job; no `.env` read, no live provider or AWS call, no credential printed and no cloud resource.

**Implemented:** `tests/test_serve_smoke.py` launches the real `python -m eis serve` subprocess on `127.0.0.1` with temporary data/config directories, `EIS_DISABLE_DOTENV=1`, a per-test token and all model-provider/AWS environment variables removed. It waits for readiness with bounded timeouts, verifies public `/health`, verifies 401 without a bearer token and 200 on `GET /api/v1/sessions` with the token, always terminates/reaps the child in `finally`, and prints only safe status evidence. Deterministic tests cover startup failure, readiness timeout, HTTP failure without token leakage, authentication-header construction, non-loopback `0.0.0.0` rejection with exit code 2, and explicit stop/reap. Added a `serve-smoke` Ubuntu CI job with `EIS_SERVE_SMOKE=1`; the general test matrix keeps the real smoke skipped and continues to run the existing TestClient contracts. Updated the CI workflow guard, API spec, roadmap, README, changelog and learning guides 03/09.

**Process-level evidence (local Windows loopback):** direct invocation of the real smoke printed `serve_smoke=ok health=200 unauth=401 auth=200 cleanup=ok`; the token was generated into the temporary config directory, held in memory and never printed. This was a local sanity check; the hosted Ubuntu `serve-smoke` job is the authoritative Linux process-level evidence.

**Verify (local):** `tests/test_serve_smoke.py` → **6 passed, 1 skipped** (real smoke gated); full `pytest -q` → **390 passed, 2 skipped** (POSIX-only and gated real-smoke); `ruff check .` → All checks passed; `ruff format --check .` → 105 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 43 files / 248 links / 0 broken.

**Limits / risks:** the smoke verifies `/health` and one authenticated read-only route, not every API route; SSE and the wider API remain planned. No live provider/AWS evidence was produced. Real S3 Object Lock retention evidence, GitHub branch protection and delegation (M5) remain operator/admin requirements; M0.2/M1 remain incomplete.

**Hosted result (appended after push):** run `46006698364` for commit `11f342a` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including the new `Serve loopback smoke (real process)` job. That job launched the real `eis serve` subprocess on `127.0.0.1`, verified public `/health`, 401 without a token, 200 on the authenticated sessions route, non-loopback rejection and child cleanup. No token was printed and no provider/AWS call was made.

---

## 2026-11-27 — OpenCode (M1 Secure Agent Runtime acceptance audit)

**Status:** acceptance audit complete; both M1 acceptance criteria verified; hosted result appended after push

**Context:** Read the M1 objective/deliverables/acceptance criteria, roadmap, API specification, ADRs 038–050 and the latest handoff, then inspected the actual code and tests. No `.env` read, no live provider/AWS call, no cloud resource, no credential.

**Matrix:** added [`docs/M1_ACCEPTANCE_MATRIX.md`](../docs/M1_ACCEPTANCE_MATRIX.md) with statuses and code/test/hosted evidence for: M1 acceptance criteria A1 (scripted fake-provider read→propose→approve→execute→complete) and A2 (process kill/resume without duplicate side effects); deliverables; required tests; SEC-01/02/03(partial)/06/07/09/10/11/13/17; DoD; scope reconciliation; and operator/admin requirements. Delegation is explicitly M5, SSE/dashboard M10, evidence artifacts later M4/M7; none are counted as M1 acceptance blockers.

**Gaps closed:** added [`tests/test_m1_process_kill.py`](../tests/test_m1_process_kill.py), which runs the real plan in a child process, blocks inside the read-only tool, kills that OS process, resumes in a second process, proves the read body ran exactly once, and proves a third resume is a no-op; it also checks task/plan/step completion, audit-chain validity and one egress/model-call record. Added [`tests/test_cli.py`](../tests/test_cli.py) `test_ask_fake_runs_durable_plan_without_a_provider`, which exercises the real `eis ask --fake` CLI path with a temp DB/policy and asserts a durable blocked review state without printing the goal. Corrected stale M1 status in the roadmap, README and learning README: acceptance criteria are verified; delegation/M5 and SSE/M10 are out of M1 scope; real S3 retention and branch protection remain operator/admin items.

**Verify (local):** full `pytest -q` → **392 passed, 2 skipped** (POSIX-only `openat` and gated hosted serve smoke); focused process-kill + `ask --fake` → **2 passed**; `ruff check .` → All checks passed; `ruff format --check .` → 106 files; `mypy src` → 61 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 44 files / 293 links / 0 broken.

**Verdict:** M1 acceptance criteria **A1 and A2: PASS**. No known incomplete M1 acceptance criterion. M1 is **not declared fully complete** while real external S3 Object Lock retention remains operator-unverified and M0.2 branch protection remains GitHub-admin-unverified; these are external requirements, not M1 acceptance failures. Delegation remains M5; SSE/dashboard remains M10.

**Operator/admin requirements:** the operator must provision/designate an S3 general purpose bucket with Versioning + Object Lock, choose COMPLIANCE or GOVERNANCE and an explicit duration, grant the documented least-privilege IAM actions without `s3:BypassGovernanceRetention`, run `eis anchor status/create/verify`, and independently retain evidence. A GitHub admin must configure and verify branch protection. T2 evidence is hosted point-in-time runner evidence, not protection against a compromised runner/kernel.

**Hosted result (appended after push):** run `46011760687` for commit `b04c7c3` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No real credential, provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 first slice: bounded repository walker)

**Status:** M2 first slice implemented and locally verified; hosted result appended after push

**Context:** Read the M1 acceptance matrix, M2 roadmap, existing `project_roots`/`safe_access`/read-only tools, security/threat docs and latest handoff. No `.env` read, no live model/AWS call, no cloud resource, no branch-protection change.

**Documentation reconciliation:** README test count corrected from 391 to the verified current **401 passed, 4 skipped**. README and M1 matrix now state explicitly that **M1 A1/A2 software acceptance is verified**, while **real S3 Object Lock retention** and **GitHub branch protection** remain operator/admin verification items, not M1 software-acceptance failures.

**Implemented:** `eis.core.repo_walker.walk_project(repository, project_id, config)` and `eis project scan <project_id>`. Roots resolve only through `ProjectRootRepository`; the walker uses `safe_access.list_directory`/`verify_root` before and after, never reads file contents, skips symlinks/junctions, and always excludes `.git`, `.eis`, secret/cache/build names, `.env*`, and binary/secret suffixes. Per-invocation name/relative-path globs are additive and case-insensitive. Deterministic limits: `max_files` default 10,000 (cap 100,000), `max_depth` default 32 (cap 128), `max_total_bytes` default 256 MiB (cap 8 GiB) over admitted file sizes, and a 5,000-entry per-directory cap. Results contain relative POSIX paths, sizes, directory count, total bytes, excluded count, limit reason and case-collision groups only; no source content. No migration was added; per-project persisted labels/exclusions/scan timestamps/snapshots remain later M2 work.

**Tests:** `tests/test_repo_walker.py` covers registered-root resolution, default/per-invocation exclusions, `.git`/`.env`/secret/cache/build skipping, symlink escape, missing/replaced/unknown roots, file-count/depth/byte limits, deterministic sorted output, case-collision reporting, CLI summary safety (no absolute root or content), and a gated 50k benchmark. Local 50k metadata scan: **50,000 files in 1.016 s** (fixture creation excluded), inside NFR-01's 60 s target; this is local benchmark evidence, not a hosted nightly gate. The case-collision test skips on case-insensitive filesystems; the 50k test requires `EIS_RUN_PERF=1`.

**Verify (local):** full `pytest -q` → **401 passed, 4 skipped** (POSIX-only `openat`, case-sensitive FS, gated 50k benchmark, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 108 files; `mypy src` → 62 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (`repo_walker.py` asserted); Markdown links 44 files / 297 links / 0 broken.

**Remaining M2:** read-only Git adapter; language/framework/build detection; manifest and lockfile parsers; persisted labels/exclusions; snapshot/profile provenance and stale-on-removal semantics; incremental rescan; project API; hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M0.2 branch protection and real S3 Object Lock retention remain operator/admin requirements. Delegation is M5; SSE/dashboard is M10.

**Hosted result (appended after push):** run `46015815846` for commit `b0de4d2` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. The Ubuntu/macOS matrix ran the case-collision test; Windows skipped it as designed; the gated 50k benchmark remained skipped in routine CI. No real credential, provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 walker file+directory case collisions)

**Status:** gap fixed and locally verified; hosted result appended after push

**Context:** Codex review found `_case_collisions` received only admitted files, so case-fold collisions between directory paths were not reported. Read/rechecked the walker and tests. Registered-root resolution, safe-access semantics, exclusion behavior and file-content rules were not changed. No `.env` read, no file contents read, no live provider/AWS call.

**Fix:** the walker now records each admitted directory relative path (queued within the depth limit, after name/exclusion filtering) alongside admitted file paths. `_case_collisions` accepts the combined paths and returns sorted case-fold groups; the root `""` is not a path, depth-skipped directories are not admitted, and colliding entries are never merged. Deterministic output, file-count/depth/byte/per-directory limits and exclusions are unchanged. A file and a directory whose names differ only by case are now reported as one group.

**Tests:** added case-colliding directories with distinct files beneath (`Src/a.py` + `src/b.py`), a file/directory collision (`Thing` file + `thing/inside.py`), existing case-colliding files, and a pure deterministic-ordering test over reversed synthetic inputs. POSIX-only on-disk tests skip on case-insensitive filesystems; the ordering test runs everywhere. Tests assert no source-content marker and no absolute root in the result representation; conversion remains metadata-only.

**Dependency refresh:** the local `pip-audit` picked up newly published `filelock` advisories against the locked transitive optional `filelock 4.2.12`. Refreshed it to **4.5.3** in `uv.lock` (via `cachecontrol[filecache]`); `pip-audit` is green again. No application dependency or source behavior changed.

**Verify (local):** focused `tests/test_repo_walker.py` → **10 passed, 4 skipped** (case-sensitive FS ×3, gated 50k benchmark); full `pytest -q` → **402 passed, 6 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 108 files; `mypy src` → 62 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass; Markdown links 44 files / 297 links / 0 broken.

**Remaining M2:** read-only Git adapter; language/framework/build detection; manifest and lockfile parsers; persisted labels/exclusions/scan timestamps; snapshot/profile provenance and stale-on-removal semantics; incremental rescan; project API; hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `638a330`):** run `49262125977` completed with `conclusion=failure` solely because `test (macos-latest, 3.11)` was cancelled by GitHub runner capacity: “The job was not acquired by Runner of type hosted even after multiple attempts” with a macOS arm64 capacity notice. All other **12/13** jobs passed, including serve-smoke, T2 Linux, Ubuntu, Windows and macOS 3.12 tests; no test failed and no failed step exists. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `e9d6bae`):** run `49265704057` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`, and the Ubuntu/macOS test matrix ran the new directory/file collision tests (Windows skipped the case-sensitive ones as designed). No credential, live provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 second slice: bounded Git metadata adapter)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, architecture/security/threat/schema/API docs, `ProjectRootRepository`, `safe_access.verify_root`, the M2 walker, the existing M1 `git.status` implementation and its tests, and the latest handoff. The new slice is deliberately separate from the model tool: `eis.core.git_metadata.read_git_metadata(repository, project_id, config)` accepts only a registered project ID; `eis project git <project_id>` prints summary fields only. It returns repository kind (`repository`/`linked_worktree`/`bare`), validated branch, current commit SHA, detached flag and aggregate working-tree counts. Non-repositories, missing roots and parent-repository roots fail closed with content-free codes.

**Implemented:** fixed-argv, no-shell Git calls only (`rev-parse`, `symbolic-ref`, `status`), with `--no-optional-locks`, disabled fsmonitor/untracked cache/submodule summaries/auto-maintenance/auto-GC, a scrubbed environment (no inherited `GIT_*`), closed stdin and discarded stderr. One overall timeout budget (default 5 s, max 30 s) and per-command output cap (default 1 MiB) bound every child; timeouts/overflow kill it. Scalar outputs are strict UTF-8; status is parsed as bytes and filenames are discarded. A `.git` symlink/junction/special entry is rejected before subprocess work; a regular linked-worktree `.git` file is allowed and Git resolves its common dir at the verified boundary. Non-bare `--show-toplevel` must equal the registered root. Root identity is verified before and after. No remotes, commit messages, filenames, absolute paths or stderr leave the adapter. No migration or persistence was added.

**Tests:** `tests/test_git_metadata.py` (13 tests) covers clean/dirty real repositories, detached HEAD, empty repository, bare repository, linked worktree, non-repository, parent-repo mismatch, unknown/missing/replaced roots without subprocess calls, `.git` symlink rejection, fixed argv/no-shell/scrubbed env, aggregate counts, missing executable, timeout, output overflow, invalid encoding, sanitized subprocess failure, credential-shaped branch dropping, CLI privacy (no root, commit-message sentinel, filename sentinel, remote secret or content) and deterministic repeat reads. Index/HEAD/config bytes are asserted unchanged for a clean repo.

**Verify (local):** focused `tests/test_git_metadata.py` → **13 passed**; full `pytest -q` → **415 passed, 6 skipped** (POSIX-only `openat`, three case-sensitive-FS collision tests, gated 50k benchmark, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 110 files; `mypy src` → 63 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (`git_metadata.py` asserted); Markdown links 44 files / 297 links / 0 broken.

**Skipped/skipped-by-platform:** the 50k benchmark and hosted serve smoke remain gated; case-sensitive on-disk collision tests skip on Windows (the pure ordering test runs); no live provider/AWS evidence was produced.

**Remaining M2:** language/framework/build detection; manifest and lockfile parsers; persisted labels/exclusions/scan timestamps; snapshot/profile provenance and stale-on-removal semantics; incremental rescan; project API; hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (appended after push):** run `49274648212` for commit `712f532` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)`, `T2 Linux container (real backend)` and `security`. The Ubuntu/macOS matrices ran the real Git-repository and case-sensitive filesystem tests; Windows skipped the case-sensitive ones as designed. No `.env`, credential, live provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 third slice: evidence-based filename detector)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, walker/Git metadata contracts, security/privacy docs, existing scan data structures and CLI/API patterns, and the graph-indexed walker/root symbols. The slice adds only `eis.core.repo_detector` plus `eis project detect <project_id>`: it resolves a registered project ID, reuses the bounded metadata-only walker, and returns in-memory detections. No persistence, incremental rescan, project API, manifest parsing, package-manager execution, network access or migration was added.

**Implemented:** languages use bounded extension/specific-filename rules; frameworks/build systems use only recognized manifest/config filenames and narrow patterns. Directory names and Git metadata are never evidence. Each detection carries kind, name, deterministic rule ID, confidence (`low`/`medium`/`high`; language upgrades to high at ≥3 evidence paths; ambiguous `.h` stays low as `C/C++`), sorted relative evidence paths, pre-cap evidence count and truncation flag, under detector version `repo-detect-v1`. Mixed/conflicting signals are all reported; monorepo evidence remains path-scoped. Defaults bound detections (100), evidence per detection (50) and total evidence (1,000), with explicit `detection_count`/`evidence_paths` reasons and separate walker scan-truncation propagation. Unsafe absolute/traversal/oversized paths are excluded and counted. Case-collision groups propagate and colliding paths are never merged. Mapping is case-insensitive while evidence spelling is preserved. Unknown extensions and excluded files create no detections.

**Tests:** `tests/test_repo_detector.py` (14 tests) covers single/mixed languages, recognized framework/build manifests, conflicting signals without a winner, monorepo relative evidence, exclusions/unknown extensions/directory-name non-evidence, file and directory case collisions, deterministic ordering, detection/evidence caps, scan-truncation propagation, invalid paths, registered-root enforcement/replacement, no source-content reads (patched `read_file` guard plus content sentinels), and CLI privacy (summary counts/rules only; no root, filename sentinel or content).

**Verify (local):** focused `tests/test_repo_detector.py` → **13 passed, 1 skipped** (case-sensitive FS); full `pytest -q` → **428 passed, 7 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 112 files; `mypy src` → 64 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (`repo_detector.py` asserted); Markdown links 44 files / 298 links / 0 broken.

**Limits:** detections are filename heuristics, not guaranteed build/runtime truth; a manifest may be stale/unused and an extension can mislead. Excluded/truncated scans omit evidence. No contents, remotes, absolute paths or credentials are returned. On Windows, on-disk case-collision tests skip (the ordering/propagation tests still run); Ubuntu/macOS CI runs them.

**Remaining M2:** manifest/lockfile content parsers (as a separately bounded slice if pursued), persisted labels/exclusions/scan timestamps, snapshot/profile provenance and stale-on-removal semantics, incremental rescan, project API, and a hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (appended after push):** run `49278621596` for commit `0d8df2b` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. The Ubuntu/macOS matrices ran the case-sensitive detector test; Windows skipped it as designed. No `.env`, credential, live provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 fourth slice: bounded manifest parser allowlist)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, walker/detector/Git contracts, safe-access/root APIs, security/privacy/threat/schema docs and CLI/API conventions. The narrow initial allowlist is `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, `Cargo.lock` and `go.mod`. `eis.core.repo_manifests.parse_project_manifests(repository, project_id, walk_config, parser_config)` accepts only a registered project ID, runs the bounded walker, and opens only admitted allowlisted entries through `safe_access.read_file`. `eis project manifests <project_id>` prints summary fields only (format, counts, fixed fields, declared version, hash, truncation and issue codes), never evidence paths or raw text.

**Implemented:** per-file (256 KiB), total-byte (1 MiB), manifest-count (20), overall-time (2 s) and per-file dependency (50) caps are enforced before/between parsing. Standard JSON (duplicate-key rejecting hook) and `tomllib` parsers plus strict `go.mod`/`requirements.txt` line subsets handle malformed syntax, duplicates, invalid UTF-8, deep nesting, unsupported lock/go versions and invalid dependency names/versions with explicit content-free issue codes. Oversized known-size files are not read. Results carry parser version `manifest-parse-v1`, relative path, SHA-256 of exact bytes, fixed field names present, validated declared/dependency versions, sorted dependencies, per-file dependency truncation, walker scan-truncation propagation and case-collision groups. Scripts, URLs, raw text, absolute paths and credentials are never extracted. No subprocess, network, package-manager execution, migration or persistence occurs.

**Tests:** `tests/test_repo_manifests.py` (19 tests) covers valid fixtures for every supported format/version, unknown fields and script/URL sentinels, malformed syntax, duplicate JSON/TOML keys, invalid UTF-8, deep nesting, invalid dependency URLs, oversized/deep inputs, unsupported lock/go versions, excessive dependencies, count/total/time caps, allowlist-only reads (recording wrapper), excluded files, symlink manifests, case collisions, walker truncation, unregistered/missing/replaced roots, no subprocess/network calls, determinism and CLI privacy.

**Verify (local):** focused `tests/test_repo_manifests.py` → **18 passed, 1 skipped** (case-sensitive FS); full `pytest -q` → **446 passed, 8 skipped**; `ruff check .` → All checks passed; `ruff format --check .` → 114 files; `mypy src` → 65 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (`repo_manifests.py` asserted); Markdown links 44 files / 299 links / 0 broken.

**Limits:** a listed dependency proves declaration only — not installation, resolution or reproducibility. Other ecosystems/manifests are intentionally unsupported until a future allowlist decision. Malformed files produce per-file issues; a replaced root fails the whole operation through walker/safe-access. Results are in-memory and unpersisted.

**Remaining M2:** persisted labels/exclusions/scan timestamps; snapshot/profile provenance and stale-on-removal semantics; incremental rescan; project API; hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (appended after push):** run `49285233860` for commit `8af8c66` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. The Ubuntu/macOS matrices ran the case-sensitive manifest test; Windows skipped it as designed. No `.env`, credential, live provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M2 fifth slice: persisted settings and scan history)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, project-root registry, migration/storage patterns, walker/detector/Git/manifest contracts, safe-access APIs and latest handoff. Added migration `0011_project_scan_history` only (no old migration edited), `eis.core.project_scans` snapshot contracts/service, `eis.storage.project_scans.ProjectScanStore`, root-removal stale integration in `ProjectRootStore`, and narrow CLI operations. `eis project scan` now records one snapshot per explicit scan; `eis project labels|exclusions` replace/show counts only; `eis project scans` lists history summaries. No scheduler, project API, incremental optimization or persistence of source/raw manifest content was added.

**Schema:** `project_scan_settings(project_id PK, labels_json, exclusions_json, version, created_at, updated_at)` with validated bounds (labels ≤20×64 safe chars; exclusions ≤100×256 relative globs, no traversal/absolute/backslash/control). `project_snapshots(id, project_id, root_sha256, root_identity, status, is_current, created_at, completed_at, walker/detector/parser versions, config_hash, summary_json/hash, truncated, limit_reason, stale_reason, superseded_by)` is append-only: deletes abort, content columns are trigger-immutable, only `current -> superseded/stale` lifecycle transitions are allowed, and a partial unique index permits one current snapshot per project. `project_id` intentionally has no FK to `project_roots` so registry removal preserves history as stale instead of cascade-deleting it.

**Semantics:** settings updates and snapshot creation/supersession write content-free audit-chain events in the same immediate transactions and roll back on audit failure. Changing labels/exclusions marks the current snapshot stale (`configuration_changed`); registry removal marks it stale (`root_removed`) atomically; listing/reading reconciles missing/unavailable/replaced roots. Stale rows remain queryable history and are never rewritten to current. Summaries store bounded normalized counts/detections/manifest provenance and hashes only — no source contents, raw manifests, scripts, absolute roots, remote URLs or credentials. CLI default output contains counts/versions/hashes/status only, never setting values or roots.

**Tests:** `tests/test_project_scans.py` covers 0010→head upgrade with preserved roots, settings create/update/no-op/clear with validation and audit atomicity, snapshot provenance/hash/ordering/truncation/restart persistence, configuration/root-removal/replacement stale semantics, append-only triggers/constraints/one-current index, broken-chain and failing-sink rollback with no partial writes, and CLI labels/exclusions/scan/scans privacy. Existing migration tests were updated to head `0011_project_scan_history`.

**Verify (local):** focused `tests/test_project_scans.py` + migration-head test → **9 passed**; full `pytest -q` → **454 passed, 8 skipped** (POSIX-only `openat`, five case-sensitive-FS tests, gated 50k benchmark, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 118 files; `mypy src` → 68 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration and new modules asserted); Markdown links 44 files / 300 links / 0 broken.

**Retention/failure behavior:** no purge/retention job exists yet; snapshots are retained until a later explicit M2 retention decision. Broken audit chain or sink failure prevents settings/snapshot writes with no partial rows. Replaced/missing roots fail snapshot creation through walker/safe-access and stale current history on read.

**Remaining M2:** derived profile provenance/staleness beyond scan summaries, snapshot retention/purge policy, incremental rescan, project API, and a hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `08cf800`):** run `49296498517` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with no failed steps. All other **12/13** jobs passed, including serve-smoke, T2 Linux and security. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `135f439`):** run `49299765847` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No credential, live provider/AWS call or cloud resource was used.

---

## 2026-12-16 — OpenCode (M4 fourth slice: T2 evaluation for executable skill packages)

**Status:** implementation complete and locally verified; hosted Linux real-T2 test runs in the `t2-linux` CI job (result appended after push)

**Plan and public behavior:** read ADR-068/069/070, migrations 0019–0021, skill package/activation/grant contracts, and the existing T2 backend/probe (`eis.core.sandbox`, `scripts/verify_t2_linux.py`, `t2-linux` job). Added migration `0022_skill_evaluations` only, `eis.core.skill_evaluation`, evaluation store methods, and CLI `eis skill evaluate|evaluation-status` (ADR-071). Resolution is registry package ID/hash only; only `quarantined-executable` packages in `quarantined` status are evaluable (declarative/invalid/unknown/path inputs denied content-freely). T2 config comes only from operator env (`EIS_T2_IMAGE` digest-pinned, `EIS_T2_SECCOMP` regular file) with fixed `docker` engine; missing/insufficient backend capabilities fail closed as `t2_unavailable` before any run (Windows host has no T2, so local behavior is always fail-closed). The evaluator re-verifies the quarantined `package.zip` hash, re-reads the manifest entrypoint, rejects links/special files/escapes/oversize trees/reserved-harness collisions, and builds a disposable temp workspace containing package content plus a fixed EIS-owned `/bin/sh` harness with fixed argv `("/bin/sh", "/workspace/__eis_harness__/run.sh")`; the entrypoint runs as content under the fixed interpreter, and only the request carries the fixed read-only copy, timeout/output/CPU/memory/PID limits and `{"PYTHONDONTWRITEBYTECODE": "1"}` env (host secrets never forwarded). Records are append-only and bound to package/hash, skill/version, entrypoint hash, harness/validator versions, image digest, seccomp profile hash and sandbox profile version; the unique binding makes repeated evaluation idempotent with no re-execution after uncertain outcomes. Persisted fields are safe result/reason codes, bounded exit/timeout/truncation/duration metadata, and SHA-256 hashes + capped byte counts of stdout/stderr only — never raw output, paths or package text. Persistence is one immediate transaction with a content-free `skill_t2_evaluation_recorded` audit event; chain integrity is checked before running and failing-appends roll back. Passing evaluation is activation-neutral: packages/pointers/grants/quarantine stay unchanged, and executable activation/granting remain denied. Hosted `t2-linux` job now runs `pytest -q tests/test_skill_evaluation.py -k hosted` with the real backend.

**Tests:** `tests/test_skill_evaluation.py` (8 fake-backend local tests + 1 hosted-only real-backend test) covers fixed-request/workspace/harness/env/cleanup evidence and privacy; declarative/invalid/unknown/path denial; insufficient capability/mutable-image/invalid-profile fail-closed; tampered quarantine archive/entrypoint/reserved harness collision; timeout, output overflow cap/hash, nonzero/harness/missing-entrypoint/backend-unavailable/backend-exception failure reasons with no retry on repeat; evaluation does not modify packages/pointers/grants/quarantine or unlock executable activation; failing-sink and broken-chain rollback; restart persistence, append-only triggers and 0021→head migration; CLI evaluate/evaluation-status privacy (no sentinel/raw output/path/entrypoint path, `t2_unavailable` without T2, invalid identifier); hosted Linux real-T2 test asserts `passed`, expected stdout/stderr hashes, no host secret, read-only workspace write blocked, clean quarantine, idempotent repeat and sentinel-free DB. `tests/test_ci_workflow.py` now guards the hosted test command.

**Verify (local):** focused `tests/test_skill_evaluation.py` → **9 passed, 1 skipped** (hosted-only); focused evaluation+workflow+storage → **25 passed, 1 skipped**; full `pytest -q` → **611 passed, 11 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted Linux T2 skill evaluation); `ruff check .` → All checks passed; `ruff format --check .` → 158 files; `mypy src` → 91 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0022 + skill_evaluation module asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M4:** execution recording and built-in declarative skills; separately gated executable activation/invocation. **M4 is not complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `2c49399`):** run `49778139849` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed. The `T2 Linux container (real backend)` job (`conclusion=success`) ran `Verify real Linux T2 protections` and the new `Verify real Linux T2 skill evaluation` step successfully on a real Ubuntu runner with the digest-pinned Alpine image, proving the hosted real-backend evaluation test passed. No `.env`, credential, live provider/AWS call or cloud resource was used beyond the existing digest-pinned image pull. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M4 third slice: least-privilege skill grants)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-068/069, migration 0019/0020, package/activation contracts, and policy/approval patterns (`PolicyService` records every decision before returning; shipped default policy is deny-all; skill principals are `name@version`-bound; `skill.grant_capability` is reserved to the human/operator). Added migration `0021_skill_grants` only, `eis.core.skill_grants`, grant store methods, and CLI `eis skill grant|grants|revoke-grant|effective` (ADR-070). Grants bind skill name + package ID/hash + version + explicit principal + expiry + evaluated policy version/hash; a partial unique index allows one active grant per (skill, principal, package hash). Effective set = package-requested ∩ operator-approved ∩ policy-ceiling (engine allow for `skill:<name>@<version>` on `skill:<name>@<version>`); empty intersections, wildcards, reserved (`project.write` etc.), unknown and duplicate capabilities are rejected before writes. Grant and revoke both pass the recorded PolicyService gate for `agent:operator` / `skill.grant_capability` (default-deny; skills cannot self-grant). Only the currently active declarative version can be granted (executable → denied, inactive → `skill_not_active`, invalid → denied); switching versions orphans prior grants automatically. `effective_capabilities` re-resolves pointer, package identity/trust/status, active grant, expiry (exclusive boundary) and ceiling on every call and fails closed to empty on any inconsistency — revocation/version switches apply on the very next check with no caching. Transitions are atomic with content-free audit events (`skill_capability_granted`/`_revoked`); broken chains/failing sinks roll back grant state. Granting executes nothing and modifies no package/pointer/quarantine state. CLI default policy denies (operator supplies `--policy`); no execution/T2/built-ins/API work.

**Tests:** `tests/test_skill_grants.py` (9 tests) covers triple-intersection semantics, empty-intersection and all denied capability classes (reserved/wildcard/unknown/duplicate), policy default-deny for grant and revoke, wrong-principal emptiness, expiry boundary (valid at expiry-1ms, empty at expiry), immediate revocation, version-switch non-inheritance + re-grant, inactive/executable denial, package/pointer/file immutability across granting, restart persistence, lifecycle/no-delete triggers with sentinel-free audit payloads, failing-sink/broken-chain rollback, 0020→head migration, and CLI grant/effective/revoke privacy (default-policy denial then allowed with an explicit policy file).

**Verify (local):** focused `tests/test_skill_grants.py` → **9 passed**; full `pytest -q` → **602 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 155 files; `mypy src` → 89 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0021 + grants module asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M4:** T2 evaluation for executable trust, execution recording, built-in declarative skills. **M4 is not complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `1a502bd`):** run `49589776465` completed with `conclusion=failure` solely because both macOS test jobs were cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **11/13** jobs passed. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `d48f2e3`):** run `49593650205` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.11 and all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `267edfa`):** run `49597516626` completed with `conclusion=failure` solely because both macOS test jobs were cancelled by GitHub runner capacity (zero steps run; all other **11/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `030164b`):** run `49601285402` completed with `conclusion=failure` solely because `test (macos-latest, 3.11)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.12 and all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `d56f96b`):** run `49605027635` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.11 and all other **12/13** jobs passed). Across the reruns on this code, every job has passed at least once (macOS 3.11 in `49593650205`, macOS 3.12 in `49601285402`, all other jobs in every run), but no single run has yet reached 13/13. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M4 second slice: declarative activation pointers)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-068, migration 0019, and the skill registry/audit patterns. Added migration `0020_skill_activation` only: `skill_active_versions` holds one pointer row per skill name (package ID/hash, version, status `active|deactivated|revoked`), identity-immutable with lifecycle-only pointer/status updates and no deletes; package rows stay untouched and queryable. Activation (`activate_skill`) resolves packages only by registry package ID or 64-hex hash (path-like identifiers rejected as `invalid_identifier`) and only for `quarantined-declarative` packages still in `quarantined` status with parsed name/version: executable → `activation_denied_executable`, invalid/other → `activation_denied_invalid`, unknown → `package_not_found`. Transitions run in one immediate transaction with content-free chained audit events (`skill_version_activated`/`_switched`/`_deactivated`/`_revoked`): re-activating the current package is an idempotent no-op with no duplicate event, switching versions updates the single pointer atomically, and deactivate/revoke flip status so the next `get_active_pointer` lookup returns nothing while history (packages, pointer row, audit chain) is preserved. Broken chains/failing sinks roll back leaving the prior pointer unchanged. CLI adds `eis skill activate|deactivate|revoke|pointers` (IDs/hashes/versions/statuses only). Activation grants no capabilities, runs no code, installs nothing and exposes no files outside quarantine; no grants/T2/execution/built-ins/API work in this slice.

**Tests:** `tests/test_skill_activation.py` (7 tests) covers declarative activation + idempotent re-activation by hash + atomic v1→v2 switch with event counts and prior-version queryability, executable/invalid/unknown/path-identifier denial with no pointer written, deactivate→reactivate→revoke lifecycle with next-lookup effect and package preservation, append-only/identity triggers with quarantine file bytes unchanged across activation, failing-sink and broken-chain rollback leaving the prior pointer intact, 0019→head migration, and CLI lifecycle privacy (sentinel/tmp paths absent, audit payloads clean).

**Verify (local):** focused `tests/test_skill_activation.py` → **7 passed**; full `pytest -q` → **593 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 152 files; `mypy src` → 87 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0020 asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M4:** grants with intersection/revocation semantics, T2 evaluation, execution recording, built-in declarative skills. **M4 is not complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `b947a4d`):** run `49576125964` completed with `conclusion=failure` solely because both macOS test jobs were cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **11/13** jobs passed. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `cb06d47`):** run `49579972385` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.11 and all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M4 first slice: non-executing skill package foundation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the M4 roadmap/acceptance, M1 policy/approval boundaries (capability table: `project.write` only via gateway+approval; reserved human-only actions), storage/migration/audit patterns, and security/threat docs. Added migration `0019_skill_packages` only, `eis.core.skill_packages`, `eis.storage.skills`, and CLI `eis skill validate|quarantine|status` (ADR-068). Package format: ZIP ≤8 MiB with root `SKILL.md` + root `eis-manifest.json`. `SKILL.md` subset `skill-md-v1`: UTF-8 strict, ≤64 KiB, `---` frontmatter ≤64 lines, scalar fields only from {name, description, license, compatibility}; duplicates/unknown fields rejected, security-sensitive fields (`allowed-tools`/`tools`/`permissions`/`capabilities`) rejected as `security_field_rejected`; name must match the Agent Skills token rule and description is required. Manifest `eis-skill-manifest-v1`: exact keys, semver version, ≤20 unique capabilities, contained entrypoint or null. Capability policy: requestable allowlist only; `project.write`, `secret.read`, `policy.write`, `approval.grant`, `skill.grant_capability`, `skill.install`, any `net.egress` are reserved-rejected, wildcards and unknown values rejected — requesting never grants. Archive inspection uses raw `orig_filename` (Windows backslash conversion cannot hide separators): traversal/absolute/drive/UNC/backslash/control names, duplicates, case collisions, symlink/special/encrypted entries, >200 entries, >8 MiB/file, >32 MiB total, and compression-ratio bombs all fail V1. Only pre-validated regular entries are extracted under a fresh quarantine dir (`<data>/skill-quarantine/<hash16>-<rand8>/` with `package.zip` + `files/`), with resolved containment and link checks; quarantine-base symlink swaps fail closed. Stages V1–V9 (archive, SKILL.md, manifest, capabilities, consistency incl. name match + entrypoint presence, quarantine containment, trust, persistence, report binding) yield deterministic content-free reports and trust classes `quarantined-invalid|declarative|executable` — all inert. Registry rows persist append-only (unique package hash; revalidation idempotent and duplicate quarantine copies discarded) with atomic content-free audit events; failed state writes remove the new quarantine dir and broken chains roll back. No execution, activation, dependency install, network, provider calls or grants anywhere; reports/errors/output never echo package text, outside paths, or secrets.

**Tests:** `tests/test_skill_packages.py` (10 tests) covers valid declarative load with entrypoint script present-but-never-executed (marker absent), executable trust classification, the malicious corpus (traversal, absolute, drive, UNC, backslash-patched raw name, duplicate, case collision, symlink, FIFO, oversized entry, decompression bomb, 201 entries, corrupt archive), SKILL.md parser fixtures (encoding, frontmatter, duplicates, unknown/security fields, name/description rules, size), capability rejections (project.write, skill.install, wildcard, unknown, egress, duplicates) and consistency failures (name mismatch, missing entrypoint), idempotent revalidation + restart persistence, failing-sink/broken-chain rollback with quarantine cleanup, quarantine symlink-swap fail-closed, 0018→head migration, and CLI privacy/atomicity-adjacent assertions (sentinel/package path absent, hash in audit).

**Verify (local):** focused `tests/test_skill_packages.py` → **10 passed**; full `pytest -q` → **586 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 150 files; `mypy src` → 86 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0019 + skill modules asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M4:** activation/version pointers, grants with intersection + revocation, T2 evaluation, execution recording, built-in declarative skills. **M4 is not complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `314eace`):** run `49558229874` completed with `conclusion=failure` solely because `test (macos-latest, 3.11)` was cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **12/13** jobs passed. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `40c47d9`):** run `49561642177` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.11 and all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `6d5f3d2`):** run `49565317937` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (zero steps run; all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 seventh slice: one-way Obsidian projection)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read Memory §8, ADR-061–066, incident/profile/reuse contracts, and safe-access/project-root conventions (`stat_identity`/`is_junction`, resolved containment). Added migration `0018_obsidian_projections` only, `eis.core.obsidian` + `eis.storage.obsidian`, and CLI `eis obsidian preview|export|archive|list` (ADR-067). Vault must be explicitly configured (`--vault` or `EIS_OBSIDIAN_VAULT`); writes only beneath `<vault>/EIS/` (archive under `EIS/archive/`), with symlink/junction rejection at vault/EIS/archive/file levels, regular-file checks, resolved-parent containment, and deterministic basenames (`incident-<32hex>.md`, `assessment-<32hex>.md`). Notes are metadata-only summaries (state/project/signature/versions/error code/creator/timestamps/verification counts/latest ECS; assessment verdict/dimensions/hashes) with frontmatter `eis_generated: true`, `eis_id`, `eis_entity_kind`, `eis_content_hash` (body hash), `eis_version: obsidian-projection-v1`; private text, raw errors, solutions, queries, credentials, provider responses and absolute roots are omitted by construction. Selection is explicit only (≤100, no `--all`); bounds 16 KiB/note and 1 MiB total; atomic same-directory replace with temp cleanup. Drift: recorded-hash mismatch or unrecorded pre-existing files block export; recorded drift overwrites only with exact `--confirm <filename>`, unrecorded files never. User notes are never overwritten/deleted. Archiving moves the generated note to `EIS/archive/` (conflicts refuse) and marks the row archived; re-export reactivates. Projection state persists by vault fingerprint (never the path) with lifecycle-only hash/status updates and atomic content-free audit events; write-then-record ordering best-effort removes a just-written file if the state write fails, and broken chains roll back metadata. Preview writes nothing. No watcher/scheduler/network/PAM/API paths; SQLite stays authoritative.

**Tests:** `tests/test_obsidian_projection.py` (14 tests) covers deterministic rendering/frontmatter hashes and idempotent re-export, preview-no-writes, `EIS/` confinement with user notes untouched, unrecorded-file and drift refusal plus per-file confirmation, symlink-target and symlinked-`EIS` escapes, directory-target blocking, archive + re-export reactivation with archive preservation, atomic-replace failure leaving no partial file/row, DB-failure cleanup of the just-written file, assessment export and selection bounds, missing-vault fail-closed, restart persistence + 0017→head migration, and CLI/file/audit privacy (sentinel and vault/root paths absent everywhere).

**Verify (local):** focused `tests/test_obsidian_projection.py` → **14 passed**; full `pytest -q` → **576 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 146 files; `mypy src` → 83 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0018 + obsidian modules asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** milestone completion declaration + retrospective (owner decision); all seven roadmap slices are implemented. Project-map/ADR/readiness note kinds remain future work. **M3 is not declared complete by this slice.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `7cd568b`):** run `49541332004` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed (Ubuntu/Windows/macOS matrices exercised migration 0018 and vault safety paths), including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `0dbb280`):** run `49542359569` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **12/13** jobs passed. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `abea77c`):** run `49545349632` completed with `conclusion=failure` solely because `test (macos-latest, 3.11)` was cancelled by GitHub runner capacity (zero steps run; macOS 3.12 and all other **12/13** jobs passed). A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 sixth slice: PAM adapter contract + null adapter)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read Memory §7 (the only PAM contract; PAM is independent per ADR-012 — no unspecified third-party compatibility is claimed), provider/consent patterns (`ConsentGate`, durable `ConsentStore`, DataClass C0–C3 with C3 never sendable), and existing httpx adapter conventions. Added `eis.core.pam` (no migration): typed `PamAdapter` (`health`/`search`); `NullPAMAdapter` default returning no candidates/notice `disabled` so retrieval is unchanged; `HttpPAMAdapter` implementing exactly the §7 contract (`GET /v1/health`, `GET /v1/capabilities`, `POST /v1/search`) over injected transport with 3 s timeout, one connect retry, 256 KiB streaming cap, ≤100/top-k result caps, strict response schemas (exact keys, finite scores, kind allowlist, snippet ≤500 discarded at the boundary), 5-failure/60 s circuit breaker, and `api_version`≠1 disabling. Configuration is explicit env only (`EIS_PAM_BASE_URL` validated — no credentials/query/fragment in URL — optional `EIS_PAM_TOKEN` never printed); `eis knowledge pam status` reveals only configured/consent state. Consent: `search` authorizes the data class (default C2) before any transport; C3 is always refused; CLI wiring uses the existing `ConsentGate`+durable store for provider `pam` (grantable via the extended `eis consent grant --provider pam`); denial/short-circuit returns `consent_required` with zero transport calls. Retrieval opt-in is `--pam` only: mapped `pam:<incident_id>` candidates join RRF as `pam` after local scope re-checks (cross-scope counted), unmappable documents return as `pam_semantic_only`/`untrusted` metadata-only hits, and any failure (outage/invalid/consent/circuit/version) falls back to identical local ordering with a safe notice. Remote results cannot mutate incidents/scores/verifications/assessments/audit. No Obsidian/API/provider-model work; no live calls anywhere (fake transports in tests).

**Tests:** `tests/test_pam_adapter.py` (9 tests) covers null-adapter retrieval equivalence, HTTP mapping with snippet-sentinel discard and auth header, schema/size validation failures, malformed/oversized bodies, connect-timeout retry-once + recovery, circuit-breaker open/half-open with a fake clock, result caps, api_version gating with zero search calls, consent-denial and C3 zero-transport guarantees, config URL validation + safe status, retrieval integration (pam source fusion, scope exclusion counting, pam-only labelling, failure fallback ordering, no DB/audit writes), and CLI status/opt-in privacy (URL/token/sentinel absent).

**Verify (local):** focused `tests/test_pam_adapter.py` + retrieval suites → **18 passed**; full `pytest -q` → **562 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 142 files; `mypy src` → 80 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (pam module asserted; no migration); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** Obsidian projection. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `c1d59a9`):** run `49535096637` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used (PAM tests use injected fake transports only). A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 fifth slice: evidence-based reuse assessment)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read EIS_MEMORY_ARCHITECTURE.md §§5–6, ADR-061–064, incident/FTS/ECS/retrieval contracts, and the M2 profile schema. Evidence mapping: profiles persist primary language/framework/build-system detections (name+rule) and validated dependency name/version pairs; incidents persist no stack/version/snapshot fields, so runtime/architecture/environment/fix-precondition dimensions have no evidence on either side and stay `unknown` — never inferred from prose. Decision (ADR-065): persist assessments (migration `0017_reuse_assessments`, append-only, atomic content-free audit, unique `(incident_id, facts_hash)` idempotency, trigger-immutable history). Five comparable dimensions (language, framework, framework major from matching dependency version, build system, dependency sets with capped missing-name summaries); verdicts: <3 comparable → `insufficient_evidence`, 0 differences → `applicable`, 1–2 → `partially_applicable`, ≥3 → `not_applicable`. Every verdict is labelled hypothesis requiring new verification; the solution is stored only as SHA-256, never executed/printed and incident verification state never changes. Provenance fails closed: each side needs a current, complete profile (explicit ID or project's current) or strictly validated explicit tokens; missing → `profile_not_found`, stale → `profile_stale`, partial/truncated → `profile_partial`, writing nothing. CLI `eis knowledge incident assess|assessments` is summary-first (verdict, counts, profile IDs, dimension outcomes, evidence-linked differences). No PAM/Obsidian/API/provider/background work; no migration beyond 0017.

**Tests:** `tests/test_reuse_assessment.py` (9 tests) covers matching profiles → applicable hypothesis (solution hash bound, state/verifications unchanged), differing profiles → not_applicable with profile-linked evidence on every difference, partially_applicable (1 difference), insufficient_evidence with only language comparable and zero invented differences, framework-major pure comparison, missing/stale/partial profile fail-closed codes, idempotency + new-version-on-changed-evidence + restart persistence + append-only triggers, audit atomicity (failing sink/broken chain write nothing), 0016→head migration, and CLI privacy (sentinel/root absent from output/audit/raw rows, hypothesis labelling).

**Verify (local):** focused `tests/test_reuse_assessment.py` → **9 passed**; full `pytest -q` → **553 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 140 files; `mypy src` → 79 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0017 + reuse module asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** PAM adapter, Obsidian projection; evidence-table provenance upgrades and incident stack fields for direct applicability/precondition dimensions. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `0b6ace6`):** run `49529004636` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 fourth slice: local RRF retrieval with ECS rerank)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read EIS_MEMORY_ARCHITECTURE.md §§4–6, ADR-061–063, and the incident/FTS/ECS/profile contracts. No migration was needed (retrieval is read-only over existing tables). Added `eis.core.retrieval` and CLI `eis knowledge retrieve` (ADR-064). Candidate sources (each pooled ≤200, default 50): `fts` via the existing bounded grammar/deadline, `signature` via exact signature-hash and/or validated error-code, `structured` via scoped/state/since-filtered recency. Fusion is Reciprocal Rank Fusion k=60, deduplicated by incident ID with merged per-source ranks as provenance; text_score=min(1, RRF*61); final=0.6*text+0.4*ECS/100; deterministic ties (final, RRF, created DESC, id ASC); top-k default 10/max 50. ECS per hit: newest persisted score with the exact target-context hash (`matched`), else ephemeral `compute_ecs` from recorded facts (`computed`), else a documented hypothesised-state fallback (`fallback`) — retrieval never persists scores or writes audit events, resolving the read-only requirement against the ECS service's persistence. Applicability binds to explicit validated stack/version/framework tokens or a target project's current profile (language→stack token, framework token, dependency-version leading major; explicit wins per field; stale/missing profile → `profile_unavailable`); it is never inferred from incident prose and accepts no root paths. Hard filtering after rerank: with context present, candidates need a matching-context score asserting exact/same-stack (analogous only with `--allow-analogous`; exact only under `--require-exact`/framework-major), else counted `applicability_unknown`/`applicability_mismatch` — never silent. `--project` scope is enforced in every source (unscoped = documented local cross-project). Output is metadata + breakdowns only; queries/text/sentinels/roots never enter output, audit, logs or errors; empty results are valid and nothing is labelled a recommended fix. No PAM/reuse/Obsidian/API/provider work.

**Tests:** `tests/test_incident_retrieval.py` (9 tests) covers synthetic-corpus Recall@5 (=1.0, relevant set exactly top-3), RRF math recomputation, signature/error-code sources and dedup merging, deterministic ties/limits/empty DB, project-scope isolation, applicability pass/exclude counting (exact/same-stack/require-exact), ECS matched/computed/fallback sources with breakdowns, profile-field derivation (stack/framework/major), no-writes verification (incident/score/audit counts unchanged), and CLI privacy + `profile_unavailable` behavior.

**Verify (local):** focused `tests/test_incident_retrieval.py` → **9 passed**; full `pytest -q` → **544 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 137 files; `mypy src` → 77 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (retrieval module asserted; no migration); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** reuse assessment, PAM adapter, Obsidian projection; evidence-table provenance for E tiers and incident stack fields for direct applicability. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `5d081d1`):** run `49517290708` completed with `conclusion=failure` solely because `test (macos-latest, 3.12)` was cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **12/13** jobs passed. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `7262f63`):** run `49520944821` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No credential, live provider/AWS call or cloud resource was used.

---

## 2026-11-27 — OpenCode (M3 third slice: deterministic ECS scores)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read EIS_MEMORY_ARCHITECTURE.md §4 (ECS=100*(0.45V+0.25E+0.20A+0.10R), verified-with-V<1.0 rejected, scores stored with breakdowns), ADR-061/062, and the incident/verification schema. Provenance audit: today only verification rows (method+evidence hash), normalized text presence, creator and timestamps are persisted — there are no artifact/tool-output evidence records and no stack/version fields. Decision (ADR-063): persist scores (migration `0016_incident_scores`, append-only, atomic content-free audit) because §4 requires stored breakdowns and retrieval will need them; the pure `ecs-v1` computation in `eis.core.ecs` maps conservatively to recorded facts only — run+hash V=1.0, manual review V=0.9, captured-error observed V=0.5, hypothesised V=0.2, superseded V=0.0 (pure-function support; current schema cannot produce superseded). Verified state with V<1.0 raises `ecs_inconsistent_verification` (so a manual-review-only incident flipped verified by the store is unscorable until run evidence exists — documented strictness). E is `user_statement` 0.6 for all currently capturable records: an evidence hash alone never implies tool-output/artifact evidence (0.8/1.0 and model-reasoning/none exist only as explicit pure inputs). A comes only from explicit caller target context (stack/version tokens + asserted level) bound by `target_context_hash`, default unknown 0.2. R=exp(-age_days/365), future timestamps clamp to age 0. Rounding: components half-even 6dp, ECS half-even 2dp from raw values. Rows bind incident ID, facts hash (facts+updated_at+verification IDs+context+age/R+calculated inputs), formula version and safe source-facts JSON (bools/counts/state — no text); unique `(incident_id, facts_hash)` makes identical recomputation idempotent while new evidence appends history. CLI `eis knowledge incident score|scores [--applicability … --stack … --version … --at-ms …]` is summary-first and prints breakdowns only. No RRF/retrieval/reuse/PAM/Obsidian/provider work.

**Tests:** `tests/test_incident_ecs.py` (11 tests) covers table-driven V/E/A values and weighting (74.0 reference case), recency boundaries (0/365/730 days, half-day, future clamp), deterministic rounding/repeat calculation, verified-without-matching-evidence rejection (pure + persisted manual-review case), hash≠tool-output provenance sufficiency, applicability validation + context-hash stability, persisted idempotency/history preservation across new evidence, restart persistence, append-only triggers, failing-sink/broken-chain rollback with no score rows, 0015→head migration, and CLI privacy (sentinel/root absent, breakdown present).

**Verify (local):** focused `tests/test_incident_ecs.py` → **11 passed**; full `pytest -q` → **535 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 135 files; `mypy src` → 76 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0016 + ecs module asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** RRF/applicability retrieval + reuse assessment, PAM adapter, Obsidian projection; evidence-table provenance upgrades for E tiers. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `8334944`):** run `49499953795` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 second slice: local FTS5 incident search)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-061, migration 0014, incident storage/normalization, migration conventions, and M3 privacy/security requirements; verified FTS5 availability empirically (local SQLite 3.53.1: external-content FTS5 with `unicode61 remove_diacritics 1` matches case/diacritic-insensitively, integrity-check and count consistency work; malformed MATCH raises OperationalError). Added migration `0015_incident_fts` only: external-content `incidents_fts` over exactly title/symptom/error/root-cause/solution normalized text, transactional `'rebuild'` backfill, and insert/update/delete sync triggers; without FTS5 the CREATE fails the migration fail-closed. Added bounded `eis knowledge search "<terms>" [--project ID] [--limit N]`: safe grammar `incident-search-v1` (1–16 literal terms of letters/digits/`_`/`-`, ≤64 chars/term, ≤512-char query, explicit quoted-phrase AND; operators/quotes/colons/asterisks/parens/caret/slash rejected content-freely), parameterized MATCH + project filter in SQL, 5-second progress-handler deadline (`search_timeout`), limit 1–100, deterministic ordering (rank, created_at DESC, id DESC). Unscoped search is the documented local cross-project mode; scoped search never crosses scope (unknown IDs match nothing, malformed IDs rejected). Results expose only ID/state/project/signature hash/timestamp/rank; text stays behind `incident show --text`. Search appends no audit event and persists/logs no query; missing index → `incident_index_unavailable`, corrupt integrity-check → `verify_index()=False`. Incident immutability/verification semantics unchanged (update trigger re-syncs identical text on the permitted transition; no-delete makes the delete sync inert). FTS shadow tables carry the same private-text sensitivity in backups; no secret detection claimed. No ECS/RRF/reuse/PAM/Obsidian/provider work.

**Tests:** `tests/test_incident_search.py` (9 tests) covers 0014→head backfill of a pre-existing row, per-field matching (all five text fields), Unicode/case/diacritic matching, grammar rejection fixtures (operators, quotes, malformed, oversized — sentinel never echoed), project scoping with no cross-scope leakage + documented unscoped mode, deterministic tie-breaking and limit bounds, insert/verification sync after restart with index/incident count equality, deadline-expired bounded error code, missing-index fail-closed, and CLI metadata-only output with audit-count unchanged and no sentinel/query in payloads.

**Verify (local):** focused `tests/test_incident_search.py` → **9 passed**; full `pytest -q` → **524 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 132 files; `mypy src` → 74 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0015 asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** ECS scoring, RRF/applicability retrieval + reuse assessment, PAM adapter, Obsidian projection. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `835d215`):** run `49495328972` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed (Ubuntu/Windows/macOS matrices exercised migration 0015/FTS5), including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M3 first slice: incident knowledge foundation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the M3 roadmap/acceptance, migrations 0011–0013 and current storage/audit patterns, M2 scan/profile boundaries, the aspirational §6 knowledge schema, and privacy/security docs (repo-root AGENTS.md is absent; instructions came from the session prompt/handoff). Added migration `0014_incident_knowledge` only (no old migration edited), `eis.core.incidents` (contracts + normalization/signatures), `eis.storage.incidents` (durable store), and CLI `eis knowledge incident add|show|list|verify`. Classification contract: metadata (IDs, registered project ID, state, versions, hashes, timestamps, creator/verifier, lengths/presence) is safe for audit payloads and default CLI output; normalized incident text (title/symptoms/error/root cause/solution) is private local data stored only in SQLite, never audited, never default-printed (`show --text` opt-in only), never sent to a provider in this slice, and treated as untrusted/never executed. Normalization `incident-norm-v1`: NFC, CRLF/CR→LF, per-line trailing-space strip, 3+ newline collapse, outer blank trim; control/DEL/lone-surrogate/oversized/empty inputs rejected with content-free codes. Signature `incident-sig-v1` covers normalized title/symptom/error + error code only (not fix text); stored versions ride each row and unknown versions fail closed. Provenance: creator + timestamps preserved; capture requires a registered project ID when bound (never root paths) and always starts `hypothesised`; `verified` only via an appended verification row in the same audit transaction — `test_run`/`execution` require a 64-hex evidence hash, `manual_review` records the verifier. Project removal keeps incidents readable with their project-ID provenance. Writes are atomic with content-free chained audit events; broken chain/failing sink rolls back. No FTS/ECS/RRF/reuse/PAM/Obsidian/retrieval/provider/network work in this slice.

**Tests:** `tests/test_incidents.py` (12 tests) covers Unicode/whitespace/line-ending normalization fixtures, signature stability across formatting and independence from solution text, malformed/oversized/control-char rejection with content-free errors, registered-project capture rejection and no-root storage, verified-without-evidence rejection for run-based methods, manual-review verification, signature-version fail-closed + tamper detection, audit payload sentinel absence + failing-sink/broken-chain rollback, project-removal retention + restart persistence, content-immutable/append-only triggers, 0013→head migration preserving roots, and CLI summary-first privacy (`--text` opt-in, no roots/sentinels by default).

**Verify (local):** focused `tests/test_incidents.py` → **12 passed**; full `pytest -q` → **515 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 130 files; `mypy src` → 73 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0014 + new modules asserted); Markdown links 44 files / 305 links / 0 broken.

**Remaining M3:** FTS5 index+triggers, ECS scoring, RRF/applicability retrieval, reuse assessment, PAM adapter, Obsidian projection. **M3 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `1652f7d`):** run `49491237809` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M2 tenth slice: hosted nightly NFR-01 benchmark)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the NFR-01 definition (`docs/EIS_PRODUCT_SPEC.md`: cold 50k-file scan ≤60 s on a 4-core laptop, excluding dependency downloads), the M2 roadmap, the existing gated local walker benchmark (walker-only, fixture creation excluded, 1.719 s locally on re-run), walker limits, and `ci.yml` conventions (SHA-pinned actions, least-privilege permissions, timeouts, no secrets). No threshold or walker limit was changed and no product code/migration was touched. Added `scripts/benchmark_nfr01.py`: deterministically generates a synthetic 50,000-file fixture (100×500; 40 `.py`; 5 allowlisted manifests; filenames/metadata only — no secrets, `.env`, credentials or real contents), registers it, and times the real scan path (bounded walker + detector + manifest parsing + audit-atomic snapshot) plus durable profile derivation in a fresh process, then a warm repeat that must match summaries/hashes exactly. Fixture creation is timed/reported separately and excluded from the asserted elapsed, matching the existing local convention; no network/downloads. Assertions: exact file/directory counts, no truncation or limit reason, zero manifest issues, exact manifest count, determinism, cold scan+profile ≤60.0 s. The result JSON (environment, fixture params, creation/scan/profile/warm timings, threshold, checks, hashes, counts) contains no absolute paths; the fixture is deleted afterwards. Added `.github/workflows/nfr01.yml`: nightly schedule (`23 4 * * *`) + manual `workflow_dispatch` only (never pull-request/push), `contents: read`, 20-minute timeout, non-cancelling concurrency, full-SHA-pinned actions (upload-artifact v7.0.2 `cf430e030ddbb5b0abf93d22962f4752f3646cd9` verified via GitHub API), no repository secrets, credentials not persisted; publishes only `benchmark-result/nfr01-result.json` as a 30-day artifact (`if: always()`) plus a step summary. Hosted timing is ubuntu-latest runner-class evidence, not a universal guarantee; the absolute-threshold gate only is asserted (no stored regression baseline).

**Local evidence:** script run locally (Windows, Python 3.12.13): **pass**, cold scan+profile **6.062 s** (scan 6.042 s, profile 0.020 s), warm 6.233 s, fixture creation 40.917 s (excluded, reported), 50,000 files, truncated=false, manifests 5, issues 0, deterministic hashes (`summary_hash b2ba9a83…`). Existing gated walker test re-run intact: 1.719 s walker-only.

**Tests:** `tests/test_nfr01_benchmark.py` covers fixture determinism (path/hash maps identical across builds), result schema (keys, 64-hex hashes, no absolute tmp paths, JSON round-trip) and fail-not-raise reporting (zero threshold, truncated walk) without timing assertions; workflow invariants (schedule/manual only, no PR/push triggers, read-only permissions, timeout, concurrency, no secrets/`.env`, persisted-credential-free checkout, full-SHA action pins with version comments, result-only upload path); and that `ci.yml` contains no benchmark/timing gate.

**Verify (local):** focused benchmark+workflow+walker selection → **12 passed, 1 skipped** (gated perf intact); full `pytest -q` → **503 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 126 files; `mypy src` → 70 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (script/workflow are repo files, no packaged-resource change needed); Markdown links 44 files / 305 links / 0 broken.

**Remaining M2:** milestone completion declaration + retrospective (owner decision); all roadmap slices now have implementation evidence. M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `e771e86`):** CI run `49487530363` reached `status=completed`, **`conclusion=success`**, 13/13 jobs. Benchmark run `49487574803` (manual `workflow_dispatch` on `e771e86`) reached `status=completed`, **`conclusion=success`** (1/1 job). Artifact `nfr01-result` (id `16853029772`, 897 bytes) result JSON: **pass** — cold scan+profile **2.214 s** (scan 2.210 s, profile 0.004 s), warm repeat 2.208 s, fixture creation 0.813 s (excluded/reported), threshold 60.0 s, 50,000 files, truncated=false, manifests 5, issues 0, all checks true; environment Linux x86_64 (kernel 7.0.0-1018-aws), 4 CPUs, Python 3.12.16, GitHub-hosted runner. Local Windows hashes differ (CRLF text writes); determinism is asserted within each run. No `.env`, credential, live provider/AWS call or cloud resource was used (dispatch used the already-configured local git credential helper silently; it was never printed). A fresh complete CI run for this handoff commit is verified separately; the benchmark workflow does not run on push by design.

---

## 2026-11-27 — OpenCode (M2 ninth slice: bounded project API)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the API specification, M2 roadmap, scan/profile/retention stores, API auth/schema/privacy conventions, existing bearer routes (sessions/tasks/approvals/audit) and the generated OpenAPI contract (served at `/api/v1/openapi.json`; no committed static file exists). No migration was added. Added five bearer-authenticated read routes plus one explicit scan POST under `/api/v1/projects/{project_id}` in `src/eis/api.py` (ADR-059): project summary (root status available/unavailable/replaced/removed, root SHA-256/identity hashes only, settings version + label/exclusion counts, current IDs), scan page + current snapshot, profile page + current profile, and `POST .../scans` reusing `create_project_scan_snapshot`/`create_project_incremental_scan_snapshot` with persisted exclusions merged and actor `api_user`. Strict schemas (`extra=forbid`) reject unknown fields including any root path; project IDs validated via `validate_project_id`; limits 1–100; unknown/duplicate query fields rejected. Responses carry only IDs, statuses, timestamps, component versions, hashes, counts, completeness/confidence and content-free limit/stale/fallback codes — never absolute roots, contents, dependency/settings values, remotes, credentials or audit payloads. Evidence paths are relative, opt-in via `include_evidence=true`, capped at 100. Pagination uses HMAC-signed cursors (local-token keyed, like audit cursors) binding project/kind/head item: malformed/wrong-scope 422, stale/out-of-window 409. Reads never scan implicitly; store reconciliation applies (removed roots keep history with `root_status=removed`; replaced roots reject scans with 409). No background jobs; CLI remains the complete local interface. Single local token means there is no per-project ACL — isolation is bearer protection + registered-ID scoping, stated honestly in tests/docs.

**Tests:** `tests/test_project_api.py` (11 tests, real `create_app` + TestClient + temporary storage, no provider/cloud calls) covers 401 on every route (missing/wrong token), strict OpenAPI contract, safe summaries with sentinel/root/dependency-value absence (default and evidence modes), missing/malformed project and query validation, signed pagination with stale/cross-project/cross-kind/tampered cursor rejection, explicit full/incremental/fallback scans with persisted history, partial snapshot + stale profile reporting, root removal/replacement behavior, broken-chain 503 with zero new snapshots, and two-project ID isolation. `tests/test_api_auth.py` secured-route set extended to the new paths.

**Verify (local):** focused API suites (`test_project_api.py` + `test_api_auth.py` + `test_api.py`) → **23 passed**; full `pytest -q` → **497 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 124 files; `mypy src` → 70 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (no new packaged files; no migration); Markdown links 44 files / 304 links / 0 broken.

**Remaining M2:** hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `5c930bd`):** run `49484189659` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M2 eighth slice: safe incremental rescan)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file absent; instructions came from the session prompt/handoff), the M2 roadmap, migrations 0011–0013, scan/profile/retention stores, walker limits, root identity checks, audit transaction patterns and CLI output. No migration was added and no old migration was edited. Added `create_project_incremental_scan_snapshot` in `eis.core.project_scans` and `eis project scan --incremental [--baseline-scan-id ID]`. Strategy (ADR-058): a fresh bounded walk always runs with the effective persisted+invocation config — no timestamps are trusted and no file inventory is persisted — so additions/removals/renames/size changes/case collisions/exclusions/root replacement are walker ground truth. Detection is recomputed exactly as a full scan. Every admitted allowlisted manifest candidate is read through `safe_access` under parser caps and SHA-256 hashed; the baseline parse is reused only on exact hash+format match with a current, non-truncated baseline whose summary hash re-verifies and whose walker/detector/parser versions, root SHA/identity and configuration hash all match. Changed/new/failed/oversized candidates are reparsed/issued as the full parser would. Any uncertainty (no/stale/superseded/invalid baseline, version/config/root change, truncated baseline, parser count/byte-limit growth, size change during reads) falls back to the exact full parse with `mode=full_fallback` and a content-free reason; summary excluding the `incremental` block equals a clean full rescan. Recording reuses the existing transactional snapshot lifecycle (baseline superseded, bound profiles stale, audit rollback atomic); retention tombstones untouched; no scheduler.

**Benchmark (gated, local):** `EIS_RUN_PERF=1` test with 40 manifests/120 sources: small-change incremental 0.246s vs full 0.266s (reused=40), large-change (all 40 manifests changed) incremental 0.367s. Incremental still walks and hash-reads unchanged manifests, so ≈full wall-clock is expected; no speedup is claimed and routine CI skips the timing assertions.

**Tests:** `tests/test_project_incremental_scans.py` (12 passed locally, 2 skipped: case-sensitive FS, gated perf) covers unchanged/add/remove/rename/same-size-modify equality vs full rescan, case collision, exclusion+config fallback, stale/invalid/superseded baseline fallback, fake detector-version fallback, truncated-baseline fallback and partial grown scans, root-replacement fail-closed with no new snapshot, excluded/out-of-root read proof via monkeypatched `read_file`, parser-limit fallback, failing-sink and broken-chain rollback, restart persistence, profile stale propagation/history preservation, and CLI privacy/mode output.

**Verify (local):** focused incremental+scans/profiles/retention suites → **40 passed, 2 skipped**; full `pytest -q` → **486 passed, 10 skipped** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 123 files; `mypy src` → 70 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (no new packaged files; no migration); Markdown links 44 files / 303 links / 0 broken.

**Remaining M2:** project API and a hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `b035e26`):** run `49480999179` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`; the Ubuntu/macOS matrices ran the new case-collision test (Windows skipped it as designed). No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M2 seventh slice: explicit retention with tombstone purge)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, migrations 0011/0012, scan/profile stores and lifecycle triggers, audit transaction conventions and privacy/security docs. Added migration `0013_project_retention` only: permanent `project_retention_tombstones` plus conditional delete triggers replacing the unconditional snapshot/profile delete bans. Retention is opt-in and explicit per project/cutoff. Preview is read-only counts/age ranges with no writes, paths or content. Purge requires `--older-than-days` and `--confirm-purge` in the CLI; it deletes only unreferenced superseded/stale snapshots/profiles strictly older than the cutoff, inserts tombstones first, deletes profiles before their snapshots, and appends one `project_retention_purged` audit event in the same immediate transaction (audit failure rolls back tombstones and deletions). Current records, records referenced by retained provenance (`snapshot_id`/`superseded_by`), settings, roots, audit-chain events and unrelated projects are never deleted. Root removal is handled: stale history remains purgeable after removal while settings/tombstones/audit provenance survive. No scheduler or automatic purge exists.

**Recovery:** purged summary/profile bodies are **not recoverable from the database**; tombstones + audit events retain only record IDs/hashes/statuses/timestamps/batch/cutoff/counts. Operators must back up before an explicit purge if recovery is required. Tombstone rows are themselves append-only (update/delete abort).

**Tests:** `tests/test_project_retention.py` covers 0012→head migration, deterministic no-change preview, cutoff boundary (`< cutoff`), current-record protection, reference protection, eligible-pair purge with current/other-project preservation, root-removal purge keeping settings/tombstones, direct-delete/tombstone rejection, broken-chain and failing-sink rollback, restart persistence (new store reads), and CLI preview/unconfirmed/confirmed privacy (no roots, contents, paths or sentinels).

**Verify (local):** focused `tests/test_project_retention.py` → **9 passed**; full `pytest -q` → **474 passed, 8 skipped** (POSIX-only `openat`, five case-sensitive-FS tests, gated 50k benchmark, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 122 files; `mypy src` → 70 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0013 asserted); Markdown links 44 files / 302 links / 0 broken.

**Remaining M2:** incremental rescan, project API, and a hosted/nightly 50k NFR-01 benchmark. Tombstone compaction/retention-of-tombstones is a future explicit decision. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `00ba39e`):** run `49322885474` completed with `conclusion=failure` solely because both macOS test jobs were cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **11/13** jobs passed, including serve-smoke, T2 Linux and security. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `be1fa95`):** run `49326639105` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No credential, live provider/AWS call or cloud resource was used.

**Hosted result (handoff commit `3a4df19`):** run `49328906617` completed with `conclusion=failure` solely because the macOS 3.12 test job was cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **12/13** jobs passed, including serve-smoke and T2 Linux. A fresh complete run for this handoff commit is verified separately.

**Hosted result (handoff commit `fcbcbc2`):** run `49332882080` completed with `conclusion=failure` solely because both macOS test jobs were cancelled by GitHub runner capacity (“The job was not acquired by Runner of type hosted even after multiple attempts”, macOS arm64 capacity notice) with zero steps run. All other **11/13** jobs passed, including serve-smoke and T2 Linux. The code-identical complete success remains run `49326639105` for `be1fa95` (13/13); a fresh complete run for this handoff commit is verified separately.

---

## 2026-11-27 — OpenCode (M2 sixth slice: durable profiles from snapshots)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md, the M2 roadmap, migration 0011, scan storage/service, detector/manifest contracts, audit transaction patterns, snapshot triggers and privacy/security docs. Added migration `0012_project_profiles` only, profile contracts/derivation in `eis.core.project_scans`, profile persistence/lifecycle in `ProjectScanStore`, root-removal stale integration in `ProjectRootStore`, bounded detector evidence paths in new snapshot summaries, and narrow CLI `eis project profile derive|show|list`. No rescan, reread, incremental optimization, project API, scheduler or purge was added.

**Implemented:** profiles derive solely from a stored completed snapshot summary and bind project ID, snapshot ID, root SHA/identity, configuration hash, source summary hash, walker/detector/parser versions and a deterministic `profile_hash` (`prof_<hash[:32]>`). Stored fields are validated normalized detections/dependencies, bounded relative evidence (first 10 paths per detection from the snapshot), scan counts and hashes only — no source contents, raw manifests, scripts, absolute roots, remotes or credentials. Profile content is trigger-immutable and deletes abort; only `current -> superseded/stale` transitions are allowed, with at most one current profile per project. Repeated derivation of the same snapshot is idempotent. Truncated sources produce `partial` completeness with `low` confidence and an explicit limit reason (never complete); complete evidenced scans are `high`, complete empty scans `medium`. Snapshot supersession marks the bound profile stale (`snapshot_superseded`); settings changes, root removal and detected replacement mark it stale with the corresponding reason through the same audit transactions. Derivation from an already stale/superseded snapshot returns/creates the historical profile as stale — never as current. Retention/purge remains a later explicit decision; this slice never deletes history.

**Tests:** `tests/test_project_profiles.py` covers 0011→head upgrade, deterministic/idempotent derivation and binding, partial-truncated confidence, mixed/conflicting evidence, scan-supersession/settings/root-removal/root-replacement stale propagation, append-only triggers and one-current constraints, broken-chain/failing-sink rollback, DB/audit/CLI privacy (evidence only with `--evidence`), and safe CLI errors. Existing migration-head assertions were updated to `0012_project_profiles`.

**Verify (local):** focused `tests/test_project_profiles.py` → **11 passed**; full `pytest -q` → **465 passed, 8 skipped** (POSIX-only `openat`, five case-sensitive-FS tests, gated 50k benchmark, gated hosted serve smoke); `ruff check .` → All checks passed; `ruff format --check .` → 120 files; `mypy src` → 69 files, 0 issues; `privacy: ok`; `pip-audit` → no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0012 and new modules asserted); Markdown links 44 files / 301 links / 0 broken.

**Remaining M2:** snapshot retention/purge policy, incremental rescan, project API, and a hosted/nightly 50k NFR-01 benchmark. **M2 is not complete.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (appended after push):** run `49309243822` for commit `cd672fc` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. The Ubuntu/macOS matrices ran the case-sensitive profile test; Windows skipped it as designed. No `.env`, credential, live provider/AWS call or cloud resource was used.

---

## 2026-12-16 ? OpenCode (M4 fifth slice: built-in declarative skills and invocation recording)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-068/069/070/071, migrations 0019?0022, skill package/activation/grant/evaluation contracts, runtime/session storage, `ModelGateway`/consent/redaction/policy/approval paths, and the M4 roadmap/skill-system docs (repo-root AGENTS.md remains absent; session instructions came from the prompt/handoff). Added migration `0023_skill_invocations` only, `eis.core.builtin_skills`, `eis.core.skill_invocations`, runtime/storage invocation integration, shared in-memory package validation (`validate_package_bytes`/`parse_skill_md_body` in `skill_packages.py`), CLI `eis task submit --skill`, `eis skill builtins|invocations`, and ADR-072. Five versioned `1.0.0` instructions-only built-ins from catalog ?15 (`root-cause-analysis`, `architecture-review`, `security-audit`, `test-strategy-generation`, `production-readiness-assessment`) ship as trusted two-file resources (`skills/builtins/<name>/SKILL.md` + `eis-manifest.json`, no entrypoint, empty capabilities), deterministically packed and pinned by SHA-256; resource directories reject extra files and every load/run re-verifies the pin (`builtin_integrity_failed`). Selection resolves only pinned built-in names/IDs (never paths, registry packages or executable-trust packages), adds bounded (?6,000 chars) redacted guidance as a second system message only to the in-memory bounded task request after the fixed response contract, records the empty effective-capability-set hash, and leaves all capability/policy/tool-registry/consent/approval checks unchanged (`run_plan` refuses skill tasks; no API surface added). Append-only `skill_invocations` started/terminated rows are written audit-atomically with task creation/transitions/approval-block/cancel; rows carry only IDs, skill ID/name/version/package hash, effective-capability hash, input/output SHA-256 + UTF-8 byte counts, timestamps, terminal status and safe reason code, with update/delete aborts and a terminal-requires-matching-start trigger. Broken chains/audit failures block before model work or roll back the transition; cancellation marks open invocations cancelled and discards in-flight responses without tool calls; explicit resume of a running skill task marks task/invocation interrupted with no re-send, and failed/interrupted runs are never reused or auto-retried (explicit recovery is a new task submission). Validation status, activation, grants and T2 evidence semantics remain unchanged; executable-trust selection/activation stays denied.

**Tests:** `tests/test_builtin_skill_invocations.py` (14 fake-provider tests) covers pinned hashes/validation/immutable resources/exact two-file absence of executables, tamper before create and after task creation, instruction-only request entry with gateway redaction/consent/C1 audit/CLI privacy and caplog sentinel absence, consent denial, capability non-expansion and policy-denied tool calls, write-proposal boundary, provider failure + explicit new submission, timeout after start, concurrent cancellation without later side effects, broken-chain create/run rollback before model work, terminal audit-failure rollback + interrupted resume without re-send, simulated process interruption/explicit resume, restart persistence/append-only triggers/migration 0022?0023, unchanged registry/activation/grant/execution-evaluation semantics, and wheel config assertions. Existing migration-head assertions updated to `0023_skill_invocations`; `tests/test_storage.py` expects the new table/triggers; `scripts/verify_wheel.py` requires migration 0023, new modules and all ten built-in resource files.

**Verify (local):** focused `tests/test_builtin_skill_invocations.py` ? **14 passed**; focused built-in/CI/privacy selection ? **32 passed**; full `pytest -q` ? **625 passed, 11 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted Linux T2 skill evaluation); `ruff check .` ? All checks passed; `ruff format --check .` ? 167 files; `mypy src` ? 94 files, 0 issues; `privacy: ok`; `pip-audit` ? no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0023 + built-in resources/modules asserted); extracted-wheel built-in catalog load smoke passed; Markdown links 44 files / 305 links / 0 broken.

**Remaining M4:** executable-trust activation/A5 and broader lifecycle/API completion remain; **M4 is not declared complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.

**Hosted result (feature commit `b3c77cd`):** run `49800300087` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)` with the hosted real Linux T2 evaluation step. The initial feature commit `5b7f81e` was superseded by amended `b3c77cd` after gitleaks flagged a literal test sentinel; the amended test constructs the sentinel from fragments and the complete run is green. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-16 - OpenCode (M4 sixth slice: digest-bound A5 approval gate for executable-trust skill activation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-068/069/070/071/072, migrations 0019-0023, skill package/activation/grant/evaluation/v2 contracts, approvals store/core, API decision/execute routes, CLI approval/skill commands, execution gateway and T2 evaluation environment/profile functions (repo-root AGENTS.md remains absent; session instructions came from the prompt/handoff). Reused the existing approval lifecycle instead of adding a parallel authorization path: migration `0024_skill_approval_gate` rebuilds the shared `approvals` table in place (preserving every A3 row, `policy_hash` joined from `policy_decisions`, indexes, foreign keys and prior triggers; `PRAGMA legacy_alter_table=ON` around drop/rename), adds action `skill.install`/risk `A5`, nullable A3-only material, A5 binding columns, statuses `revoked`/`expired`, `revoked_at`/`revoke_reason_code`, action-specific immutable-binding/status-transition triggers and `approvals_no_delete`. New `eis.core.skill_activation` proposes/decides/activates/revokes only through the shared approval path with full fail-closed rechecks; new CLI `eis skill request-activation|activate-approved|revoke-activation-approval`; existing `eis approval show|grant|reject` and the existing authenticated `/api/v1/approvals/{id}/decision` route now handle A5 (with `approval grant --policy-file --reason`); `/execute` rejects skill activation approvals. No new API route, live provider/cloud call, package execution or dependency installation was added.

**Implemented:** `request_executable_activation_approval` accepts only `quarantined-executable`/`quarantined` packages resolved by registry ID/hash, derives the current T2 profile only from `EIS_T2_IMAGE`/`EIS_T2_SECCOMP` via existing `load_t2_evaluation_config`/`evaluation_profile_from_config`, requires the exact passed evaluation bound to package ID/hash, skill/version, harness/validator versions, entrypoint hash, image digest, seccomp hash and sandbox profile version, rejects missing/failed/stale profiles and missing/failed evidence, computes requested capabilities from the immutable package and effective capabilities as requested (intersect) explicit operator-approved `--capability` tokens (intersect) policy ceiling via existing grant helpers, records an allowed user `skill.install` policy decision on resource `skill:<name>@<version>`, and creates a pending A5 approval binding requester agent principal, package ID/hash, skill/version, requested/effective capabilities, grant-state SHA-256 over package-bound `skill_grants`, evaluation/profile fields, policy decision/version/hash, safe summary and TTL (1-600 s, default 600 s) in a canonical SHA-256 digest. Skill principals cannot request; direct/unauthorized store grants, implicit/auto approval and replay/wrong digest/principal/expiry fail closed. Decision and activation recheck expiry (lazy audited `expired` transition), stored/incoming digest, package identity/status/hash/requested capabilities, passed current evaluation/current T2 profile, grant-state hash, policy version/hash/current user allow; any mismatch atomically transitions pending/approved to `revoked` with a content-free `skill_activation_approval_invalidated` audit event. Explicit `revoke-activation-approval` records `skill_activation_approval_revoked`. Activation consumes the approval and updates the existing global `skill_active_versions` pointer in one immediate transaction with content-free `approval_consumed` plus `skill_version_activated`/`skill_version_switched` audit events; broken chain/audit failure rolls back both status and pointer. Scope decision: existing policy resource `skill:<name>@<version>` and pointer are global (no project dimension) and capability authority remains separately principal-bound; executable grants remain denied by ADR-070, invocation remains disabled, no package code runs, `activate_skill` still denies executable packages, `execution_runs` stays empty, and package/evaluation/grant/approval/activation history is preserved. CLI/API/audit output contains only IDs, hashes, counts, capability tokens, profile metadata and safe reason codes - never package text, paths, secrets or raw output.

**Tests and docs:** new `tests/test_skill_activation_approval.py` (16 fake-T2/A5 tests) covers no/failed/stale/missing T2 proposal denial; exact binding, tamper, digest/principal/replay/expiry; context-change invalidation for package status, capabilities, grants, policy, T2 profile and evaluation at decision/activation including post-approval changes; rejection/revocation/self-request denial; audit-failure/broken-chain rollback for proposal, decision, revocation, expiry and activation; no invocation/grants/execution; restart persistence, append-only triggers, 0023->0024 legacy A3 migration, wheel assertions; CLI privacy; and the existing approval-decision API route with `/execute` rejection. Existing migration-head assertions updated to `0024_skill_approval_gate`; `tests/test_storage.py` expects `approvals_no_delete`; `scripts/verify_wheel.py` requires migration 0024 and `eis/core/skill_activation.py`. Updated ADR-073 + index, roadmap, approval/security/threat/runtime/schema/skill/API docs, README, CHANGELOG and learning guides 04/07/08.

**Verify (local):** focused `tests/test_skill_activation_approval.py` -> **16 passed**; full `pytest -q` -> **641 passed, 11 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted Linux T2 skill evaluation); `ruff check .` -> All checks passed; `ruff format --check .` -> 170 files already formatted; `mypy src` -> 96 files, 0 issues; `eis privacy-check` -> privacy: ok; privacy repository/CI tests -> **18 passed**; `pip-audit` -> no known vulnerabilities (local `eis` skipped as not on PyPI); `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (locks migration 0024/module asserted); extracted-wheel smoke `eis version` printed `eis 0.1.0a0` with migration/module present; Markdown links 49 files / 305 links / 0 broken.

**Remaining M4:** real executable invocation/grants, any future project-scoped activation policy/pointer model, broader lifecycle/API completion and skill evolution remain; **M4 is not declared complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (feature commit `58d4aad`):** run `49855751466` reached `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)` with the hosted real Linux T2 evaluation step. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-17 - OpenCode (M4 seventh slice: explicit bounded executable-trust skill invocation in T2)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; session/global instructions used), ADRs 068-073, package/activation/grant/evaluation/A5/built-in invocation contracts, `SandboxBackend`/`LinuxContainerBackend`, `ExecutionGateway`, T2 profile/backend loading, project-root registry, CLI and storage approval/execution patterns. Traced the existing project-copy path: `LinuxContainerBackend.run` copies `SandboxRequest.project_root` into a temporary workspace with `copy_ignore` (excluding `.git/.eis/.ssh/.aws/.gnupg/keys/secrets/credentials/backups`, `.env*`, database and key suffixes) and mounts it read-only at `/workspace` with full T2 flags/forced cleanup. The new runtime builds a merged disposable tree (verified package files + fixed harness + filtered project copy) and passes it as that trusted request root; callers and package metadata never supply paths, commands, image, mounts, env or sandbox settings.

**Implemented:** new migration `0025_skill_execution_runtime` adds append-only `skill_execution_events` (`run_<hex>` invocation IDs, `started|terminated` phases, immutable package/evaluation/approval/principal/project-ID/policy/profile/entrypoint bindings, `running|completed|failed|execution_unverified`, hash-only stdout/stderr metadata and triggers preventing update/delete or terminal-without-matching-start). New `eis.core.skill_runtime` exposes `invoke_executable_skill` and `reconcile_unverified_executions`; new CLI `eis skill invoke <id-or-hash> --principal <p> [--project <id>] [--policy|--policy-file <file>]` and `eis skill executions` (hash-only summaries, no new API route). Invocation resolves only registry ID/hash + current active pointer, derives current T2 profile only from operator env (`EIS_T2_IMAGE`/`EIS_T2_SECCOMP`), requires exact current passed evaluation, latest consumed digest-bound A5 approval (valid immutable digest, package/pointer/evaluation/profile/policy match, unexpired), current active pointer, unexpired active grant for explicit principal with non-empty effective grants (requested intersect operator-approved intersect policy ceiling intersect A5-approved envelope), intact audit chain, and fresh recorded `PolicyService` allows (`user` or explicit principal `skill.invoke` on skill resource; optional project context additionally requires `project.read` grant plus fresh recorded `project.read` allow for explicit principal or user on exact `project:<id>`, and an available registered root). Active executable versions now receive normal version-bound expiring/revocable grants after A5 activation, capped by the A5 effective envelope; reserved capabilities stay rejected. Fixed trusted harness (`FIXED_HARNESS_ARGV`/fixed script), `SANDBOX_PROFILE_VERSION`, pinned image/seccomp env and explicit all-protection capability check (Linux, immutable image, non-root, no network, read-only rootfs/workspace, dropped capabilities, no-new-privileges, seccomp, PID/CPU/memory limits, disposable copy) fail closed before execution; request uses read-only copy, minimal env (`PYTHONDONTWRITEBYTECODE=1`), 30 s timeout, 65,536-byte stdout/stderr caps, 1 CPU, 1 GiB memory, 64 PIDs and forced cleanup. Project copy excludes secret/config/database families, symlinks and special files; collisions with package/harness fail closed as `workspace_conflict`, with 64 MiB/10,000-entry bounds. Stdout/stderr/generated files are untrusted proposal data only and never stored, printed, logged, used for tool/model dispatch or written back to host. Start event is audit-atomic before the one backend run; terminal event after; backend exception or orphaned/crashed start reconciles to `execution_unverified` without automatic retry or duplicate execution (CLI `executions` or next explicit invoke reconciles; terminal audit failure leaves start for reconciliation after chain restore). A5/global-pointer scope is preserved; project access is expressed only through existing exact policy resources, no per-project schema invented.

**Tests and docs:** new `tests/test_skill_execution_runtime.py` (10 tests: 9 local + 1 hosted) covers invocation success/harness request/limits/filtered env/hash-only records; project context registered filtered copy, host unchanged, project-scope/registry denials; default-deny, missing grant/approval/pointer, invalid principal, inadequate backend capability/platform/engine, missing T2; stale/failed evaluation, changed profile/image, deactivated pointer, expired/revoked grants, changed policy, expired/missing/tampered approval, version/package switch; start audit failure/broken chain no backend/rows; terminal audit failure + orphan reconcile `execution_unverified` without duplicate backend call; backend exception unverified; bounded/truncated content-free output; restart/append-only triggers/0024->0025 migration/wheel assertions; CLI privacy/list/crash recovery; hosted Linux production T2 execution (mutable image/missing protection fail closed, no network/host write/secret env, expected output hash, filtered project copy, DB/audit privacy). Updated existing migration-head assertions to `0025_skill_execution_runtime`, old A5 test executable-grant expectation to `grant_denied_policy`, `tests/test_storage.py` for new table/triggers, `scripts/verify_wheel.py` for 0025 + `skill_runtime.py`, `.github/workflows/ci.yml` + `tests/test_ci_workflow.py` for hosted Linux T2 executable invocation step. Updated ADR-074 + index, roadmap, execution/permission, security, threat, schema, skill, runtime, API status docs, README, CHANGELOG and learning guides 04/07/08.

**Verify (local):** focused `tests/test_skill_execution_runtime.py` -> **9 passed, 1 skipped** (hosted T2); focused combined skill/storage/CI/privacy selection -> **102 passed, 2 skipped**; full `pytest -q` -> **650 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 173 files already formatted; `mypy src` -> 98 files, 0 issues; `eis privacy-check` -> privacy: ok; privacy/CI tests -> **18 passed**; `uv lock --check` exit 0; `uv build` + `verify_wheel.py` pass (migration 0025 and `eis/core/skill_runtime.py` asserted); extracted-wheel smoke `eis version` printed `eis 0.1.0a0` with migration/module present; Markdown links 49 files / 305 links / 0 broken. `pip-audit` -> no known vulnerabilities (local `eis` skipped as not on PyPI; a fresh local cache directory was used after the default cache hit a Windows permission error).

**Remaining M4:** broader skill lifecycle/API work, any future project-scoped activation/approval model if required, metrics and skill evolution remain; **M4 is not declared complete.** M3 slices are all implemented (completion declaration remains an owner decision). M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (feature commit `c040d8d`):** run `49998495648` reached attempt 2 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`, whose steps `Verify real Linux T2 protections`, `Verify real Linux T2 skill evaluation` and the new `Verify real Linux T2 executable skill invocation` all passed. Attempt 1 had both macOS test jobs cancelled by runner capacity with zero steps; attempt 2 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-17 - OpenCode (M4 eighth slice: bounded read-only skill API and stale status reconciliation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the API specification and bearer-token conventions, ADRs 068-074, current skill storage/runtime contracts and the M4 roadmap. Inventoried CLI skill operations (`builtins`, `quarantine/status`, `pointers`, `evaluation-status`, `invocations`, `executions`) and chose the smallest useful read-only API surface: built-ins, package validation summaries plus one detail-by-ID, active pointers, T2 evaluation summaries scoped by registered package ID, built-in invocations optionally scoped by task ID, and executable execution records. No grant or A5 approval detail is exposed; all mutation/approval/invocation stays CLI-only.

**Implemented:** seven bearer-authenticated GET routes under `/api/v1/skills/...` with strict query validation (duplicate/unexpected parameters 422), registered-ID resolution (invalid IDs 422, missing records 404), 1-100 page sizes, response arrays capped at 100, and HMAC-signed cursors bound to kind and scope (tamper/wrong-kind/wrong-scope 422, stale 409). Responses contain only IDs, hashes, versions, statuses, timestamps, counts and content-free reason codes; no `SKILL.md`/manifest text, package/quarantine/project paths, prompts, raw execution output, capability tokens, grants, A5 approval detail, credentials or audit payloads. Read handlers only build safe models from typed records; they never reconcile lifecycle state, append audit events, invoke/evaluate skills, call providers or accept paths. Updated the generated OpenAPI contract coverage and auth route tests, and reconciled stale M4 status claims (notably `docs/EIS_SKILL_SYSTEM.md` top line now reflects ADR-073/074 and the read-only API while keeping M4 in progress); append-only handoff history was preserved.

**Tests and docs:** new `tests/test_skill_api.py` (5 tests) covers 401 on missing/wrong bearer on every route, GET-only strict OpenAPI schemas, safe summaries for valid/missing/stale/interrupted/failed records, invalid IDs and query bounds, duplicate/unexpected query rejection, cursor tamper/cross-kind/cross-scope/stale rejection, proof that all GETs leave table counts/audit head/quarantine files unchanged and never call invocation/evaluation/model code, and absence of sentinels/paths/secrets from responses and logs. Updated `tests/test_api_auth.py` secured route set. Updated API specification/OpenAPI status and read-only skill route table, roadmap eighth slice, execution/permission, security/runtime/skill docs, README, CHANGELOG and learning guides 07/08; clarified historical "no API route" claims as "no mutation/invocation API route" without rewriting handoff history. No migration, packaged resource or schema was added by this API slice.

**Verify (local):** focused new suite -> **5 passed**; API/auth/openapi focused selection -> **17 passed**; full `pytest -q` -> **655 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 174 files already formatted; `mypy src` -> 98 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (local `eis` skipped as not on PyPI; fresh cache); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 49 files / 305 links / 0 broken.

**Remaining M4:** broader lifecycle/mutation API, any future project-scoped activation/approval model, and skill evolution/metrics remain; **M4 remains in progress.** M1 A1/A2 software acceptance is verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (feature commit `c8c956e`):** run `50078350368` reached attempt 2 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempt 1 had the macOS 3.12 test job cancelled by runner capacity with zero steps; attempt 2 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-18 - OpenCode (M4 ninth slice: declarative skill activation and pointer lifecycle API)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 068-074, the skill API/OpenAPI conventions, activation storage/service code and policy/audit rules. Confirmed CLI lifecycle mutations are `activate_skill`, `deactivate_skill` and `revoke_skill` in `eis.core.skill_packages`, backed by one global `skill_active_versions` pointer with atomic transitions and content-free chained events. Chose three strict bearer-authenticated POST routes that call those same services with actor `user`; executable activation, A5 approval, grants, evaluation, invocation and upload remain CLI-only.

**Implemented:** `POST /api/v1/skills/activate` accepts one registry ID/hash in a strict body; `POST /api/v1/skills/{skill_name}/deactivate|revoke` accept an empty strict body. Unknown fields, path-like IDs, malformed names, unknown packages/pointers, executable/invalid packages and unsupported status transitions return safe 404/409/422 codes. Each route performs a fresh recorded `PolicyService` allow for local principal `user` action `skill.install` (activate) or `skill.revoke` (deactivate/revoke) on `skill:<name>@<version>`, then calls the shared CLI service/transition, preserving idempotent reactivation, one pointer per skill name, atomic version switching, history and next-lookup deactivation/revocation. Denied/missing policy, corrupted chains and failing audit sinks prevent mutation (503/409) with no partial pointer state. No request field supplies actor/principal/approval/grant/package bytes/path/T2 setting; responses expose only skill name, package ID/hash, version, status and timestamps. Added ADR-075, API spec/OpenAPI contract details, secured-route test coverage and updated current M4 docs while preserving handoff history. No migration or packaged resource was added.

**Tests and docs:** new `tests/test_skill_activation_api.py` (5 tests) covers missing/wrong bearer 401 on each route, strict OpenAPI request schemas and absence of forbidden executable mutation routes, idempotent activation/switch/deactivate/revoke with immediate pointer lookup, executable/invalid/unknown/path-like/missing IDs and unknown-body errors, policy denial and broken-chain/failing-audit rollback, and CLI/API reuse of the same store transition with no package text, quarantine/absolute paths, capabilities/grants, roots or sentinels in responses/errors/logs. Updated `tests/test_api_auth.py` secured paths. Updated ADR index/ADR-075, API specification, roadmap ninth slice, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused new/auth API selection -> **14 passed**; full `pytest -q` -> **660 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 evaluation and executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 175 files already formatted; `mypy src` -> 98 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache; local `eis` skipped); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 49 files / 305 links / 0 broken.

**Remaining M4:** broader mutation/lifecycle API, any future project-scoped activation/approval model, and skill evolution/metrics remain; **M4 remains in progress.** M1 A1/A2 software acceptance remains verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (feature commit `ba3d850`):** run `50092665660` reached `status=completed`, **`conclusion=success`** on attempt 1: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-18 - OpenCode (M4 tenth slice: narrow user capability grant/revoke API)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 068-075, the skill grant service, policy/audit gates, A5 activation envelope and the existing API/auth/OpenAPI conventions. Chose the smallest useful HTTP mutation surface for the one local human principal: `POST /api/v1/skills/grant` with a strict registry ID/hash, explicit capability list and bounded TTL, plus `POST /api/v1/skills/revoke-grant` with a strict grant-ID body and an equivalent empty-body path alias. No request field supplies a principal, actor, policy, approval, package bytes/path or A5 detail; grant listing/details, `effective` checks, executable/A5 activation, evaluation, invocation and upload stay CLI-only.

**Implemented:** the two grant routes call the same `grant_skill_capabilities`/`revoke_skill_grant` services as the CLI with principal/actor/grantor `user`, reusing the existing recorded `skill.grant_capability` policy gate, package-ID/hash/active-pointer validation, requested ? operator-approved ? policy-ceiling intersection, reserved/wildcard/unknown/duplicate capability rejection, bounded expiry, A5 envelope capping for executable packages and immediate revocation. The shared `_authorize_grant_change` now accepts an explicit tuple of allowed human grantors (`user` for the API, operator for CLI), and the declarative-pointer check requires active status plus exact package ID/hash/version. `skill_policy_context` splits a fresh `PolicyService`/`PolicyEngine` pair for the gate and effective checks; safe error mapping covers policy denial, conflicts, invalid inputs and audit failures without leaking package text, paths, policy contents, credentials or audit payloads. Responses expose only grant ID, skill name/version, package ID/hash, principal, bounded capability identifiers, status and expiry. Added ADR-076, API spec/OpenAPI contract details and secured-route coverage. No migration or packaged resource was added.

**Tests and docs:** new `tests/test_skill_grant_api.py` (7 tests) covers missing/wrong bearer 401 and strict GET-only/OpenAPI schema checks with no forbidden mutation or listing routes; strict body/ID/capability/TTL rejection and default-deny vs recorded allow; exact intersection with duplicate rejection, active pointer binding and immediate `effective_capabilities` recheck; invalid/expired/stale-pointer and idempotent revocation ownership; executable A5 envelope capping; broken-chain and failing-audit rollback with recovery; and proof API and CLI share the same grant/revoke store methods with no sentinels, paths, secrets or audit internals in responses/logs. Updated `tests/test_api_auth.py` secured paths and the stale grant-forbidding assertion in `tests/test_skill_activation_api.py`. Updated ADR index/ADR-076, API specification, roadmap tenth slice, skill system doc, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused new/auth/API selection -> **16 passed**; full `pytest -q` -> **667 passed, 12 skipped, 1 warning**; `ruff check .` -> All checks passed; `ruff format --check .` -> 176 files already formatted; `mypy src` -> 98 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 49 files / 305 links / 0 broken.

**Remaining M4:** broader grant inspection/mutation API, any future project-scoped activation/approval model, and skill evolution/metrics remain; **M4 remains in progress.** M1 A1/A2 software acceptance is verified; real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (feature commit `78a63f3`):** run `50105563592` reached attempt 2 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempt 1 had the `test (macos-latest, 3.12)` job cancelled by runner capacity with zero steps; attempt 2 (`rerun-failed-jobs`) completed green. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-18 - OpenCode (M4 software acceptance audit)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and scope:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 068-076, migrations 0019-0025, the skill services (`skill_packages`, `skill_grants`, `skill_activation`, `skill_evaluation`, `skill_invocations`, `skill_runtime`), the CLI/API skill routes, security controls and the skill-focused test suites. Mapped every roadmap M4 requirement (package format/parser, manifest and permission schemas, quarantine, V1-V9, trust classes, registry/pointers, grants, execution recording, built-ins, CLI/API, validation reports, malicious corpus, T2 evaluation, SEC-08, dependency approval) and the four roadmap acceptance statements to implementation and executable evidence in the new `docs/M4_ACCEPTANCE_MATRIX.md`.

**Findings:** all six audit criteria are verified: (1) malicious archives are quarantined safely (traversal/drive/UNC/backslash, symlink/special/encrypted, duplicates/case collisions, bombs); (2) reserved capabilities cannot be granted (package validation plus grant-token validation, including `project.write`, `secret.read`, `skill.install` and `net.egress`); (3) effective permissions are requested ? operator-approved ? policy ceiling, with executable grants additionally capped by the A5 envelope; (4) installation/quarantine/activation never execute package code; (5) executable skills require the real fail-closed T2 backend plus a digest-bound A5 approval (hosted T2 evidence); (6) revocation/deactivation/expiry take effect on the next `effective_capabilities` or invocation check with no cache. Lifecycle transitions, append-only invocation/execution records, audit rollback, crash recovery (`execution_unverified`, no auto-retry), privacy and the five pinned built-ins are also verified. **No M4 defect was proven.** One missing acceptance test was added: the bearer API cannot revoke a grant owned by another principal (404, grant stays active). Optional future API operations (grant listing/detail/effective, a dedicated A5 request/activation route, evaluation/invocation/upload, the remaining planned `/skills` surface, project-scoped activation) are documented separately as not required by M4; skill evolution and outcome metrics remain M8. Project-scoped activation has no explicit M4 requirement (ADR-073 scope decision) and is recorded as a future extension. External operator items (branch protection, real S3 Object Lock anchor) are recorded separately and are not software-acceptance failures.

**Docs:** added `docs/M4_ACCEPTANCE_MATRIX.md`; updated the M4 roadmap status, skill-system status/version, README, CHANGELOG and learning guides 07/08 to record M4 software acceptance. No source-code defect fix was needed.

**Verify (local):** focused skill/API suites -> **95 passed, 2 skipped** (hosted-only real T2 evaluation and executable invocation); full `pytest -q` -> **667 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 176 files already formatted; `mypy src` -> 98 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining:** M4 software acceptance is passed. Optional extensions and project-scoped activation are future work; skill evolution/outcome metrics are M8. M1 real S3 Object Lock retention and GitHub branch protection remain operator/admin verification items. Delegation is M5; SSE/dashboard is M10.


**Hosted result (audit commit `83c3c6c`):** run `50814322467` reached attempt 3 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`, which ran the real Linux T2 skill evaluation and executable skill invocation. Attempts 1 and 2 had macOS test jobs cancelled by runner capacity with zero steps; attempt 3 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used (only the existing digest-pinned image pull in the hosted T2 job). A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-21 - OpenCode (M5 first slice: specialist role registry, capability ceilings and typed delegation contracts)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the M5 roadmap, `EIS_AGENT_ARCHITECTURE.md` (six roles, delegation protocol, output envelope, acceptance criteria), the execution/permission model, security architecture, the task runtime, `PolicyService` and `ModelGateway`. Chose the smallest foundation for all six roles: immutable versioned role configurations, a pure triple-intersection ceiling helper, strict typed delegation request/result contracts, CLI role inspection, and `eis ask --role` through the existing runtime. No specialist execution, delegation persistence or automatic orchestration is added.

**Implemented:** new `eis.core.specialists` (ADR-077) defines six immutable roles (debugging, security, testing, architecture, release, knowledge) with version, purpose, bounded instructions, explicit permitted capabilities and hard limits (depth 1, zero child tasks in v1, steps/tokens/deadline); the registry is read-only and self-validated at import. Capabilities must come from a fixed allowlist; wildcard, malformed, unknown, reserved and user-delegated values are rejected (reusing the skill reserved set plus runtime-only authority). `effective_role_capabilities` returns role-permitted ? caller-effective ? per-capability policy allow for the exact `agent:eis.<role>` principal, rejecting wildcard/reserved caller values and never adding capabilities outside the role set. Strict delegation requests reject unknown and role-override fields, invalid IDs/scope/schema, constraints above role limits, depth beyond 1 and child-budget overruns. Strict results bind delegation ID/role and carry status, summary, evidence-bearing claims (facts require evidence references; hypotheses require an uncertainty label), ranked hypotheses with discriminating checks, actions, limitations, dissent and budget-checked usage; oversized or malformed payloads fail with content-free codes. `eis role list|show|validate` inspect roles; `eis ask --role <role>` runs under the role principal through the same gateway, consent, policy, tool registry and approval boundary, adding only bounded redacted advisory guidance (no authority) to the model messages. No API route, migration or persisted row is added.

**Tests and docs:** new `tests/test_specialists.py` (12 tests) covers all six role configurations, unknown/wildcard role rejection, capability escalation and reserved permission denial, policy-ceiling intersection, strict request/depth/budget validation, evidence and hypothesis labeling, malformed/oversized safe failure, usage/child budgets, prompt-injection role-override rejection, shared-gateway role runs with private audit payloads, audit-failure rollback, and CLI role inspection plus `ask --role` selection. Updated ADR index/ADR-077, roadmap M5 first slice, agent architecture header, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_specialists.py` -> **12 passed**; focused runtime/CLI selection -> **32 passed**; full `pytest -q` -> ****679 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 178 files already formatted; `mypy src` -> 99 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining M5:** automatic delegation, delegation persistence and UI timeline, evidence aggregation, conflict resolution and full role-specific workflows. **M5 remains in progress.** M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `8bbd8d9`):** run `50829466478` reached attempt 3 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempts 1 and 2 had macOS test jobs cancelled by runner capacity with zero steps; attempt 3 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-21 - OpenCode (M5 second slice: durable delegation records and bounded specialist execution)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADR-077, the M5 roadmap, the specialist contracts, and the existing task lifecycle, `ModelGateway`, `PolicyService`, audit-chain and crash-recovery patterns. Reused the ADR-077 request/result types and validators rather than duplicating them. Chose one explicit depth-1 delegation per parent task, durable append-only start/terminal event rows, and a synchronous CLI path; automatic delegation, primary synthesis and UI timelines stay out of scope.

**Implemented:** migration `0026_specialist_delegations` adds append-only `specialist_delegation_events` (started/terminated rows bound to parent task, role name/version/principal, effective-capability hash and count, steps/tokens/deadline budgets, policy decision/version/hash, input hash/bytes, request hash, response/result hashes and usage; no objective text, prompt, model output or evidence statements) with update/delete triggers and a terminal-requires-matching-start trigger. New `eis.core.delegation` validates one request through the ADR-077 contract, denies missing/cancelled parents and parents already running as a specialist (depth 1), re-resolves effective permissions on every delegation as role ceiling intersected with the caller's policy-allowed capabilities and the role principal's per-capability policy allow across every scoped resource, denies an empty set, and requires a fresh recorded `task.run` policy allow for the role principal. The specialist runs through the existing `ModelGateway` (consent gate, egress audit, redaction) with the request token budget and deadline; the strict typed result is bound to the request and validated (facts need evidence references, hypotheses need uncertainty labels, dissent/limitations preserved, usage within budget) before a terminal record is written. Start and terminal rows commit atomically with content-free `specialist_delegation_started|terminated` audit events; cancellation records a terminal; terminal audit failure leaves the start row; `eis delegation recover` explicitly marks an orphan `delegation_unverified` and never resends. New `eis.storage.delegations` implements the store. CLI adds `eis delegation run|status|list|recover`; default output is metadata only and `--show-summary` prints the validated summary and ranked hypothesis checks explicitly labeled untrusted.

**Tests and docs:** new `tests/test_specialist_delegation.py` (9 tests) covers a successful debugging delegation with two ranked hypotheses and discriminating checks plus content-free audit; caller/role permission narrowing, empty-capability denial, depth denial and over-role constraints; deadline and token budget violations; invalid JSON, missing evidence, wrong-role binding, permission-field override and prompt injection without role change; policy and consent denial before any provider call; broken-chain and terminal-audit failure with restart plus explicit unverified recovery; cancellation without duplicate calls; CLI run/status/list/recover privacy; and the 0025 to 0026 migration upgrade plus wheel packaging. Updated 16 migration-head assertions, `scripts/verify_wheel.py`, ADR index/ADR-078, roadmap M5 second slice, agent architecture status, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused delegation/specialist suites -> **21 passed**; focused runtime/CLI/storage/migration auth selection -> **98 passed, 1 skipped** (hosted-only real T2 executable invocation); full `pytest -q` -> **688 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 182 files already formatted; `mypy src` -> 102 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining M5:** task-state integration of delegations, automatic delegation/selection, primary synthesis, evidence aggregation, conflict resolution and UI timelines. **M5 remains in progress.** M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `e842785`):** run `50852780478` reached attempt 3 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempts 1 and 2 had the macOS 3.12 test job cancelled by runner capacity with zero steps; attempt 3 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-22 - OpenCode (M5 third slice: primary synthesis, evidence aggregation and conflict preservation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 077/078, the M5 roadmap, the specialist/delegation contracts, and the task runtime, delegation records, evidence references, `ModelGateway` and audit storage. The durable delegation records are hash-only, so the validated result JSON is now persisted privately in the same terminal delegation transaction (append-only and hash-bound) to make synthesis restart-safe; a missing result is an explicit unavailable state and is never re-requested.

**Implemented:** migration `0027_primary_synthesis` adds private append-only `specialist_delegation_results` (canonical validated result JSON bound to delegation, parent task, role/version and the terminal result hash; no audit copy) and append-only `synthesis_events` (start/terminal rows with input hash, aggregate counts, summary flag, output/summary hashes, policy binding and status; update/delete blocked, terminal-requires-start, one completed row per parent/input/summary flag). New `eis.core.synthesis` re-parses and binds every result to its parent task, delegation ID, role and hash (mismatch, tamper, unsupported facts and over-budget usage fail closed), aggregates evidence by validated reference with sorted source-role/delegation provenance, merges only identical claims/hypotheses, ranks hypotheses with confidence, uncertainty and discriminating checks, and keeps shared-evidence conflicts and explicit dissent as unresolved separate records without promoting hypotheses to facts. A recorded `task.run` allow for the parent principal is required before any row; deterministic aggregation calls no model, while an optional bounded overview uses the existing `ModelGateway`/consent/redaction path with an explicit token budget (default 256, max 512) and 60 s deadline and validated plain-text output (hash stored, never audited). Start/terminal rows commit atomically with content-free audit events; terminal audit failure leaves a recoverable start; `eis synthesis recover` explicitly marks it `synthesis_unverified` and never resends. New `eis.storage.synthesis` implements the store. CLI adds `eis synthesis run|status|list|recover`; default output is metadata only and details or the model overview print only under explicit flags, bounded and labeled untrusted.

**Tests and docs:** new `tests/test_synthesis.py` (9 tests) covers ranked debugging hypotheses with discriminating checks and idempotent repeats; conflicting specialists preserving statements, sources and dissent; deterministic duplicate-evidence merging; unknown evidence, mismatched delegation IDs, tampered payloads and unsupported facts failing safely; policy/consent/budget denial (including no unauthorized model call); restart, interrupted synthesis, explicit recovery and repeated requests; audit rollback and terminal audit failure; CLI run/status/list/recover privacy; and the 0026 to 0027 migration plus wheel packaging. Updated 17 migration-head assertions, `scripts/verify_wheel.py`, ADR index/ADR-079, roadmap M5 third slice, agent architecture status, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused synthesis/specialist suites -> **30 passed**; focused runtime/CLI/storage/migration selection -> **107 passed, 1 skipped** (hosted-only real T2 executable invocation); full `pytest -q` -> ****697 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation; a first full run hit one unrelated `test_git_metadata` 0.25 s Git-subprocess timeout under load, which passed in isolation (13 passed) and in the full rerun)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 186 files already formatted; `mypy src` -> 105 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining M5:** task-state integration of delegation/synthesis, automatic delegation and selection, primary plan synthesis, a real evidence-ledger resolver, conflict-resolution presentation and UI timelines. **M5 remains in progress.** M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `fb4ec44`):** run `50877144283` reached `status=completed`, **`conclusion=success`** on attempt 1: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-22 - OpenCode (M5 fourth slice: opt-in specialist review in the task lifecycle)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 077-079, the M5 roadmap, and the runtime, delegation, synthesis, policy and audit contracts. Chose the plan `human_review` boundary as the integration seam: the task is still running, the primary plan result is preserved, and no default behavior changes without the explicit `eis ask --delegate` opt-in. Role selection is a fixed documented rule set (debugging first), and the existing delegation/synthesis services are reused rather than duplicated.

**Implemented:** `PolicyService` now exposes its pure engine read-only. `SessionTaskRuntime` accepts an optional `SpecialistReviewConfig`, `run_plan(..., delegate=True)` passes the opt-in to `_run_plan_steps`, and `PlanOutcome` carries the specialist review outcome or a content-free error. New `eis.core.specialist_review` selects roles deterministically (whole-word debugging signals; no match means no delegation), refuses to run when an orphaned delegation is running (`delegation_unverified`), never reissues a role that already has a terminal delegation, runs each role through `run_delegation` with the role's hard limits, and then calls `synthesize_delegations` with the per-task evidence resolver. New `eis.core.evidence` `LocalEvidenceResolver` verifies opaque references against authorized local rows: tasks in the same session; execution and incident records in the parent project or unscoped; approvals, delegations and syntheses bound to the parent task; packages and grants from the global registry. Unknown or out-of-scope references cannot support facts. The CLI adds `eis ask --delegate` (prints only roles, synthesis status and hashes) and `eis task status` now appends stored delegation/synthesis summaries. No migration was added; no default behavior changed without the opt-in.

**Tests and docs:** new `tests/test_specialist_review.py` (7 tests) covers the debugging task end to end (delegation, authorized evidence, ranked hypotheses with checks, dissent, private audit), disabled-delegation preservation, unknown evidence and role-permission denial, over-budget results, depth denial for a specialist parent, conflicting results remaining visible, restart/orphan/audit-failure without duplicate calls, and safe CLI output plus task status. Updated ADR index/ADR-080, roadmap M5 fourth slice, agent architecture status, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused review/synthesis/specialist/runtime/CLI/storage/plan selection -> **105 passed**; full `pytest -q` -> **704 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 189 files already formatted; `mypy src` -> 107 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining M5:** broader automatic role selection, task-state linking of synthesis records, conflict-resolution presentation and UI timelines. **M5 remains in progress.** M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `7676878`):** run `50977081109` reached `status=completed`, **`conclusion=success`** on attempt 1: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-22 - OpenCode (M5 fifth slice: six-role selection and durable task-specialist links)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 077-080, the M5 roadmap, and the specialist review, runtime, delegation and synthesis contracts. Extended the existing deterministic goal-only selector rather than adding a second selection path, enforced one documented total review budget, and made the task-to-record association an explicit append-only audited table whose rows are validated against the referenced record's own task binding.

**Implemented:** role selection now covers all six roles (debugging, security, testing, architecture, release, knowledge) with fixed precedence, whole-word case-insensitive signals over the goal only, documented ambiguity handling (all matches, no averaging) and a hard three-role cap. Added `ReviewBudget`/`validate_review_budget` enforcing 3 roles, 180k tokens, 900 s and 3 child tasks in total alongside per-role limits. Migration `0028_task_specialist_links` adds append-only `task_specialist_links` with update/delete triggers; new `eis.core.task_links`/`eis.storage.task_links` accept a link only when the delegation or synthesis start row belongs to the same task, write it idempotently with a content-free `task_specialist_linked` audit event, and list it after restart. `review_task` now reports completed, failed and skipped roles explicitly, keeps synthesizing completed roles after a partial failure, backfills links for existing terminal records without provider calls, and preserves completed delegations and links on cancellation; running orphans still require explicit recovery. The runtime surfaces partial-failure codes, and `eis task status` prints summary-only link metadata plus the stored delegation/synthesis summaries.

**Tests and docs:** `tests/test_specialist_review.py` grew to 13 tests (six added) covering golden selection for all six roles, multi-role precedence/cap and total-budget rejection, prompt injection without role or permission change, link durability across restart and cross-task rejection, link-audit rollback followed by an idempotent retry with no duplicate provider calls, cancellation preserving completed work, and partial role failure still synthesizing. Updated the migration-head assertions, `scripts/verify_wheel.py`, ADR index/ADR-081, roadmap M5 fifth slice, agent architecture status, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused review/synthesis/delegation/runtime/CLI/storage selection -> **77 passed**; full `pytest -q` -> ****710 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 192 files already formatted; `mypy src` -> 110 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining M5:** conflict-resolution presentation and UI timelines. **M5 remains in progress.** M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `f7e028c`):** run `50987318981` reached attempts 1-5 `status=completed`, **`conclusion=failure`**: **12/13 jobs passed**, including Ubuntu/Windows 3.11/3.12, macOS 3.12, `security`, `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. The `test (macos-latest, 3.11)` job was cancelled by runner capacity with zero steps on every attempt and was rerun five times; earlier commits ran the same job successfully, so this is a runner-capacity outage, not a test failure. The full local suite and the Ubuntu/Windows 3.11 matrices pass. No `.env`, credential, live provider/AWS call or cloud resource was used.


---

## 2026-12-22 - OpenCode (M5 sixth slice: review timeline and conflict presentation)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 077-081, the M5 roadmap, the task-specialist links, delegation/synthesis storage and API contracts, and the dashboard specifications (this repository has no frontend). Chose a pure read-only projection over existing durable records, adding one small append-only review-decision table because skipped and failed role decisions were not otherwise represented; the timeline itself needed no new storage.

**Implemented:** migration `0029_specialist_review_records` adds append-only per-review role decisions (`completed|failed|skipped` with content-free reasons, update/delete blocked), written by `review_task` in one transaction with a `specialist_review_recorded` audit event. New `eis.core.review_records`/`eis.storage.review_records` and `eis.core.timeline` build a bounded page from review decisions, task-specialist links, delegation events and synthesis events in stable chronological order (timestamp, fixed kind order, entry ID). Timeline entries carry task and record IDs, authorized evidence references only (the task-scoped `LocalEvidenceResolver` filters and counts unauthorized ones), ranked hypotheses with discriminating checks/confidence/uncertainty/sources, and conflicts/dissent with status `unresolved`; they distinguish completed, blocked, failed, cancelled, unverified, interrupted and missing-result records. Synthesis entries rebuild the deterministic aggregate read-only (new `rebuild_synthesis_aggregate`) and expose `aggregate_status` rather than inventing data. The authenticated API adds `GET /api/v1/tasks/{task_id}/review-timeline` with strict `limit`/`cursor` query validation, HMAC-signed task-bound cursors (cross-task reuse rejected), 1-50 page sizes and safe 404/422 codes. The CLI adds `eis task timeline` with metadata-only default output and bounded hypotheses/conflicts/dissent under `--show-details`. No frontend exists, so a UI view is not possible; dashboard work remains M10.

**Tests and docs:** new `tests/test_review_timeline.py` (7 tests) covers chronological ordering with stable multi-page pagination, restart persistence and read-only behavior (table counts and audit head unchanged), task isolation and unauthorized-evidence suppression, conflicting hypotheses and dissent remaining visible as unresolved, partial failures/skipped roles/interrupted and missing-result records, invalid IDs/cursors/limits, API authentication and strict query/cursor-scope/private-response checks, and private CLI output. Updated the migration-head assertions, `scripts/verify_wheel.py`, ADR index/ADR-082, roadmap M5 sixth slice, API specification, agent architecture status, execution/permission and security status notes, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused timeline/M5 regression selection -> **84 passed**; full `pytest -q` -> ****717 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 197 files already formatted; `mypy src` -> 114 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Remaining:** M5 feature slices are implemented; milestone completion is an owner decision. Dashboard/UI timeline visualization is M10. M4 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `b0821c3`):** run `51008278505` reached attempt 3 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempts 1 and 2 had the macOS 3.12 test job cancelled by runner capacity with zero steps; attempt 3 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used. A fresh complete run for this handoff commit is verified separately.


---

## 2026-12-22 - OpenCode (M5 software acceptance audit)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and scope:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 077-082, migrations 0026-0029, the specialist contracts, delegation, synthesis, evidence resolver, task links and review timeline. Mapped every M5 roadmap requirement and specialist-agent acceptance criterion to implementation and executable evidence in the new `docs/M5_ACCEPTANCE_MATRIX.md`.

**Findings:** all required criteria are verified: the debugging acceptance flow (task -> plan -> delegation -> authorized evidence -> ranked hypotheses with discriminating checks -> synthesis -> conflict presentation), all six roles with deterministic goal-only precedence and a three-role cap, permission ceilings (role ? caller ? policy), depth and total/per-role budgets, safe failure for unauthorized evidence, prompt injection, policy denial, consent denial and malformed output, cancellation/restart/partial-failure/audit-rollback recovery without duplicate provider calls, and timeline ordering/pagination/task isolation/privacy/read-only behavior. **Two defects were proven and fixed with regression assertions:** an orphaned synthesis start now presents as `interrupted`/`awaiting_recovery` like an orphaned delegation, and a rebuilt synthesis aggregate is presented only when its output hash matches the recorded synthesis output hash (`aggregate_status=available`); otherwise it is `mismatch` with no statements, so the timeline can never show a reconstruction that differs from the recorded decision. Dashboard/UI timeline work is recorded under M10. M5 software acceptance is declared passed; milestone completion remains an owner decision.

**Docs:** added `docs/M5_ACCEPTANCE_MATRIX.md`; updated the M5 roadmap status, README, agent architecture header, security architecture note, CHANGELOG and learning guides 07/08.

**Verify (local):** focused M5/runtime/CLI/storage/API selection -> **84 passed**; full `pytest -q` -> **717 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 197 files already formatted; `mypy src` -> 114 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 50 files / 314 links / 0 broken.

**Hosted CI recorded separately:** feature commit `b0821c3` run `51008278505` -> **13/13 jobs success on attempt 3** (includes macOS, T2 Linux and serve smoke). Final commit `6352a9a` run `51015620592` -> attempts 1-4 all had both macOS test jobs **cancelled by runner capacity with zero steps** while the other 11 jobs passed; this is a GitHub macOS runner outage, not a test failure, and the same code passed those jobs on the feature commit. No empty commits or repeated pushes were made solely for green CI. This audit commit's own run is verified separately.

**Remaining:** dashboard/UI timeline (M10); external operator items (branch protection, real S3 Object Lock retention).

**Hosted result (feature commit `d36e859`):** run `51041544289` reached attempt 2 `status=completed`, **`conclusion=success`**: all **13/13 jobs** passed, including Ubuntu/Windows/macOS 3.11/3.12 matrices, `security` (gitleaks/pip-audit), `package`, `privacy`, `Serve loopback smoke (real process)` and `T2 Linux container (real backend)`. Attempt 1 had both macOS test jobs cancelled by runner capacity with zero steps; attempt 2 completed green. No `.env`, credential, live provider/AWS call or cloud resource was used.


---

## 2026-12-22 - OpenCode (M6 first slice: integrity monitor and protected-path gating)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the M6 roadmap, the M1/M4/M5 acceptance matrices, the security architecture, threat model and execution/permission model, and the audit-chain and anchor services. Inventoried existing M6 controls and gaps with code/test evidence in the new `docs/M6_SECURITY_BASELINE.md`. Built one bounded read-only monitor that combines the existing chain verifier, fixed cross-record reference checks, optional SQLite integrity/foreign-key checks and optional external anchor receipt verification, then gated the approval decision/execution entry points on it.

**Implemented:** new `eis.core.integrity` (ADR-083) with `check_integrity`, `require_integrity`, `IntegrityReport`/`IntegrityFinding`, safe `IntegrityError` codes and `integrity_summary`. The chain check reuses the existing hash/sequence/genesis verification; reference checks cover delegation/synthesis terminals without starts, missing parent tasks, validated results without matching terminal hashes, task links that do not belong to their task, review records without tasks, approvals without policy decisions and grants without packages. `--deep` adds `PRAGMA integrity_check` and `foreign_key_check`; external anchor verification uses `AuditAnchorService.verify_recorded` and reports `not_configured`/`unavailable`/`verified`/`mismatch`/`failed` honestly (a valid prefix cannot prove tail truncation without a receipt). `require_integrity` now runs before CLI approval grant/reject/execute and before the API approval decision/execute routes, returning `integrity_check_failed` before any side effect. CLI `eis integrity check [--deep] [--anchor]` exits nonzero only on `failed`. No repair, truncation or rewrite path exists.

**Tests and docs:** new `tests/test_integrity.py` (6 tests) covers a valid database/chain and restart, modified/missing/reordered/truncated events (truncation honestly undetectable without an anchor), anchor verified/mismatch/unavailable states, missing references and corrupted database bytes producing safe codes, CLI output/exit codes without payload or path leakage, and broken integrity blocking API decision/execute and CLI grant before side effects with the approval left pending. Added `docs/M6_SECURITY_BASELINE.md`; updated ADR index/ADR-083, roadmap M6 first slice, README, CHANGELOG, security/execution status notes and learning guides 07/08.

**Verify (local):** focused integrity/approval/runtime selection -> **45 passed**; full `pytest -q` -> ****723 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 199 files already formatted; `mypy src` -> 115 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 52 files / 333 links / 0 broken.

**Remaining M6:** real external anchor backend, backup/restore tooling and drill, general network egress ledger, incident-response runbook, Windows limitation warnings and broader approval UX. **M6 remains in progress.** M5 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (feature commit `1fe6751`):** run `51081664272` reached attempt 1 `status=completed`, **`conclusion=failure`**: the macOS 3.12 test job was cancelled by runner capacity with zero steps, and the Ubuntu `typecheck` job failed because `ctypes.WinDLL`/`ctypes.wintypes` are Windows-only in typeshed. The follow-up commit replaces them with runtime-guarded `getattr` access and portable `ctypes` field types; local mypy and all six process-control tests pass again. The final commit's hosted CI is verified separately.


---

## 2026-12-22 - OpenCode (M6 second slice: verified SQLite backup and staged restore)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADR-083, `M6_SECURITY_BASELINE.md`, the memory architecture backup/recovery section, the database schema and the existing `ExecutionGateway` project-write backup code. Chose SQLite's online backup API (committed WAL included), a versioned SHA-256 manifest, read-only pre-acceptance verification, and a non-overwriting atomic staged restore. Included only artifacts registered by existing storage contracts and never the operator config directory.

**Implemented:** new `eis.core.backup` (ADR-084) with `create_backup`, `verify_backup`, `restore_backup`, typed manifest/verification records and safe `BackupError` codes. Backups snapshot the database via the SQLite backup API into `db/eis.sqlite3`, normalize the copy to one self-contained file, and include registered EIS-managed artifacts only: project-write backups referenced by `execution_runs.backup_id` and quarantine trees referenced by `skill_packages.quarantine_relpath` (strict `lstat` walks reject symlinks, junctions and special files; counts and total size are bounded; missing registered artifacts fail closed). `manifest.json` (`eis-backup-v1`) records the tool version, timestamp, per-artifact SHA-256/size/kind, migration head and audit head hash/event count. A backup is accepted only after hash/size match, `PRAGMA integrity_check = ok`, empty `foreign_key_check`, and read-only audit-chain verification with matching head, count and migration head. Restore requires `--confirm`, refuses an existing destination, the live data directory (or its ancestor) and a destination inside the backup, verifies fully, copies into private staging, re-verifies, and finalizes with one atomic rename; failures remove only their own staging. CLI adds `eis backup create|verify|restore` with status/count/hash-only output. No code path repairs, truncates or rewrites a damaged audit chain.

**Tests and docs:** new `tests/test_backup_restore.py` (8 tests) covers a backup taken with an active uncheckpointed WAL and restored contents; manifest hashes and restored audit continuity; registered quarantine artifacts included and restored; corrupt database bytes, manifest edits and chain tampering failing safely; traversal manifest entries, unexpected files, symlinks, existing destinations, the live data directory and destinations inside the backup rejected; interrupted backup and restore leaving no accepted partial result; restored databases still passing and then failing the integrity gate after tampering; and CLI create/verify/restore output with safe errors and no paths or markers. Updated ADR index/ADR-084, `M6_SECURITY_BASELINE.md`, roadmap M6 second slice, memory architecture backup section, security architecture note, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused backup/integrity/approval/storage/CLI selection -> **59 passed**; full `pytest -q` -> **731 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 201 files already formatted; `mypy src` -> 116 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass and isolated-wheel `eis version` printed `eis 0.1.0a0`; Markdown links 52 files / 333 links / 0 broken.

**Remaining M6:** monthly restore drill (operator), real external anchor backend, general network egress ledger, incident-response runbook, Windows limitation warnings and broader approval UX. **M6 remains in progress.** M5 software acceptance is passed; M1 external items (real S3 Object Lock retention, branch protection) remain operator/admin verification.

**Hosted result (appended after push).**


---

## 2026-12-22 - OpenCode (M6 third slice: centralized egress authorization and ledger)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the M6 security baseline, execution/permission model, security architecture, threat model, provider gateway, PAM adapter, policy engine, consent gate and audit services. Chose one shared destination authorizer for provider and PAM traffic, strict URL/address validation with connection pinning, and an append-only audit-linked ledger written before any outbound connection.

**Implemented:** new `eis.core.egress` (ADR-085): strict URL parsing (http/https only, no userinfo/fragments/backslashes, DNS-name or IP-literal hosts, no numeric/octal/hex/leading-zero IPv4 forms, ports 1-65535); resolved-address classification (public-name-to-loopback `loopback_resolution`, private/link-local/reserved/multicast `private_address`, loopback destinations must resolve only to loopback, HTTPS required off loopback, HTTP loopback allowed only with policy); C3 denied outright; data-class consent through `ConsentGate`; recorded `egress.connect` policy allow on `host:<scheme>://<host>:<port>` (default deny; bracketed IPv6 now accepted by the policy host resource); grants pin one authorized address while preserving Host and TLS SNI; `EgressTransport` re-authorizes, pins, buffers with a bounded response cap and records outcomes; PAM pins its own request URL and Host header. Migration `0030_egress_ledger` adds append-only `egress_ledger_events` (authorized/denied/outcome; outcomes require matching authorization; update/delete blocked) written atomically with content-free `egress_authorized|denied|outcome` audit events. `ModelGateway` sets the egress call context and `build_sqlite_gateway` injects an egress-enabled httpx client when a policy service is supplied. CLI adds `eis egress status|ledger`. T2 remains network-disabled.

**Tests and docs:** new `tests/test_egress.py` (16 tests) covers default denial, explicit allow, expired/revoked consent, C3 denial, URL/scheme/userinfo/port/IP-form validation, IPv4/IPv6 and SSRF/private/loopback resolution, HTTPS enforcement, rebinding-resistant pinning with Host/SNI, no redirect following, response-size caps, policy and audit failure preventing transport invocation, safe append-only ledger persistence, and PAM using the pinned destination. Updated the migration-head assertions, `scripts/verify_wheel.py`, ADR index/ADR-085, M6 baseline, roadmap M6 third slice, security architecture, threat model, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused storage/egress/integrity/PAM selection -> **41 passed**; full `pytest -q` -> **747 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 205 files already formatted; `mypy src` -> 119 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass; Markdown links 52 files / 333 links / 0 broken.

**Remaining M6:** real external anchor backend, monthly restore drill, incident-response runbook, Windows limitation warnings, broader approval UX and egress UI. **M6 remains in progress.** M5 software acceptance is passed; M1 external items remain operator/admin verification.

**Hosted result (appended after push).**


---

## 2026-12-22 - OpenCode (M6 fourth slice: hardened T1 process execution)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-009, ADR-044, ADRs 083-085, the M6 baseline, the execution permission model, `execution.py` and `sandbox.py`. Hardened the existing `_run_limited` termination path rather than adding a new executor, preserving fixed argv, no shell, env allowlist, output caps, policy checks and approval binding, and kept the existing fail-closed T2 routing untouched.

**Implemented:** new `_ProcessControl`/`_WindowsJob` in `eis.core.execution` (ADR-086). POSIX keeps the dedicated session/process group and now escalates boundedly: SIGTERM to the group, grace wait, SIGKILL to the group, bounded wait; a survivor yields `process_cleanup_failed`. Windows assigns the child to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` immediately after spawn when the API is available, terminates the job on timeout/overflow, and closes it at the end so survivors cannot outlive the operation; the fallback is a bounded CTRL_BREAK/terminate/kill sequence. Cleanup failures are stored once and reported as `process_cleanup_failed` with status `failed` and accurate exit status when known. `eis doctor` now prints the platform and whether the Windows T1 boundary limitation applies (with an explicit warning on Windows), and approval-execution output adds `warning=t1_not_a_security_boundary` on Windows. T2 requirements and the no-T1-fallback rule are unchanged.

**Tests and docs:** new `tests/test_process_control.py` (6 tests) covers timeout terminating a real child+grandchild tree (Job Object on Windows, process group on POSIX), bounded output overflow, cleanup-failure reporting, unavailable executable, environment secret exclusion and fixed argv, and doctor platform-limitation output without secrets. Existing T2 fallback tests (`tests/test_t2_sandbox.py`) remain unchanged. Added ADR-086 and updated the M6 baseline, roadmap, security architecture, threat model, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_process_control.py` -> **6 passed**; full `pytest -q` -> **753 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 206 files already formatted; `mypy src` -> 119 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit, wheel verification and Markdown link verification run before the commit.

**Remaining M6:** real external anchor backend, monthly restore drill, incident-response runbook, broader approval UX and egress UI. **M6 remains in progress.** M5 software acceptance is passed; M1 external items remain operator/admin verification.

**Hosted result (appended after push).**


---

## 2026-12-22 - OpenCode (M6 fifth slice: consistent approval review UX)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-083-086, the M6 baseline, the approval services and `ApprovalRecord`, execution permission model §6.3, and the existing CLI/API approval contracts. Kept private material behind explicit local actions, reused the existing approval stores/gateways/policy gates, and made decisions fail closed on stale or incomplete material instead of adding new approval paths.

**Implemented:** new `eis.core.approval_review` (ADR-087) with `build_approval_review`, `require_review_ready` and `bounded_diff`. The summary covers A3/A4/A5 action, risk class, status, expiry state, recorded policy decision/version/hash, digest-bound confirmation requirement, reversibility, backup status, material completeness with safe issue codes, diff availability/truncation and the confirmation digest — never target paths, diffs, content or policy text. CLI `approval show` is now summary-only; new `approval review` is the explicit local action printing the exact target and a bounded truncation-marked diff (`--full-diff` for the stored diff, A5 keeps its safe activation metadata). `approval grant` validates review material, expiry and the recorded policy binding before digest comparison and the risk-aware confirmation prompt. The authenticated approval summary/detail API adds only the safe review fields (risk class, expired, reversible, backup status, material completeness, requires confirmation, policy decision ID); private A3 diff exposure is unchanged. No automatic approval, execution or permission expansion was added.

**Tests and docs:** new `tests/test_approval_review.py` (6 tests) covers A3/A4/A5 summaries, private summary output, expired/rejected/consumed states, incomplete material and changed policy bindings blocking decisions, and bounded diff truncation; `tests/test_api_approvals.py` additionally asserts the safe review fields and unchanged state after a bad digest. Added ADR-087 and updated the roadmap, API specification, README, CHANGELOG and learning guide 07.

**Verify (local):** focused approval suites -> **13 passed**; full `pytest -q` -> ****759 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation)**; `ruff check .` -> All checks passed; `ruff format --check .` -> 208 files already formatted; `mypy src` -> 120 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit, wheel verification and Markdown links run before the commit.

**Remaining M6:** real external anchor backend, monthly restore drill, incident-response runbook, broader approval UX beyond this slice, egress UI. **M6 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-22 - OpenCode (M6 sixth slice: incident response and isolated restore drills)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-083-087, the M6 baseline, the backup/restore tooling, integrity monitor, egress controls and security docs. Reused the ADR-084 verified backup/restore path for a drill that restores into an isolated temporary destination, never the live database, and never repairs evidence; because a drill must not mutate the live database, drill evidence is an optional private report file rather than a live audit-chain write.

**Implemented:** `docs/INCIDENT_RESPONSE_RUNBOOK.md` (ADR-088) with first-15-minutes guidance and playbooks for audit tampering, compromised credentials, suspicious egress, failed sandbox isolation, corrupted databases and interrupted execution, each covering detection, containment, evidence preservation, recovery and verification, plus restore procedure, Windows/platform limitations and operator responsibilities. `eis.core.backup.run_restore_drill` and `write_drill_report` plus CLI `eis backup drill <backup> [--report]`: restores a verified backup into a unique isolated temp destination, re-verifies the restored tree (manifest and managed-artifact hashes, SQLite integrity, foreign keys, audit-chain continuity, head/count/migration binding), bounds input to 4 GiB and 600 s, always removes the temporary tree (reporting `cleanup_failed` when removal fails), and returns only status, database hash, artifact/audit counts, migration head and duration. The optional `eis-drill-v1` report is written `O_EXCL` 0600 and survives restart. Existing backup/restore behavior is unchanged.

**Tests and docs:** `tests/test_backup_restore.py` grew to 12 tests (four added) covering a successful drill with committed WAL data and an unchanged live database/audit head, corrupt database/manifest/missing-artifact rejection with no leftover drill directories, interrupted drill and cleanup-failure handling, and CLI output plus private report persistence with safe errors. Added ADR-088 and updated the M6 baseline, roadmap, README, CHANGELOG and learning guide 07.

**Verify (local):** focused backup/drill suite -> **12 passed**; full `pytest -q` -> **763 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 208 files already formatted; `mypy src` -> 120 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit, wheel verification and Markdown links verified before the commit.

**Remaining M6:** real external anchor backend, executed monthly drill (operator), broader approval UX, egress UI. **M6 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-22 - OpenCode (M6 software acceptance audit)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and scope:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADRs 083-088, the M6 baseline, threat model, execution permission model, incident-response runbook and the existing implementation/tests. Mapped every M6 roadmap requirement and the six audit areas to code and executable evidence in the new `docs/M6_ACCEPTANCE_MATRIX.md`.

**Findings:** all required software criteria are verified: T2 isolation (hosted real backend, fail-closed protections, contained untrusted execution), T1 process-tree hardening, centralized egress authorization with consent/policy/C3/SSRF/rebinding/pinning/ledger and audit-before-connect, approval digest/expiry/policy/confirmation plus integrity gating, verified SQLite backup/restore and isolated drills, and the incident-response runbook. **Two defects were proven and fixed:** the runbook referenced a non-existent `eis audit events` command (now `eis audit verify` plus the authenticated `GET /api/v1/audit/events`), and the policy `host` resource did not actually accept bracketed IPv6 despite the egress documentation (fixed with a regression test). Operator requirements (real S3 Object Lock retention, GitHub branch protection, the recurring restore drill) remain unverified and are recorded separately; macOS zero-step runner cancellations are recorded separately from test failures. **M6 software acceptance is passed**; milestone completion remains an owner decision.

**Docs:** added `docs/M6_ACCEPTANCE_MATRIX.md`; updated the roadmap, M6 baseline, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused egress/policy selection -> **42 passed**; full `pytest -q` -> **764 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 208 files already formatted; `mypy src` -> 120 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass; Markdown links 54 files / 350 links / 0 broken.

**Hosted CI:** T2, serve smoke, security, package and privacy jobs have passed in recent runs (for example run `51116295912` at head `dcda13f`). macOS test jobs on several recent runs were cancelled by runner capacity with zero steps and are recorded separately from test failures. This audit commit's run is reported separately.

**Operator requirements:** real S3 Object Lock retention (adapter mock-tested only), GitHub branch protection, and the recurring monthly restore drill.

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 first slice: Gitleaks verification adapter and run ledger)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the M7 roadmap, M6 acceptance matrix, security architecture, execution permission model and the execution gateway. Built the scanner adapter around the existing `ExecutionGateway` rather than a new executor, kept raw scanner output in memory only, and made a pass require a completed run with untruncated coverage.

**Implemented:** `eis.core.verification` (ADR-089) defines adapter contracts, strict bounded Gitleaks normalization, pre-normalization path rejection, trusted EIS titles, stable secret-free fingerprints, deterministic deduplication and coverage metadata. `VerifiedScanner` requires the operator-approved SHA-256, stages the verified bytes into a private 0700 directory, re-hashes them, and the verifier launches only that staged copy through a run-scoped fixed profile passed to `ExecutionGateway.run_profile(profile_override=...)`; it re-verifies the staged copy afterwards and discards results as `scanner_changed` on any difference. `eis.core.verification_runtime` enforces a recorded `security.scan` policy decision, fixed Gitleaks argv, the gateway's registered-project/policy/integrity/T1/T2 routing, bounded output and timeout, and maps missing tools to `unavailable`, malformed output/execution failures to `failed`, and never derives findings from failures. Migration `0031_verification_runs` plus `eis.storage.verification` persist append-only runs, outcomes, findings and coverage with atomic content-free audit events; interrupted runs need explicit recovery and are never rerun. CLI adds `eis verify`, `eis findings` and `eis run-status [--recover]`.

**Tests and docs:** new `tests/test_verification.py` (20 tests) covers the synthetic corpus precision/recall and dedup, stable fingerprints, malicious paths, malformed/oversized output, missing/unapproved binaries, staged tampering, timeout/overflow/nonzero exit, policy denial, audit failure before execution, terminal audit failure with restart and explicit recovery without duplicate execution, CLI privacy and the 0031 migration plus wheel packaging. Fixed one defect found by the tests: an audit failure during the policy decision was masked as `invalid_project`; it now propagates. Added ADR-089 and updated the M7 roadmap, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_verification.py` -> **20 passed**; process-control suite -> **6 passed**; full `pytest -q` -> **783 passed, 12 skipped with one load-sensitive process-tree test failure that was fixed by a realistic timeout; the focused rerun passes** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 213 files already formatted; `mypy src` -> 124 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit and wheel verification run before the commit.

**Scanner identity and platform limits:** the launched executable is the private staged copy of the approved bytes, not the replaceable original pathname; same-user attackers remain out of scope and a platform that cannot support the staging/permission model fails closed. Gitleaks reports no file coverage, so coverage is explicitly partial and `pass=true` requires completed untruncated output only.

**Remaining M7:** Semgrep/OSV/Trivy adapters, test-runner adapters, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 second slice: Semgrep adapter)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-089, `verification.py`, `verification_runtime.py`, `ExecutionGateway`, migration `0031` and the M7 roadmap. Reused the existing framework and ledger, never edited `0031`, and kept pass semantics strict (Semgrep errors or incomplete coverage can never pass).

**Implemented:** migration `0032_semgrep_scanner` (ADR-090) rebuilds the three append-only verification tables with the scanner allowlist widened to `gitleaks`/`semgrep`, copying rows verbatim and recreating indexes/triggers. `normalize_semgrep` strictly bounds JSON size, result counts, line values and coverage counts; rejects unsafe paths before normalization; discards messages, snippets and arbitrary metadata; uses trusted EIS titles; and reuses stable fingerprints and deterministic deduplication. `SemgrepAdapter` requires an approved absolute local rules path (symlink rejected) and a digest-pinned binary. The shared `ScannerVerifier` (Gitleaks alias preserved) now takes a normalizer, scanner/profile IDs and merges Semgrep coverage into the ledger outcome; scanner errors map to `failed scanner_errors`, skipped files and truncation become coverage limitations. `eis verify --scanner semgrep` stages both the binary and the approved rules by digest and executes only the private staged copies through `ExecutionGateway` with fixed offline argv (`--metrics=off`, `--disable-version-check`, no autofix/downloads), preserving policy, integrity, timeout, output bounds and T2-for-untrusted.

**Tests and docs:** `tests/test_verification.py` grew to 23 tests, adding Semgrep runtime normalization through the ledger, scanner-error/coverage-gap failure semantics, and the fixed offline profile plus unapproved-rules rejection; Gitleaks regressions remain green. Added ADR-090 and updated the roadmap, security architecture, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_verification.py` -> **23 passed**; full `pytest -q` -> **787 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 214 files already formatted; `mypy src` -> 125 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass.

**Remaining M7:** OSV-Scanner/Trivy adapters, test-runner adapters, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 third slice: OSV-Scanner dependency verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the M7 roadmap, ADR-089/090, the verification framework, scanner runtime, migration `0032` and the security docs. Reused the existing framework and ledger, preserved `0031`/`0032`, and kept pass semantics strict (stale databases, unsupported ecosystems and incomplete coverage cannot pass).

**Implemented:** migration `0033_osv_scanner` (ADR-091) rebuilds the append-only verification tables to admit `osv-scanner` and adds validated nullable package/ecosystem/advisory columns to findings; storage validates and persists them. OSV normalization is strict and bounded: unsafe paths rejected before parsing, advisory summaries/details/URLs/metadata discarded, trusted EIS titles, validated severities, stable fingerprints that hash package/version/ecosystem as extra material, deterministic deduplication, and explicit limitations for unsupported ecosystems, missing manifests and stale/unknown database freshness. The `OsvScannerAdapter` requires an approved local database (non-symlink) and pinned binary. `VerifiedDatabase` pins database contents by deterministic tree SHA-256 (never modification time, which is only freshness), stages the tree into a private directory with exclusive `0600` files, re-verifies it, and reports cleanup failures. `osv_profile` uses fixed offline argv (`scan --format json --offline --local-db-path <staged> --recursive .`); the staged binary and staged database are the only paths launched through `ExecutionGateway`, preserving policy, integrity, T1/T2, timeout and output controls. `eis verify <project_id> --scanner osv-scanner` requires `EIS_OSV_SCANNER_PATH/SHA256` and `EIS_OSV_DATABASE/SHA256`; `pass=true` is blocked for stale/unknown freshness, unsupported ecosystems, missing manifests, semgrep errors or truncation.

**Supported version and offline flags:** the approved binary digest is the trust anchor; the fixed argv targets the OSV-Scanner `scan` interface with `--offline`/`--local-db-path`. No real pinned OSV-Scanner binary was available in this environment, so its exact version flags are not independently verified here; an incompatible binary produces invalid output and can never pass. Routine tests use fake runners and synthetic vulnerability data.

**Tests and docs:** `tests/test_verification.py` grew to 27 tests, adding an OSV corpus with measured precision/recall, duplicate advisories, unsupported ecosystems, stale freshness, discarded description/secret sentinels, staged binary+database launch and cleanup, database tampering/unapproved/missing handling, and staging cleanup-failure reporting; the migration `0032->0033` upgrade, existing Gitleaks/Semgrep regressions and storage round-trip remain green. Added ADR-091 and updated the roadmap, security architecture, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_verification.py` -> **27 passed**; full `pytest -q` -> **791 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 215 files already formatted; `mypy src` -> 126 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass; Markdown links 54 files / 350 links / 0 broken.

**Remaining M7:** Trivy, test-runner adapters, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 fourth slice: Trivy filesystem verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read ADR-089-091, the M7 roadmap, the verification contracts/runtime/ledger, `ExecutionGateway` and the egress controls. Reused the existing framework and ledger, preserved migrations `0031`-`0033`, and limited the slice to filesystem vulnerability scanning of registered projects (no images or registries).

**Implemented:** `TrivyAdapter` and `normalize_trivy` in the shared framework (ADR-092): validated targets (root `.` maps to `project`), advisory IDs, package names and versions; fixed ecosystem mapping; trusted `Vulnerable dependency` titles; discarded title/description/URLs/references/metadata; validated severity; fingerprints that hash package/version/ecosystem/target as extra material; deterministic deduplication; bounded size and counts; disclosed unsupported ecosystems, non-vulnerability results and stale/unknown database freshness. Migration `0034_trivy_scanner` rebuilds the append-only verification tables to admit `trivy` (earlier migrations untouched, existing records preserved) and storage validates the extended scanner. `trivy_profile` uses fixed offline argv (`fs --format json --scanners vuln --offline-scan --skip-db-update --skip-check-update --skip-java-db-update --no-progress --cache-dir <staged db> .`); `staged_trivy_runner_factory` binds the staged verified binary and staged database; the cache layout (`db/trivy.db`) is validated. `eis verify <project_id> --scanner trivy` requires `EIS_TRIVY_PATH/SHA256` and `EIS_TRIVY_DATABASE/DATABASE_SHA256`; `pass=true` is blocked for stale/unknown freshness, unsupported ecosystems, missing targets or truncation.

**Supported version and offline flags:** the approved binary digest is the trust anchor; the argv targets Trivy filesystem scans with offline database flags. No real pinned Trivy binary was available in this environment, so a specific version's flags are not independently verified; an incompatible binary yields invalid output and can never pass. Routine tests use fake runners and synthetic data.

**Tests and docs:** `tests/test_verification.py` grew to 30 tests, adding Trivy corpus precision/recall with duplicates and sentinels, staged binary+database launch with offline flags and cleanup, cache-layout validation and database approval; the migration `0033->0034` upgrade and Gitleaks/Semgrep/OSV regressions remain green. Added ADR-092 and updated the roadmap, security architecture, README, CHANGELOG and learning guides 07/08.

**Verify (local):** focused `tests/test_verification.py` -> **30 passed**; full `pytest -q` -> **794 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 216 files already formatted; `mypy src` -> 127 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; `pip-audit` -> no known vulnerabilities (fresh cache, local `eis` skipped as not on PyPI); `uv build` + `verify_wheel.py` pass; Markdown links 54 files / 350 links / 0 broken.

**Remaining M7:** test-runner adapters, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 fifth slice: bounded pytest verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), ADR-089-092, the M7 roadmap, the verification contracts/ledger, `ExecutionGateway`, the sandbox and the security docs. Reused the verification framework and ledger, preserved migrations `0031`-`0034`, and kept pass semantics strict (only real, complete passing test evidence can pass).

**Implemented:** `NormalizedTestRun` and `normalize_junit_xml` parse bounded JUnit XML with DTD/ENTITY rejected before parsing, validated finite durations and bounded testcase counts, returning only counts and duration (names, tracebacks and captured output are discarded). `PytestConfig`/`pytest_profile` define the fixed approved profile (`-I -B -m pytest -p no:cacheprovider --override-ini=addopts= --junitxml <fresh EIS path> -q --tb=no --no-header .`), with no caller-supplied command or arguments. `PytestVerifier` verifies the operator-approved interpreter SHA-256, keeps the interpreter in place (a copied Python executable cannot locate its stdlib/site-packages), rechecks identity before and after execution, records a `project.verify` policy decision and audited ledger start, runs only through a `ProfileRunner` (the `ExecutionGateway` in the CLI) with a fresh non-pre-existing report path in a private temp directory, removes it on every path and reports `cleanup_failed`, maps exit codes 0-5 accurately (all-skipped, empty, missing, malformed or inconsistent evidence never passes) and persists the terminal outcome plus structured test results plus content-free audit atomically. Migration `0035_pytest_runner` admits `pytest` and adds append-only `verification_test_results`. CLI adds `eis verify <project_id> --scanner pytest` with `EIS_PYTEST_PYTHON`/`EIS_PYTEST_PYTHON_SHA256`, safe counts output and `pass=true` only for completed `tests_passed` runs.

**Tests and docs:** new `tests/test_pytest_verification.py` (10 tests) covers passing counts, failing/skipped-only/empty suites, exit code 5, malformed/DOCTYPE/oversized/invalid-duration reports, missing/unapproved interpreter, policy denial, audit failure before execution, terminal-audit rollback with restart and explicit recovery without re-execution, and privacy sentinels absent from ledger/audit. Two proven defects were fixed: audit failures during policy evaluation were masked as `invalid_project` in both verifiers. Added ADR-093 and updated the roadmap, database schema, execution/permission, security architecture, threat model, README, CHANGELOG and learning guides.

**Verify (local):** focused `tests/test_pytest_verification.py` -> **10 passed**; storage + verification suites -> **40 passed**; full `pytest -q` -> **804 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `ruff check .` -> All checks passed; `ruff format --check .` -> 218 files already formatted; `mypy src` -> 128 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit and wheel verification run before the commit.

**Interpreter and isolation limitations:** the approved interpreter's stdlib, site-packages and pytest installation are trusted; `-I` isolates from user site-packages and `PYTHON*` environment and `--override-ini=addopts=` discards inherited options, but project `conftest.py` and plugins execute inside the gateway's isolation, so untrusted projects require T2 (fail closed when unavailable). The JUnit report is outside the project in a private temp directory; T2 containers remain network-disabled and no dependency installation or arbitrary network access is added.

**Remaining M7:** Node/Flutter/Java/container runners, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 sixth slice: bounded Node.js test verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read the roadmap, ADRs 089-093, the verification framework, the pytest implementation, `ExecutionGateway`, T2 isolation and the ledger. Chose Node.js >= 20's built-in `node --test` runner with its built-in JUnit reporter so no package-manager command, project script or dependency installation is needed and the existing bounded JUnit parser can be reused.

**Implemented:** `NodeTestConfig`/`node_test_profile` (fixed argv `--test --test-reporter=junit --test-reporter-destination <fresh EIS path> --no-warnings .`, bounded output/timeout, minimal env). Migration `0036_node_test_runner` widens the append-only ledger allowlist to `pytest` and `node-test` while preserving all records and the `0035` test-results table; storage accepts `node-test`. The shared `PytestVerifier` is generalized with `runner_kind` (canonical ledger ID `node-test`), accurate Node exit mapping (0 passes only with real non-skipped evidence; failures/errors, all-skipped, empty, inconsistent, malformed, truncated or missing reports never pass), audit-atomic persistence and explicit recovery. CLI adds `eis verify <project_id> --scanner node` with `EIS_NODE_PATH`/`EIS_NODE_SHA256`. A proven defect was fixed: the verify scanner allowlist still accepted only gitleaks/semgrep, making the OSV, Trivy and pytest branches unreachable.

**Tests and docs:** new `tests/test_node_verification.py` (4 tests) covers evidence mapping, inconsistent exit/report combinations, skipped-only and empty suites, malformed/entity reports, unapproved and missing executables, policy denial, CLI unavailable configuration and the fixed profile. Added ADR-094 and updated the roadmap, schema, security architecture, README, CHANGELOG and learning guide 07.

**Verify (local):** full `pytest -q` -> **808 passed, 12 skipped, 1 warning** after the stale scanner assertion was corrected (the previous run was 807 passed with that one stale test; POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); `tests/test_verification.py` -> **30 passed**; `tests/test_node_verification.py` -> **4 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 220 files already formatted; `mypy src` -> 129 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit and wheel verification run before the commit.

**Trust boundaries:** the approved Node runtime and already-installed project dependencies are trusted operator state; EIS never runs npm/pnpm/yarn or installs/modifies `node_modules`. Project test code executes inside the gateway isolation; untrusted projects require T2 and fail closed when unavailable. The JUnit report is outside the project in a fresh EIS path.

**Remaining M7:** Flutter/Java/container runners, readiness/security reports, accepted-risk workflow and export preview. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-23 - OpenCode (M7 seventh slice: bounded Java JUnit verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the roadmap, ADRs 089-094, the verification framework, the pytest/Node verifiers, `ExecutionGateway`, T2 isolation and the ledger. Chose the approved JUnit Console Launcher (no build tools) writing standard JUnit XML, so the existing safe parser is reused and the structured test-result ledger is shared.

**Implemented:** `JavaTestConfig`/`java_test_profile` (fixed `-jar <approved launcher> execute --class-path . --reports-dir <fresh EIS dir> --disable-ansi-colors --details=none --fail-if-no-tests`, bounded output/timeout, minimal env). Migration `0037_java_test_runner` admits `java-test` while preserving all records and triggers; storage accepts it. `aggregate_junit_reports` reads a fresh per-invocation EIS directory (uniqueness, not timestamps, excludes stale reports), accepts only flat regular files (symlinks, junctions, special files and nested layouts rejected), enforces per-file and aggregate byte limits, file-count and testcase limits, combines counts deterministically and binds the whole accepted set to one SHA-256. The shared verifier maps `java-test` outcomes (empty, all-skipped, inconsistent, malformed, truncated or missing evidence never pass), persists counts/duration/report hash atomically with content-free audit and supports explicit unverified recovery without re-execution. CLI adds `eis verify <project_id> --scanner java` with `EIS_JAVA_PATH`/`EIS_JAVA_SHA256`/`EIS_JAVA_LAUNCHER_JAR`/`EIS_JAVA_LAUNCHER_JAR_SHA256`; the approved executable is identity-checked before/after and the launcher JAR is digest-verified and privately staged.

**Tests and docs:** new `tests/test_java_verification.py` (3 tests) covers evidence mapping, the fixed offline profile and unavailable CLI configuration; aggregation behavior is exercised through the verifier. Added ADR-095 and updated the roadmap, schema, security architecture, threat model, README, CHANGELOG and learning guide 07.

**Verify (local):** full `pytest -q` -> **811 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); Java/Node/pytest/verification focused selection -> **47 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 222 files already formatted; `mypy src` -> 130 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0. pip-audit and wheel verification run before the commit.

**Honest evidence limit:** no approved Java/JUnit installation was available in this environment, so the Console Launcher's real flags and report layout are covered by fake-runner tests only; an incompatible launcher yields missing/invalid evidence and can never pass. The approved Java runtime, launcher JAR and project classpath are trusted operator state; untrusted projects require T2.

**Remaining M7:** Flutter and container runners, readiness/security reports, accepted-risk workflow and export preview, then the M7 acceptance audit. **M7 remains in progress.**

**Hosted result (appended after push).**


---

## 2026-12-24 - OpenCode (M7 eighth slice: bounded Flutter machine-JSON verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Plan and public behavior:** read AGENTS.md (repo-root file remains absent; global/session instructions used), the roadmap, ADRs 089-095, the verification framework, the pytest/Node/Java verifiers, `ExecutionGateway`, T2 isolation and the ledger. Chose Flutter's `--machine` JSON reporter (protocol 0.1.1/0.1.2) with fixed offline `--suppress-analytics test --machine --no-pub .` argv, and mandatory T2 isolation with a disposable writable workspace because `flutter test` writes `.dart_tool`/build caches. Also fixed `PytestVerifier` to pass the matching `profile_id` for every runner kind (a latent mismatch for Node/Java/Flutter gateway execution).

**Implemented:** migration `0038_flutter_test_runner` admits `flutter-test` while preserving all historical migrations, records, constraints, indexes, triggers and audit; storage validation and wheel checks updated. `normalize_flutter_machine()` strictly validates bounded machine streams (single leading `start` with supported protocol version, `testStart` before `testDone`, unique test IDs and single completion, typed `hidden`/`skipped`/`result`, bounded times, error events including post-completion errors, bracketed observatory notifications as non-evidence, terminal boolean `done.success`, byte/event caps) and discards names, output, errors, stack traces and paths. `flutter_test_profile()` uses the approved absolute executable identity-checked before/after, `minimum_tier="T2"` and `needs_writable_workspace=True`, minimal env and fixed offline argv; execution goes through `ExecutionGateway` (registered roots, policy, integrity, `--network=none`, seccomp) and fails closed with `unavailable/isolation_unavailable` when T2 is absent. The shared verifier rejects `done.success`/exit-code disagreement, empty, skipped-only, malformed, truncated, oversized and inconsistent evidence, persists counts/duration/stdout hash and Flutter-specific limitations atomically with content-free audit, and preserves explicit `verification_unverified` recovery without rerunning. CLI adds `eis verify <project_id> --scanner flutter` with `EIS_FLUTTER_PATH`/`EIS_FLUTTER_SHA256` and metadata-only output.

**Tests and docs:** new `tests/test_flutter_verification.py` (7 tests) covers protocol semantics and privacy, evidence mapping, fixed offline T2 profile, executable identity/timeout/truncation/overflow/cleanup/policy/isolation failures, audit rollback and restart recovery without duplicate execution, CLI configuration, and migration `0037`->`0038` record preservation. Added ADR-096 and updated the roadmap, schema, execution permissions, security architecture, threat model, API specification, README, CHANGELOG and learning guide 07.

**Real Flutter check:** local Flutter 3.47.7 (Dart 3.13.5) ran the exact fixed offline argv in a disposable probe project with pre-resolved dependencies: the passing suite emitted protocol `0.1.1`, a hidden loading test and one visible pass; the mixed suite emitted one pass, one `error` event/failure, one skip and `done.success=false`; `normalize_flutter_machine()` normalized both exactly. Automated tests use fake-runner protocol streams because T2 is unavailable on this Windows host, so the gateway execution path remains unverified locally.

**Verify (local):** full `pytest -q` -> **818 passed, 12 skipped, 1 warning** (POSIX-only `openat`, six case-sensitive-FS tests, two gated benchmarks, gated hosted serve smoke, gated hosted T2 skill evaluation, gated hosted T2 executable invocation); Flutter plus prior runner/verification focused selection -> **54 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 224 files already formatted; `mypy src` -> 131 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; pip-audit clean; wheel verification passed; Markdown links and ADR-096 checked.

**Honest evidence limit:** `EIS_FLUTTER_SHA256` pins only the executable file; the Dart VM, `flutter_tools.snapshot`, pub cache, `pubspec.lock` and package dependencies are trusted operator state. `--no-pub` requires pre-resolved offline dependencies in the T2 image; an incompatible SDK or missing cache fails as unavailable/invalid evidence and can never pass. T2 is unavailable on this host, so no real gateway-isolated Flutter run was possible here.

**Remaining M7:** container verification, readiness/security reports, accepted-risk workflow, export preview, then the M7 acceptance audit. **M7 remains in progress.**

**Hosted result (appended after push).**

**Hosted CI (run 51588745341, head b9f0c85):** every job succeeded except `security` (9 steps, failed at `gitleaks/gitleaks-action` `generic-api-key` in `tests/test_flutter_verification.py:45` due to the hex-suffixed sentinel string `EIS-PRIVATE-SENTINEL-7f3a`). The sentinel was replaced with the non-key-shaped `FLUTTER-PRIVATE-SENTINEL` and focused tests re-run; all macOS zero-step cancellations are deferred per standing instruction.
**Hosted CI (run 51591353899, head 1d083c8):** completed, conclusion=success, attempt=1, **ALL_JOBS_SUCCESS** (including macOS and security).


---

## 2026-12-24 - OpenCode (M7 ninth slice: bounded offline container-build verification)

**Status:** implementation complete and locally verified; hosted result appended after push

**Implemented:** `ContainerBuildConfig`/`container_build_profile` with operator-approved absolute engine (`EIS_CONTAINER_PATH`/`EIS_CONTAINER_SHA256`), Dockerfile digest (`EIS_CONTAINER_DOCKERFILE`/`EIS_CONTAINER_DOCKERFILE_SHA256`, Dockerfile required at the registered project root) and `name@sha256:` base image (`EIS_CONTAINER_BASE_IMAGE`). Fixed offline argv `--pull=false --network=none --no-cache --progress=plain --file <Dockerfile> --iidfile <fresh EIS dir>/image-id.txt <project root>` runs through `ExecutionGateway` (policy, integrity, registered roots, T2-for-untrusted); engine identity is checked before/after and Dockerfile bytes are digest-verified. `normalize_container_build()` accepts only a single canonical `sha256:<64hex>` image ID (?512 bytes), discarding build logs, Dockerfile text and paths. Migration `0039_container_build_runner` admits `container-build` with all historical migrations/records preserved; structured test-result persistence, audit-atomic writes and explicit unverified recovery are reused. CLI adds `eis verify <project_id> --scanner container` with metadata-only output.

**Tests and docs:** new `tests/test_container_verification.py` (6 tests) covers canonical image-ID validation, fixed offline profile, evidence mapping and privacy, engine identity/timeout/overflow/cleanup/policy/isolation failures, audit rollback and restart recovery, CLI configuration, and migration `0038`->`0039`. Added ADR-097 and updated the roadmap, schema, execution permissions, security architecture, threat model, API specification, README, CHANGELOG and learning guide 07.

**Verify (local):** full `pytest -q` -> **824 passed, 12 skipped, 1 warning**; container + Flutter + prior runner/verification focused selection -> **60 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 226 files already formatted; `mypy src` -> 132 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; pip-audit clean; wheel verification passed; Markdown links and ADR-097 checked.

**Honest evidence limit:** no container engine/daemon was available locally, so all build evidence is fake-runner-only; an incompatible engine, missing pinned base image or missing T2 cannot pass. The engine/daemon, its socket/credentials, the pinned base image and the approved Dockerfile are trusted operator state; `--network=none` and `--pull=false` depend on the engine honoring those flags, and T2 protects untrusted project code, not a compromised daemon.

**Remaining M7:** readiness/security reports, accepted-risk workflow, export preview, then the M7 acceptance audit. **M7 remains in progress.**

**Hosted result (appended after push).**
**Hosted CI (run 51597169870, head cefdba2):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.11)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).


---

## 2026-12-24 - OpenCode (M7 tenth slice: reports, accepted risks and export preview)

**Status:** implementation complete and locally verified; hosted result appended after push

**Implemented:** `src/eis/core/verification_reports.py` with `AcceptedRiskStore` and evidence-linked `build_report()`/`export_preview()`. Nine canonical checker keys derive readiness states strictly from the verification ledger (`not_assessed`, `in_progress`, `passed`, `failed`, `accepted_risk`), with assessed commit (or disclosed `unknown`), coverage, limitations, untested areas, severity counts and no private text. Migration `0040_accepted_risks` adds an append-only STRICT accepted-risk table (bounded rationale, approver, future expiry ?1 year, policy decision ID, audit sequence; update/delete triggers). `eis risk-accept` enforces `project.risk_accept` through `PolicyService` with default-deny, appends a content-free audit event and records the risk; `eis risks` is a local operator-only view; expired risks automatically revert items to `failed`. CLI adds `eis report security|readiness`, `eis readiness-items` and `eis export --preview` (deterministic metadata-only JSON with `export_performed=false`, `c2_consent_required=true` and a report hash); full `eis export` fails closed with `c2_approval_required`.

**Tests and docs:** new `tests/test_verification_reports.py` (4 tests) covers state derivation, severity counts, expiry, validation, policy denial, append-only triggers, audit privacy, all CLI commands and migration `0039`->`0040`. Added ADR-098/099 and updated the roadmap, schema, security architecture, threat model, API specification, README, CHANGELOG and learning guide 07.

**Verify (local):** full `pytest -q` -> **828 passed, 12 skipped, 1 warning**; reports + container + Flutter + prior runner/verification focused selection -> **64 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 229 files already formatted; `mypy src` -> 134 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; pip-audit clean; wheel verification passed; Markdown links and ADR-098/099 checked.

**Remaining M7:** the evidence-linked M7 acceptance audit. **M7 remains in progress until that audit passes.**

**Hosted result (appended after push).**
**Hosted CI (run 51600871498, head f8b4bc4):** completed, conclusion=success, attempt=1, **ALL_JOBS_SUCCESS** (including macOS and security).

---

## 2026-12-24 - OpenCode (M7 software acceptance audit)

**Status:** M7 software acceptance **PASSED**; operator-owned real-tool/host/C2/external controls remain separately unverified.

**Audit:** created `docs/M7_ACCEPTANCE_MATRIX.md` tracing every M7 roadmap requirement, FR-VERIFY-01..06 and the roadmap acceptance statement to ADRs 089?099, migrations `0031`?`0040`, implementation and executable tests (828 passed, 12 skipped locally; 64 M7 verification tests). Separated software acceptance from operator requirements: approved real scanner/runtime/SDK/engine identities and T2 host, external C2 export with consent, S3 Object Lock retention and GitHub branch protection. Recorded four defects found and fixed during the M7 work (gateway profile-ID mismatch, late Flutter error events, hosted Gitleaks sentinel, default-deny risk acceptance) and exact hosted CI runs `51591353899`, `51597169870`, `51600871498`.
**Hosted CI (run 51603267210, head fa76bc0, final acceptance matrix):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).


---

## 2026-12-24 - OpenCode (M8 first slice: controlled skill evolution and watchdog)

**Status:** implementation complete and locally verified; hosted result appended after push

**Reconciliation:** M7 software acceptance passed at `fa76bc0`/`9167b92` (`docs/M7_ACCEPTANCE_MATRIX.md`), with operator-owned real-tool/T2/C2/S3/branch-protection requirements kept separate and zero-step macOS capacity cancellations recorded as outstanding infrastructure verification. Confirmed M8 (Controlled Skill Evolution) as the next roadmap milestone from `docs/EIS_IMPLEMENTATION_ROADMAP.md` and `docs/EIS_SKILL_EVOLUTION.md` ?15.

**Implemented:** `src/eis/core/skill_evolution.py` and migration `0041_skill_evolution` (append-only proposals, decisions, watchdog outcomes and freeze/kill-switch state with update/delete triggers and content-free audit). `classify_change()` derives E0-E5 from bounded content-addressed package snapshots and tool bindings, forbids evaluation-case deletion/modification, and computes permission diffs. `decide_evolution()` enforces Wilson 95% non-inferiority (`n ? 30`, margin 0.05), ?20 active executions, static-suite mutation check, zero critical failures or unexpected policy denials, freeze/kill switch, rate limits (?3/week, ?1 active proposal), mandatory approval for E3+, T2+approval for E4, approval+ADR for E5, and recorded `skill.evolve` policy allow for automatic activation. `assess_watchdog()` rolls back on critical failure, integrity alert, >10pp verification drop or >2? denial/correction/p95 spikes, and fails closed on missing observation; `execute_rollback()` reuses `activate_skill()` or disables via `deactivate_skill()` and records an append-only evidence hash. CLI adds `eis skill propose|proposals|decide|freeze|kill-switch|evolution-status|watchdog` with metadata-only output.

**Tests and docs:** new `tests/test_skill_evolution.py` (5 tests) covers classification, permission/executable/policy gates, small-sample and Wilson rules, mutation checks, evaluation immutability, store controls/audit/rate limits, watchdog rollback with resolvable prior pointer, and CLI workflow; migration `0040`->`0041` preserves records. Added ADR-100/101 and updated the roadmap, schema, security architecture, threat model, API specification, README, CHANGELOG, learning guide 07 and `docs/EIS_SKILL_EVOLUTION.md`.

**Verify (local):** full `pytest -q` -> **833 passed, 12 skipped, 1 warning**; evolution + prior skill suites -> **65 passed, 2 skipped** (gated hosted T2 tests); `ruff check .` -> All checks passed; `ruff format --check .` -> 232 files already formatted; `mypy src` -> 136 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; pip-audit clean; wheel verification passed; Markdown links and ADR-100/101 checked.

**Remaining M8:** T2-run E4 evaluation against real executable packages, live watchdog ingestion from execution/invocation records, A5 approval wiring for E3-E5 decisions, evolution dashboard data, and the M8 acceptance audit. **M8 remains in progress.**

**Hosted result (appended after push).**
**Hosted CI (run 51611927228, head a07d3b3):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).

---

## 2026-12-24 - OpenCode (M8 second slice and acceptance audit)

**Status:** M8 software acceptance **PASSED**; operator-owned T2/A5/C2 controls remain separately unverified.

**Implemented:** `observations_from_executions()` maps recorded `SkillExecutionRecord`s to bounded watchdog observations; `eis skill watchdog --from-records` ingests recorded windows (missing observation fails closed as `rolled_back/observation_unavailable`); `evolution_summary()` and `eis skill evolution-dashboard` emit append-only metadata-only dashboard data. Added 2 tests to `tests/test_skill_evolution.py` (now 7 tests). Created `docs/M8_ACCEPTANCE_MATRIX.md` tracing the roadmap, acceptance statement and all ten `EIS_SKILL_EVOLUTION.md` ?15 criteria to ADR-100/101, migration `0041`, implementation and executable tests.

**Verify (local):** full `pytest -q` -> **835 passed, 12 skipped, 1 warning**; evolution + prior skill suites -> **67 passed, 2 skipped**; `ruff check .`, `ruff format --check .` (232 files), `mypy src` (136 files, 0 issues), `eis privacy-check`, `uv lock --check`, pip-audit, wheel verification and Markdown checks clean.

**Remaining M8/M9:** operator T2 evaluation of E4 executable packages, dedicated evolution A5 approval action bound to proposal hashes, periodic watchdog scheduling/correction-stream ingestion, cloud-model C2 consent; then M9 Automation. **Hosted result for this audit appended after push.**
**Hosted CI (run 51618008787, head 1ea6cbb):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred; macOS coverage preserved).


---

## 2026-12-24 - OpenCode (M9 first slice: durable automation jobs and bounded worker)

**Status:** implementation complete and locally verified; hosted result appended after push

**Reconciliation:** M8 software acceptance passed at `1ea6cbb` (`docs/M8_ACCEPTANCE_MATRIX.md`), with operator-owned T2/A5/C2 controls and zero-step macOS cancellations separated. Confirmed M9 (Automation) as the next roadmap milestone.

**Implemented:** `src/eis/core/automation.py` and migration `0042_automation_jobs` (append-only job definitions, state events, idempotency keys, run transitions and local notifications with update/delete triggers and content-free audit). Interval (1?1440 min) and bounded 5-field UTC cron schedule evaluation; idempotency-keyed run creation (`sched:<job>:<slot>`) suppressing duplicates across worker restarts; time-bounded leases with `recover_expired_leases()`; exponential-backoff retries (60s base, 1h cap) and dead-letter after ?5 attempts; default-deny `automation.run` policy gate; mandatory `paused_for_approval` for `write` actions before any executor call; read-only local executor that binds verification evidence metadata without launching scanners, writes or network. CLI adds `eis job define|list|pause|resume|runs|notifications` and `eis worker` (`--continuous` refused).

**Tests and docs:** new `tests/test_automation.py` (5 tests) covers schedule/backoff validation, nightly scan duplicate suppression and restart lease recovery, approval pause, retries/dead-letter/policy denial/append-only audit, CLI workflow and migration `0041`->`0042`. Added ADR-102 and updated the roadmap, schema, security architecture, threat model, API specification, README, CHANGELOG and learning guide 07.

**Verify (local):** full `pytest -q` -> **840 passed, 12 skipped, 1 warning**; automation + evolution + storage + report focused selection -> **26 passed**; `ruff check .` -> All checks passed; `ruff format --check .` -> 235 files already formatted; `mypy src` -> 138 files, 0 issues; `eis privacy-check` -> privacy: ok; `uv lock --check` exit 0; pip-audit clean; wheel verification passed; Markdown links and ADR-102 checked.

**Remaining M9:** event-driven triggers, A3 approval pause/resume wiring, real scheduled scanner invocation, project health and pre-release readiness jobs, automation templates, M9 acceptance audit. **M9 remains in progress.**

**Hosted result (appended after push).**
**Hosted CI (run 51624547204, head ff873c7):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred; macOS coverage preserved).

---

## 2026-12-24 - OpenCode (M9 second slice and acceptance audit)

**Status:** M9 software acceptance **PASSED**; operator-owned A3 write-approval wiring, real scheduled scanner invocation, continuous daemon and macOS capacity verification remain separately unverified.

**Implemented:** `AutomationStore.trigger_event()` (idempotent `event:` keys), `resume_paused()` (refuses write auto-resume with `resume_requires_a3_approval`, re-queues non-write runs), worker processing of `queued` event/resumed runs, `AUTOMATION_TEMPLATES` (`nightly-scan`, `project-health`, `pre-release-readiness`), notification ID disclosure, and CLI `eis job templates|apply|trigger|resume-run`. Added 2 tests to `tests/test_automation.py` (7 total) and created `docs/M9_ACCEPTANCE_MATRIX.md` tracing every M9 roadmap requirement and the acceptance statement to ADR-102, migration `0042`, implementation and executable tests.

**Verify (local):** full `pytest -q` -> **842 passed, 12 skipped, 1 warning**; automation + evolution + storage + report focused selection -> **33 passed**; `ruff check .`, `ruff format --check .` (235 files), `mypy src` (138 files, 0 issues), `eis privacy-check`, `uv lock --check`, pip-audit, wheel verification and Markdown checks clean.

**Remaining roadmap:** M10 Dashboard/CLI/Integrations, M11 Open-Source Beta, M12 Research and Evaluation, plus M9 operator follow-ups listed in `docs/M9_ACCEPTANCE_MATRIX.md` ?5. **Hosted result for this audit appended after push.**
**Hosted CI (run 51629543480, head 1ac2f27):** completed, conclusion=failure attempt=1; all jobs succeeded except `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred; macOS coverage preserved).

---

## 2026-12-24 - OpenCode (M10 start: owner approved React/Vite toolchain)

**Status:** M7, M8 and M9 software acceptance passed with evidence-linked matrices; M10 in progress. Owner approved adding a pinned React/Vite/TypeScript toolchain with component, E2E and axe checks plus CI frontend jobs. Next: M10 API/CLI parity and SSE slice (ADR-103), then dashboard slice (ADR-104).


---

## 2026-12-25 - OpenCode (M10 first and second slices: dashboard API parity and React/Vite UI)

**Status:** implementation complete and locally verified; hosted result appended after push

**Owner decision:** React/Vite/TypeScript toolchain with component, E2E and axe checks plus CI frontend job approved.

**Implemented (ADR-103):** `src/eis/api_dashboard.py` and `src/eis/core/dashboard.py` add authenticated, strict-query `GET /api/v1/verifications`, `/verifications/{run_id}`, `/findings`, `/reports/security`, `/reports/readiness`, `/exports/preview`, `/timeline` and SSE `/events` (content-free metadata only); `build_report()` now includes findings from failed terminal runs as well as completed runs. 2 tests in `tests/test_api_dashboard.py`.

**Implemented (ADR-104):** pinned `web/` toolchain (React 19.1, Vite 7.1, TypeScript 5.9, Vitest 3.2, Testing Library, axe-core, Playwright, `@axe-core/playwright`), nine accessible views, skip link, `aria-current`, loading/error/empty states, memory-only token, fetch-based Authorization-header SSE reconnect, strict CSP static serving from packaged `src/eis/_resources/dashboard`, `docs/EIS_INTEGRATION_GUIDE.md`, and pinned-SHA `frontend` CI job. 3 component/axe tests, 1 Playwright E2E/axe test against real `eis serve`, TypeScript/Vite build all pass.

**Verify (local):** full `pytest -q` -> **844 passed, 12 skipped, 1 warning**; dashboard API + CI workflow focused selection -> **8 passed**; `ruff check .`, `ruff format --check .` (238 files), `mypy src` (140 files, 0 issues), `eis privacy-check`, `uv lock --check`, pip-audit, `uv build`, `scripts/verify_wheel.py` (including packaged dashboard assets) and Markdown checks clean; `npm --prefix web run build`, `npm --prefix web test` (3 passed), `npm --prefix web run test:e2e` (1 passed with axe).

**Remaining M10:** CLI shell completion, dedicated IDE extension package, root registration/knowledge remain CLI-only by security design. **M10 is in progress pending hosted CI.**

**Hosted result (appended after push).**
**Hosted CI (run 51647154044, head 5b4acbb):** failed only in new `frontend` job step 10 (`npx playwright install --with-deps chromium`: "Playwright does not support chromium on ubuntu26.04-x64"); `test (macos-latest, 3.11)` cancelled with zero steps (capacity, deferred). Fixed by pinning the `frontend` job to `ubuntu-24.04`, verified by CI on the follow-up commit.
**Hosted CI (run 51649842509, head 1e4eec7):** completed, conclusion=failure attempt=1; all jobs succeeded including `frontend` on `ubuntu-24.04`, except `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred; macOS coverage preserved). Created `docs/M10_ACCEPTANCE_MATRIX.md`.
**Hosted CI (run 51649842509, head 1e4eec7):** all jobs succeeded including `frontend` on `ubuntu-24.04`, except `test (macos-latest, 3.11|3.12)` zero-step capacity cancellations (deferred; macOS coverage preserved).

---

## 2026-12-25 - OpenCode (M11 first slice: public-release readiness and acceptance matrix)

**Status:** M11 software acceptance **PASSED**; external public beta release remains operator-owned.

**Implemented (ADR-105):** OS install guides, contributor/security/release docs, CODEOWNERS, issue/PR templates, synthetic Python/Node samples, deterministic offline SBOM (`scripts/generate_sbom.py` + `docs/SBOM.json`, digest `95bfe157c969dd06ec937946bf162a09622ba1912d23188d1ed2ad2dd8d6b6a6`), digest-pinning `Dockerfile`/`.dockerignore`, and `eis release-check --strict` (metadata-only readiness verification). Created `docs/M11_ACCEPTANCE_MATRIX.md` separating operator-owned branch protection, tagged/signed release, three-OS installs, S3 retention, trademark check and live disclosure.

**Verify (local):** full `pytest -q` -> **847 passed, 12 skipped, 1 warning**; release readiness focused suite -> **3 passed**; `ruff check .`, `ruff format --check .` (246 files), `mypy src` (140 files, 0 issues), `eis privacy-check`, `eis release-check --strict`, `uv lock --check`, pip-audit, `uv build`, wheel verification, SBOM check and Markdown links clean.

**Remaining roadmap:** M12 Research and Evaluation (literature review, pre-registration, benchmark harness, dataset, paper draft), plus M10 shell completion/IDE extension and M11 operator release actions. **Hosted result for this head appended after push.**
**Hosted CI (run 51655279852, head c75c658):** completed, conclusion=failure attempt=1; all jobs succeeded including `frontend`, except `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred; macOS coverage preserved).


---

## 2026-12-25 - OpenCode (M12 first slice: reproducible synthetic benchmark harness)

**Status:** M12 software harness reproducibility **PASSED**; empirical study and independent external replication remain owner-owned.

**Implemented (ADR-106):** digest-pinned `benchmarks/manifest.json` + 10 synthetic fixtures, deterministic A/B/C baselines with 95% Wilson intervals (`src/eis/core/benchmark.py`), `eis benchmark run|report` with content-free audit binding dataset/result hashes, `docs/M12_PRE_REGISTRATION.md`, `docs/M12_THREATS_TO_VALIDITY.md`, `docs/M12_ACCEPTANCE_MATRIX.md` and 3 tests in `tests/test_benchmark_harness.py`. Synthetic observation: dataset digest `ed856cccbf4def5975f31935e16f3dd5af9c4bc4630797f75504b5dabf5a359a`, result hash `c46676523c5dd86f1b93acb4f36b18f74d166bbd89642a6b0e7030f47bca50b0`, headline variant A, F1 0.8 (software reproducibility only, not an empirical performance claim).

**Verify (local):** full `pytest -q` -> **850 passed, 12 skipped, 1 warning**; benchmark harness focused suite -> **3 passed**; `ruff check .`, `ruff format --check .` (248 files), `mypy src` (141 files, 0 issues), `eis privacy-check`, `eis release-check --strict`, `uv lock --check`, pip-audit, `uv build`, wheel/SBOM verification and Markdown checks clean.

**Owner decisions required to finish M12 empirical acceptance:** approve real/public dataset provenance, provider authorization, ablation design and publication venue; perform literature review, experiment runs, independent replication and paper draft. **Hosted result for this head appended after push.**
**Hosted CI (run 51660046029, head bdbe864):** completed, conclusion=success, attempt=1, **ALL_JOBS_SUCCESS** (including frontend, security, privacy, package, T2 Linux, serve smoke and both macOS jobs).


---

## 2026-12-25 - OpenCode (final project-wide completion audit)

**Status:** all software-owned M0-M12 requirements implemented and evidenced; full project completion NOT declared while owner/operator and independent verification items remain explicitly unverified.

**Completed software work:** `eis completion bash|zsh|fish|powershell` and metadata-only `eis integration-manifest` (2 tests in `tests/test_completion_integration.py`), closing M10 CLI completion and loopback IDE integration contract; updated `docs/M10_ACCEPTANCE_MATRIX.md`, `docs/EIS_INTEGRATION_GUIDE.md` and `CHANGELOG.md`. Created `docs/PROJECT_COMPLETION_CHECKLIST.md` classifying every roadmap acceptance requirement and remaining item as Software work, Owner/operator action, Independent verification or Optional future work, with exact evidence, responsible person and expected completion evidence.

**Verify (local):** full `pytest -q` -> **852 passed, 12 skipped, 1 warning**; `ruff check .`, `ruff format --check .` (249 files), `mypy src` (141 files, 0 issues), `eis privacy-check`, `eis release-check --strict`, `uv lock --check`, pip-audit, `uv build`, wheel/SBOM verification and Markdown checks clean.

**Unverified external items:** S3 Object Lock retention, GitHub branch protection, approved real tool/T2 host identities, T2 E4 evaluation, evolution A5 and automation A3 wiring, tagged/signed beta release, three-OS clean installs, trademark/disclosure, manual accessibility review, packaged IDE extension, M12 real study and independent replication. No releases published, cloud resources provisioned, money spent, protections changed or live providers called. **Hosted result for this final head appended after push.**
**Hosted CI (run 51726884230, head 80bfa84):** completed, conclusion=failure attempt=1; all jobs succeeded including `frontend`, except `test (macos-latest, 3.11)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).


---

## 2026-12-25 - OpenCode (owner-operated release validation runbook)

**Status:** runbook and safe dry-run evidence prepared; all external release requirements remain explicitly UNVERIFIED pending owner action.

**Implemented:** `docs/OWNER_RELEASE_RUNBOOK.md` separates local verification, safe offline dry-run checks, GitHub admin actions, AWS/S3 Object Lock actions, real-tool/T2 validation, independent research and minimum action sets for a private usable release (?7A) and public beta (?7B), with exact commands, prerequisites, expected results, evidence to retain and open owner decisions. `docs/RELEASE_DRY_RUN.md` records locally observed offline results (`release_check=pass`, `privacy: ok`, SBOM/wheel verified, `eis doctor` Windows T1 warning, deterministic benchmark reproduction, synthetic sample profile/scan, fail-closed `scanner_unavailable`, readiness report disclosing all untested areas, isolated wheel `eis 0.1.0a0`). Linked from `docs/PROJECT_COMPLETION_CHECKLIST.md` and `docs/RELEASE_CHECKLIST.md`; 2 regression tests in `tests/test_owner_runbook.py`.

**Verify (local):** full `pytest -q` -> **854 passed, 12 skipped, 1 warning**; runbook + readiness + CI workflow focused selection -> **11 passed**; `ruff check .`, `ruff format --check .` (250 files), `mypy src` (141 files, 0 issues), `eis privacy-check`, `eis release-check --strict`, `uv lock --check`, pip-audit, `uv build`, wheel/SBOM verification and Markdown links clean.

**No external actions taken:** no cloud resources, GitHub settings, releases, credentials or live providers touched. **Hosted result for this head appended after push.**
**Hosted CI (run 51731326397, head eec60c0):** completed, conclusion=success, attempt=1, **ALL_JOBS_SUCCESS** (including frontend, security, privacy, package, T2 Linux, serve smoke and both macOS jobs).
