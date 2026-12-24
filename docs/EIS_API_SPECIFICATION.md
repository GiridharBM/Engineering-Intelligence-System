# EIS API Specification

Version: 1.0 (M0 baseline)
Status: Baseline; `/api/v1` is frozen for additive changes only (ADR-028)
Related: [EIS_TECHNICAL_DESIGN.md](EIS_TECHNICAL_DESIGN.md), [EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md), [EIS_AGENT_RUNTIME_DESIGN.md](EIS_AGENT_RUNTIME_DESIGN.md)

---

## 1. Conventions

| Aspect | Rule |
|---|---|
| Base path | `/api/v1` |
| Transport | HTTP/1.1 over loopback; JSON UTF-8; SSE for streams |
| Auth | `Authorization: Bearer <local-token>` on every endpoint except `GET /health` |
| IDs | ULID strings |
| Timestamps | ISO-8601 UTC with `Z` |
| Content type | `application/json` unless downloading an artifact |
| Versioning | Additive within v1; breaking changes require `/api/v2` |
| Unknown fields | Rejected on requests, ignored on responses |
| OpenAPI | Generated from code; committed artifact checked in CI |

### 1.1 Authentication bootstrap

The SPA is served from the same origin. On first load it calls `GET /api/v1/session/bootstrap` with the `Host` header validated and the long-lived bearer token; the server returns a short-lived (15 min) access token that the SPA holds **in memory** and sends as `Authorization: Bearer`. No cookie is used for API authentication, so there is no CSRF surface. CLI clients use the long-lived token directly. No token is ever placed in a URL, `localStorage` or a log.

### 1.2 Error envelope

```json
{
  "error": {
    "code": "policy_denied",
    "message": "project.write is not permitted for agent:eis.debugging",
    "details": {"rule_id": "role-ceiling", "capability": "project.write"},
    "correlation_id": "err_01J...",
    "retryable": false
  }
}
```

Codes are the runtime taxonomy: `policy_denied`, `approval_required`, `approval_invalid`, `schema_invalid`, `not_found`, `conflict`, `storage_busy`, `model_unavailable`, `model_protocol_error`, `tool_timeout`, `tool_failed`, `limit_exceeded`, `isolation_unavailable`, `integrity_alert`, `unavailable`, `cancelled`.

Status mapping: 400 schema, 401 auth, 403 policy, 404 missing, 409 conflict/state, 412 approval/ETag mismatch, 422 semantic validation, 429 rate limit, 503 dependency unavailable, 500 internal.

### 1.3 Pagination

`?limit=50&cursor=<opaque>`; default 50, max 200. Response: `{"items":[...], "next_cursor": null|"..."}`. Cursors are opaque, signed and expire in 24 h.

### 1.4 Idempotency and concurrency

- `Idempotency-Key` is required on POSTs that create side effects; replay returns the original response for 24 h.
- Mutable resources expose `ETag`; `If-Match` is required for `PATCH`.
- State transitions return `409` with the current state when invalid.

### 1.5 Long-running operations

Actions that can exceed 2 s return `202 Accepted` with `{"task_id": "...", "events_url": "/api/v1/tasks/{id}/events"}`. Clients subscribe to SSE or poll the task.

### 1.6 SSE

`GET /api/v1/events/stream?since=<seq>` streams `text/event-stream`:

```
id: 1042
event: tool.completed
data: {"task_id":"tsk_...","tool":"pytest.default","status":"completed"}
```

Heartbeat every 15 s. Reconnect with `Last-Event-ID`. Authorisation is re-checked on connect; a revoked token closes the stream.

## 2. Endpoints

### 2.1 System

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/health` | Liveness, version only (no auth, no internals) | — |
| GET | `/api/v1/meta` | Implemented metadata: mode, provider, policy version and hash | — |
| GET | `/health/ready` | DB, artifact store, provider readiness | `diagnostics.run` |
| GET | `/metrics` | Local counters and histograms (no project names or paths) | `diagnostics.run` |
| GET | `/session/bootstrap` | Exchange the local token for a short-lived same-origin session | — (token required) |
| GET | `/version` | Build, schema, policy versions | `diagnostics.run` |
| GET | `/capabilities` | Tools, providers, scanners, isolation tiers available | `diagnostics.run` |
| GET | `/doctor` | Resolved paths, permissions, missing tools | `diagnostics.run` |

> **Implementation status (2026-11-27):** `/health`, `/api/v1/meta` and the static `/api/v1/openapi.json` contract are public. `/api/v1/sessions` (create/list/show/close), `/api/v1/sessions/{id}/tasks` (bounded plan submission), `/api/v1/tasks/{id}`, `/api/v1/tasks/{id}/cancel`, `/api/v1/tasks/{id}/review/continue`, `/api/v1/approvals` (pending list/detail), `/api/v1/approvals/{id}/decision`, `/api/v1/approvals/{id}/execute` and `/api/v1/audit/verify`, `/api/v1/audit/events` require a local bearer token. Approval detail includes the private diff for A3 project-write approvals (A5 executable skill-activation approvals expose only safe IDs/hashes/counts/capabilities/profile metadata, never package text, paths, reasons or raw output) and must only be requested by the local user. Decisions require an exact 64-character digest from approval detail; A5 `skill.install` decisions recheck expiry, digest, package/status/hash, capabilities, granted state, policy and current T2 evidence through the same decision route, while `/execute` rejects A5 approvals. Execution resolves the project only from the durable root registry and returns status/evidence IDs, not output. Set `EIS_POLICY_FILE` to an explicit local policy file for approval operations; absent it, the default deny policy applies. `eis serve` binds only to loopback; `eis api-token` creates or rotates the token in the OS config directory. The token is never returned by HTTP or logged. Host headers are restricted to loopback names. Responses carry a validated/generated `X-Correlation-ID`; request logs contain method, path, status and correlation ID only. A hosted Ubuntu `serve-smoke` job starts the real `eis serve` subprocess on `127.0.0.1` with temporary data/config directories, `EIS_DISABLE_DOTENV=1` and no model-provider credentials. It verifies public `/health`, rejects `0.0.0.0`, checks 401 without a token and 200 on an authenticated sessions route, and always terminates/reaps the child. The token is held in memory only and is never printed or logged. Bearer-authenticated `GET /api/v1/skills/builtins|packages|packages/{id}|pointers|evaluations|invocations|executions` read-only summaries are implemented with strict query validation and signed cursors; declarative pointer mutation is added below, while executable activation/approval, grants, evaluation, invocation and upload remain CLI-only. Bearer-authenticated `POST /api/v1/skills/activate`, `POST /api/v1/skills/{skill_name}/deactivate` and `/revoke` mutate declarative pointers only, through the same CLI services after a recorded `user` policy allow on `skill:<name>@<version>`; executable activation, grants, evaluation, invocation and upload remain CLI-only. Bearer-authenticated `POST /api/v1/skills/grant` and `POST /api/v1/skills/revoke-grant[/{grant_id}]` create/revoke capability grants for the local `user` principal only, reusing CLI grant services and a fresh recorded `skill.grant_capability` policy decision; grant listing/details and effective-capability checks remain CLI-only. A bearer-authenticated `GET /api/v1/tasks/{task_id}/review-timeline` route (ADR-082) returns a bounded read-only projection of the task's review records, delegation/synthesis events and authorized evidence references with strict query validation, HMAC-signed task-bound cursors, 1-50 page sizes and safe 404/422 codes; conflicts and dissent stay `unresolved`, and reads never delegate, synthesize, recover or mutate audit. The approval summary/detail responses (ADR-087) now include only safe review fields: risk class, expired, reversible, backup status, material completeness, confirmation requirement and policy decision ID; private A3 diff exposure is unchanged. Bootstrap, SSE, settings updates and other listed endpoints remain planned.

`/api/v1/meta` reports `model_provider`, `model_configured` and the configured model ID. It never reports an API key or provider secret. See [EIS_MODEL_PROVIDER_CONFIGURATION.md](EIS_MODEL_PROVIDER_CONFIGURATION.md).

### 2.2 Settings and consent

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/settings` | Redacted configuration | `diagnostics.run` |
| PATCH | `/settings` | Update allowlisted keys | `policy.write` (user) |
| GET | `/providers` | Configured providers and consent state | `diagnostics.run` |
| POST | `/providers/{name}/consent` | Grant scoped consent | `policy.write` (user) |
| DELETE | `/providers/{name}/consent` | Revoke consent | `policy.write` (user) |
| GET | `/egress/events` | Egress ledger | `audit.read` |

`POST /providers/{name}/consent` body: `{data_classes, purpose, expires_at}`. C2 requires `{confirm_source_leaves_machine: true}`. Response includes the consent ID.

### 2.3 Project roots and projects

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/project-roots` | List roots | `project.list` |
| POST | `/project-roots` | Add a root | `policy.write` (user, A5) |
| PATCH | `/project-roots/{id}` | Enable/disable, exclusions | `policy.write` (user) |
| DELETE | `/project-roots/{id}` | Remove root and its projects (A4) | `project.delete` |
| GET | `/projects` | List projects | `project.list` |
| GET | `/projects/{id}` | Profile and last snapshot | `project.read` |
| POST | `/projects/{id}/scan` | Trigger scan (202) | `project.profile` |
| GET | `/projects/{id}/snapshots` | Snapshot history | `project.read` |
| GET | `/projects/{id}/findings` | Findings for the project | `security.scan` |

`POST /project-roots` validates that the path exists, is not a parent of the EIS repository, and is not the EIS repository itself. The response warns when the root is a home directory or contains more than the configured project limit.

### 2.4 Sessions and tasks

| Method | Path | Purpose | Capability |
|---|---|---|---|
| POST | `/sessions` | Create session | `project.read` |
| GET | `/sessions` | List sessions | `knowledge.read` |
| GET | `/sessions/{id}` | Session with recent messages | `knowledge.read` |
| POST | `/sessions/{id}/messages` | Send a message; creates a task (202) | `tool.invoke` |
| POST | `/sessions/{id}/close` | Close session | `knowledge.read` |
| GET | `/tasks/{id}` | Task state, plan, usage | `knowledge.read` |
| GET | `/tasks/{id}/steps` | Step records with policy decisions | `knowledge.read` |
| POST | `/tasks/{id}/cancel` | `POST /api/v1/tasks/{id}/cancel` implemented: atomic cancellation; `task.cancel` policy + bearer; never cancels successful-execution tasks | `task.cancel` |
| POST | `/api/v1/tasks/{id}/review/continue` | Continue a blocked `human_review` step | `task.run` (rechecked; grants no approval) |
| GET | `/api/v1/tasks/{id}/review-timeline` | Bounded read-only review timeline (ADR-082) | Bearer; strict `limit`/`cursor` |
| GET | `/tasks/{id}/events` | SSE stream | `knowledge.read` |

Message body:

```json
{
  "content": "Why does the migration fail on SQLite?",
  "project_ids": ["prj_01J..."],
  "constraints": {"read_only": true, "max_steps": 20}
}
```

Constraints may only tighten runtime limits. A request for a higher limit is rejected with `422`.

### 2.5 Approvals

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/approvals?status=pending` | Pending and recent approvals | `approval.request` |
| GET | `/approvals/{id}` | Full approval with diff and risk labels | `approval.request` |
| POST | `/approvals/{id}/decision` | Approve or reject | `approval.grant` (user) |
| POST | `/api/v1/approvals/{id}/execute` | Execute an approved write and reconcile its linked task | `project.write` (user) |

Decision body: `{"decision":"approve","digest":"<request_digest>","note":"..."}`. Approval requires the exact `request_digest` echoed from the GET; a mismatch is rejected. Approvals expire; expired rows are read-only. Execute body is `{"digest":"<request_digest>"}` and still rechecks policy, project-root identity, target content hash and single-use approval state. The API never accepts a project path or command from the caller. Rejection closes the linked task/plan/write step atomically; approval requires audit-chain integrity. A5 `skill.install` approvals are decided through this same route (approve/reject with digest); activation itself remains the explicit `eis skill activate-approved` operator path and grants no capabilities. Executable-trust skill invocation is an explicit local CLI-only workflow (`eis skill invoke`, ADR-074) with no HTTP route.

**Task cancellation and review continuation.** `POST /api/v1/tasks/{id}/cancel` requires `task.cancel` through `PolicyService`, bearer auth, audit integrity and atomic task/plan/step updates; terminal tasks and `approval_required` are not cancellable, and successful `execution_runs` evidence prevents cancellation. `POST /api/v1/tasks/{id}/review/continue` accepts only `{"step_ref":"..."}` (unknown fields rejected), rechecks `task.run`, policy version/hash, session, project identity and registered root, completes a `human_review` step, and resumes unexecuted read-only/write-proposal steps. It does not grant `approval.grant`, does not approve a write, does not accept a root/executable/model output, and does not substitute for `POST /api/v1/approvals/{id}/decision`. See ADR-047.

**Retry and recovery.** `POST /api/v1/approvals/{id}/execute` is digest-bound. A retry with the exact digest on an already-consumed approval does **not** repeat the write; it requires durable successful `execution_runs` evidence and reconciles `complete_task_after_approval`, returning the same `run_id`. An already-completed task returns success again; a consumed approval without successful execution evidence, a rejected/expired approval, a changed target, policy denial or audit failure is `409`, and task/plan state is never completed without a successful execution row. Route-level tests in `tests/test_api_approvals.py` cover authentication, bad digest, schema rejection, default-deny policy, rejection, successful task/plan completion and retry/recovery.

### 2.6 Verification and findings

| Method | Path | Purpose | Capability |
|---|---|---|---|
| POST | `/verifications` | Run a verification profile (202) | `project.verify` |
| GET | `/verifications` | List runs | `project.read` |
| GET | `/verifications/{id}` | Run detail and summary | `project.read` |
| GET | `/verifications/{id}/log` | Download log artifact | `artifact.read` |
| GET | `/findings` | Query findings | `security.scan` |
| GET | `/findings/{id}` | Finding detail | `security.scan` |
| POST | `/findings/{id}/risk-acceptance` | Record accepted risk (A4) | `security.scan` + approval |

Verification body: `{project_id, profile, commit_sha?}`. Unknown profile → `422`. Missing tool → the run is created with `status=unavailable`, not an error response.

### 2.7 Knowledge

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/incidents` | Filter by project, state, signature | `knowledge.read` |
| POST | `/incidents` | Create incident (hypothesised) | `knowledge.write` |
| GET | `/incidents/{id}` | Incident with evidence links | `knowledge.read` |
| PATCH | `/incidents/{id}` | Edit redacted fields | `knowledge.write` |
| POST | `/incidents/{id}/verify` | Attach a verification run and set verified | `knowledge.write` (A3) |
| GET | `/incidents/{id}/reuse-assessment` | Assess reuse in a target project | `knowledge.read` |
| GET | `/knowledge/search` | FTS + optional PAM retrieval | `knowledge.read` |

Search parameters: `q`, `project_id`, `state`, `language`, `framework`, `top_k` (max 50). Response includes `exclusions` count and `pam_status` (`used|unavailable|disabled`).

### 2.8 Skills

**Implemented read-only subset (2026-12-17).** Every route below requires the local bearer token, accepts only validated IDs/limits/cursors, and returns bounded safe metadata (IDs, hashes, versions, statuses, timestamps, counts and content-free reason codes). No route mutates state, reconciles lifecycle transitions, appends audit events, invokes skills, evaluates packages or calls a provider; paths are never accepted or returned. Cursors are HMAC-signed and bound to resource kind and scope (malformed/wrong-scope 422, stale 409), page size is 1-100, and response arrays are capped at 100 items. Capability grants and A5 approval details are intentionally not exposed.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/skills/builtins` | Pinned built-in summary (ID/name/version/hashes/count) |
| GET | `/api/v1/skills/packages` | Package validation summaries page (`limit`, `cursor`) |
| GET | `/api/v1/skills/packages/{package_id}` | One package validation summary by registered ID |
| GET | `/api/v1/skills/pointers` | Active version pointers (bounded to 100) |
| GET | `/api/v1/skills/evaluations?package_id=<id>` | T2 evaluation summaries page for one registered package |
| GET | `/api/v1/skills/invocations[?task_id=<id>]` | Built-in invocation records page (`limit`, `cursor`) |
| GET | `/api/v1/skills/executions` | Executable execution records page (`limit`, `cursor`) |

**Implemented declarative lifecycle subset (2026-12-18).** These POST routes require the local bearer token, accept only strict JSON bodies (no actor/principal/path/grant/A5 fields), recheck recorded `user` `skill.install`/`skill.revoke` policy on `skill:<name>@<version>`, then call the same CLI lifecycle services with actor `user`. They return only safe pointer metadata; broken chains and audit failures roll back with 503. No executable activation, grant, evaluation, invocation or upload route exists.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/skills/activate` | Activate a declarative package by registry ID/hash (`{"identifier":"pkg_..."}`) |
| POST | `/api/v1/skills/{skill_name}/deactivate` | Deactivate the active pointer (`{}`) |
| POST | `/api/v1/skills/{skill_name}/revoke` | Revoke the active pointer (`{}`) |

**Implemented user grant subset (2026-12-18).** These POST routes accept only strict bodies (no principal/policy/path/A5 fields), bind the exact active package version, apply requested ∩ approved ∩ policy ceiling with A5 envelope capping for executable packages, and reuse CLI grant/revoke services with audit rollback. Responses expose only safe grant IDs, skill/version/hashes, capability identifiers, status and expiry. Grant listing/details and `effective` checks remain CLI-only.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/skills/grant` | Grant explicit capabilities to `user` (`identifier`, `capability`, bounded `ttl_seconds`) |
| POST | `/api/v1/skills/revoke-grant` | Revoke a `user` grant (`{"grant_id":"grt_..."}`) |
| POST | `/api/v1/skills/revoke-grant/{grant_id}` | Equivalent empty-body alias |

**Future planned surface (not implemented in this slice).**

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/skills` | List with state and trust class | `skill.invoke` |
| POST | `/skills/install` | Upload or reference a package (202) | `skill.install` |
| GET | `/skills/{name}` | Skill detail | `skill.invoke` |
| GET | `/skills/{name}/versions` | Versions and states | `skill.invoke` |
| POST | `/skills/{name}/validate` | Re-run validation | `skill.install` |
| POST | `/skills/{name}/activate` | Activate a validated version | `skill.install` (A5 if executable) |
| POST | `/skills/{name}/rollback` | Roll back to previous approved | `skill.revoke` |
| POST | `/skills/{name}/revoke` | Revoke a version | `skill.revoke` (A3) |
| GET | `/skills/{name}/executions` | Metrics source records | `skill.invoke` |

Install accepts `multipart/form-data` (≤ 25 MB) or `{"source":"registry","url":"..."}` which requires consent. The package is quarantined; no code runs.

### 2.9 Evidence, reports, exports

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/artifacts/{id}` | Metadata and classification | `artifact.read` |
| GET | `/artifacts/{id}/content` | Download; classification-checked | `artifact.read` |
| POST | `/reports` | Generate security/readiness report (202) | `report.generate` |
| GET | `/reports/{id}` | Report metadata | `report.generate` |
| POST | `/exports/preview` | Compute scope, counts, redactions | `artifact.export` |
| POST | `/exports` | Create export artifact (A4) | `artifact.export` |
| GET | `/exports/{id}` | Export manifest | `artifact.export` |

Artifact responses set `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and a CSP that denies script execution. HTML artifacts are never rendered inline.

### 2.10 Automation

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/jobs` | List jobs | `automation.manage` |
| POST | `/jobs` | Create a job (A5) | `automation.manage` |
| PATCH | `/jobs/{id}` | Enable/disable, schedule | `automation.manage` |
| POST | `/jobs/{id}/run` | Run now | `automation.manage` |
| GET | `/jobs/{id}/runs` | Run history | `automation.manage` |

### 2.11 Audit

| Method | Path | Purpose | Capability |
|---|---|---|---|
| GET | `/api/v1/audit/events` | Implemented: bounded content-free metadata pages with signed cursor; unknown query fields rejected | `audit.read` |
| GET | `/audit/verify` | Recompute chain to an anchor | `audit.read` |

Audit payloads are redacted; the chain fields are always present. `GET /api/v1/audit/events` accepts only `limit` (1–100, default 50) and an opaque `cursor`; duplicate or unknown query fields are rejected with 422. Each item contains only `seq`, `occurred_at_ms`, `event_type`, `actor`, `subject_type`, `subject_id`, `decision`, `prev_hash` and `event_hash`. Payloads, diffs, prompts, file contents, project paths and credentials are never returned. The cursor is HMAC-signed with the local token and binds `after_seq`, `head_seq` and `head_hash`; malformed/tampered cursors are 422, cursors past the current chain are 409. Paging is stable while new events are appended because pages verify the bound prefix. Every response includes integrity status; a corrupted full chain or requested prefix returns 503 and no page.

### 2.12 Projects (implemented — M2 slice 9, ADR-059)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/projects/{project_id}` | Project summary: root status (`available`/`unavailable`/`replaced`/`removed`), root SHA-256/identity, settings version + label/exclusion counts, current scan/profile IDs |
| GET | `/api/v1/projects/{project_id}/scans` | Snapshot page (newest first): versions, config/summary hashes, timestamps, status/stale/limit codes, scan/detection/manifest counts, optional incremental block |
| GET | `/api/v1/projects/{project_id}/scans/current` | Current snapshot summary or 404 |
| GET | `/api/v1/projects/{project_id}/profiles` | Profile page (newest first): completeness/confidence, hashes, versions, per-kind/detection and dependency counts |
| GET | `/api/v1/projects/{project_id}/profiles/current` | Current profile summary or 404 |
| POST | `/api/v1/projects/{project_id}/scans` | Explicit scan only (`{}`, or bounded `incremental`/`baseline_scan_id`/`max_files`/`max_depth`/`max_bytes`/`exclude`); reuses persisted exclusions and audit transactions; no background jobs |

All routes require the local bearer token. Projects resolve only by registered ID; no root path is accepted or returned (only its SHA-256/identity hashes). List endpoints accept only `limit` (1–100, default 20), an opaque HMAC-signed `cursor` bound to project/kind/head item (malformed/wrong-scope 422, stale/out-of-window 409), and `include_evidence` (default false; evidence paths are relative and capped at 100). Default responses contain no evidence paths, dependency values, settings values, source/manifest contents, remotes, credentials or audit payloads. Reads never trigger implicit scans; store reconciliation applies (removed roots report `removed` with history, replaced roots `replaced`). Scan POST maps missing projects to 404, root replacement to 409, invalid input to 422 and broken audit chains to 503 with no partial state. The OpenAPI document is generated from the application and served at `/api/v1/openapi.json` (no committed static file); the CLI remains the complete local interface for register/remove/labels/exclusions/git/detect/manifests/retention.

## 3. Cross-Cutting Behaviour

| Concern | Rule |
|---|---|
| Rate limit | 120 req/min per token; 10 concurrent agent tasks; `429` with `Retry-After` |
| Body limit | 1 MB JSON; 25 MB multipart skill upload |
| Timeouts | Request 30 s; streaming idle 60 s; tool per profile |
| CORS | Disabled by default; same-origin SPA only |
| Compression | gzip for JSON > 1 KB; not for SSE |
| Headers | `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy`, `Cache-Control: no-store` for secrets-adjacent responses |
| Logging | Method, path, status, duration, correlation ID; never bodies or tokens |
| Tracing | `X-Correlation-ID` accepted (validated) or generated; returned |
| Deprecation | `Deprecation` and `Sunset` headers plus changelog entry |

## 4. CLI Mapping

| CLI | API |
|---|---|
| `eis project add <path>` | `POST /project-roots` |
| `eis project list` | `GET /projects` |
| `eis project scan <id> [--incremental] [--baseline-scan-id ID]` | `POST /api/v1/projects/{id}/scans` (explicit; full/incremental reuse, persisted exclusions) |
| `eis project git <id>` | No API route; local read-only Git metadata only |
| `eis project detect <id>` | No API route; local filename-based detection summary only |
| `eis project manifests <id>` | No API route; local allowlisted manifest summary only |
| `eis project labels <id>` / `exclusions <id>` | No API route; local settings counts only |
| `eis project scans <id>` | `GET /api/v1/projects/{id}/scans` + `/scans/current` (bounded pages, signed cursors) |
| `eis project profile derive|show|list <id>` | `GET /api/v1/projects/{id}/profiles` + `/profiles/current` (derive stays CLI-only; evidence only with `include_evidence=true`) |
| `eis project retention preview|purge <id>` | No API route; explicit local retention preview/purge (purge requires `--confirm-purge`) |
| `eis ask "..."` | `POST /sessions` + `POST /sessions/{id}/messages` |
| `eis task show <id>` | `GET /tasks/{id}` |
| `eis approvals` | `GET /approvals?status=pending` |
| `eis approve <id>` | `POST /approvals/{id}/decision` |
| `eis verify <project> --profile pytest` | `POST /verifications` |
| `eis verify <project> --scanner flutter` | `POST /verifications` (semantic equivalence; metadata-only output) |
| `eis verify <project> --scanner container` | `POST /verifications` (semantic equivalence; metadata-only output) |
| `eis findings <project>` | `GET /findings` |
| `eis knowledge search "..."` | `GET /knowledge/search` |
| `eis skill install <path>` | `POST /skills/install` |
| `eis skill rollback <name>` | `POST /skills/{name}/rollback` |
| `eis report readiness <project>` | `POST /reports` |
| `eis report security <project>` | `POST /reports` (semantic equivalence; metadata only) |
| `eis report readiness <project>` | `POST /reports` (semantic equivalence; metadata only) |
| `eis risk-accept <project> <item> ...` | No API route; local append-only operator action under `project.risk_accept` |
| `eis risks <project>` | No API route; local operator-only view |
| `eis export --preview` | `POST /exports/preview` (metadata-only preview; full export requires explicit approval) |
| `eis findings <project>` / `eis report security|readiness` / `eis run-status` | `GET /api/v1/findings`, `/api/v1/reports/security`, `/api/v1/reports/readiness`, `/api/v1/verifications/{run_id}` (semantic equivalence; read-only metadata) |
| Dashboard activity feed / live updates | `GET /api/v1/timeline`, `GET /api/v1/events` (SSE `text/event-stream`, content-free audit frames) |
| Static dashboard UI | `GET /dashboard`, `GET /dashboard/{asset}` (public static assets only, strict CSP; all data still requires bearer-token API calls) |
| `eis skill propose|proposals|decide|freeze|kill-switch|evolution-status|watchdog` | No API route; local append-only operator evolution controls |
| `eis job define|list|pause|resume|runs|notifications`, `eis worker` | No API route; local append-only automation controls under `automation.run` |
| `eis audit verify` | `GET /audit/verify` |
| `eis anchor status` | No API route; local operator preflight only |
| `eis anchor create` | No API route; operator-triggered external checkpoint |
| `eis anchor verify <anchor_id>` | No API route; local chain + external receipt verification |

The CLI calls the application services in-process; the mapping above documents semantic equivalence, not a required network hop. Anchor create/verify are deliberately CLI-only operator actions: the authenticated HTTP API exposes no route that triggers an external anchor write or reads external retention metadata. Nothing schedules anchoring; an operator must run the command explicitly.

## 5. Compatibility and Testing

- A generated OpenAPI document is committed and diffed in CI; an unintended change fails the build.
- Contract tests use schemathesis or an equivalent property-based checker against the OpenAPI document.
- Every endpoint has tests for: success, auth failure, policy denial, schema error, not found, and rate limit where applicable.
- A route inventory test asserts every mutating endpoint maps to a capability and reaches the policy engine.
- SSE is tested for reconnect with `Last-Event-ID` and for token revocation.

## 6. Acceptance Criteria

1. OpenAPI generation is deterministic and committed.
2. No endpoint outside `/health` is reachable without a bearer token.
3. Every mutating endpoint has a documented capability and an approval class where required.
4. Error responses never include stack traces, SQL or file system paths.
5. Artifact downloads enforce classification and never render active content.
6. SSE reconnect from a given `seq` yields no duplicates and no gaps.
7. A replayed `Idempotency-Key` returns the original result without a second side effect.
