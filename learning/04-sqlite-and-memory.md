# 4. SQLite and the EIS Memory Model

**Status:** Provider consent/audit tables, chained and projected policy decisions, A3 approvals, execution runs, the Alembic migrations and the tamper-evident `audit_events` chain are implemented. Engineering-memory schema, retrieval and the full domain database remain specified.
**Specs:** [`docs/EIS_DATABASE_SCHEMA.md`](../docs/EIS_DATABASE_SCHEMA.md), [`docs/EIS_MEMORY_ARCHITECTURE.md`](../docs/EIS_MEMORY_ARCHITECTURE.md)

EIS is meant to remember engineering experience, not just conversations. That requires a database with explicit structure and provenance.

## Relational databases in one page

SQLite stores data in tables. A table has columns (fields) and rows (records).

```text
incidents
+------------+-------------+---------+-----------+
| id         | project_id  | state   | confidence|
+------------+-------------+---------+-----------+
| inc_01J... | prj_01J...  | verified| 82        |
+------------+-------------+---------+-----------+
```

- A **primary key** uniquely identifies a row (`id`).
- A **foreign key** points to a row in another table (`project_id` → `projects.id`).
- A **constraint** rejects invalid data, such as a confidence outside 0–100.
- An **index** speeds up a query at the cost of some write space.
- A **transaction** groups changes so they either all succeed or all fail.

SQLite is a file, not a server. It is a good fit for a local-first tool: no daemon, no network port, simple backup.

Planned settings from the schema document:

- WAL mode for better read/write concurrency;
- `foreign_keys=ON`;
- `busy_timeout` for short lock waits;
- `STRICT` tables where possible;
- one writer discipline, short transactions.

## Why SQLite and not a graph database

The cross-project experience graph is stored as typed **edges** in a normal table:

```text
edges(src_type, src_id, rel, dst_type, dst_id, provenance)
```

Example relationships:

- `project HAS_INCIDENT incident`
- `incident HAS_ROOT_CAUSE root_cause`
- `incident RESOLVED_BY solution`
- `solution VERIFIED_BY verification_run`
- `finding AFFECTS project`

Recursive SQL queries can follow a few hops. EIS does not need Neo4j or another graph server for a single-user local tool. If measurements ever justify a different store, that requires an ADR.

## The three memory layers

| Layer | Holds | Lifetime | Authority |
|---|---|---|---|
| Session memory | Current request, plan, temporary tool results | Session + 7 days | Working state only |
| Engineering memory | Projects, incidents, root causes, solutions, findings | Until user deletes | Authoritative EIS knowledge |
| Operational memory | Executions, approvals, jobs, audit | Audit 365 days by default | Authoritative record of what happened |

A fourth layer is derived: the **retrieval index** (SQLite FTS5, optional PAM semantic search). It is rebuildable and never the source of truth.

```mermaid
flowchart LR
    S["Session memory<br/>7 days"] --> T["Tasks and steps"]
    T --> E["Engineering memory<br/>until deleted"]
    T --> O["Operational memory<br/>audit 365 days"]
    E --> F["FTS5 retrieval index<br/>rebuildable"]
    E --> G["Experience graph edges"]
    E -.-> P["PAM semantic retrieval<br/>optional, planned"]
    E -.-> V["Obsidian projection<br/>one-way, planned"]
```

## Planned core tables

The full schema is large. These are the tables that explain the product:

| Table | Purpose |
|---|---|
| `projects` | Stable project identity, local path reference, Git identity |
| `project_snapshots` | Profile at a commit: languages, frameworks, evidence |
| `sessions`, `messages` | Conversation and task context |
| `tasks`, `task_steps`, `tool_calls` | What the agent planned and executed |
| `incidents` | Reusable failure record with state and confidence |
| `root_causes`, `solutions` | Analysis and candidate fixes |
| `verification_runs` | Evidence that a check actually ran |
| `security_findings` | Normalized scanner results |
| `approvals`, `policy_decisions` | Approvals planned; decisions currently stored as chain events |
| `skills`, `skill_versions` | Versioned procedures and metadata |
| `audit_events` | Append-only hash-chained history |
| `edges` | Cross-entity relationships |

The schema also has FTS5 virtual tables for incidents, solutions and findings.

## The incident: EIS's reusable unit

An incident is not a chat message. It records:

- project and commit;
- what failed, with a normalized error signature;
- environment and dependency versions;
- root cause;
- proposed and applied solution;
- affected components;
- verification evidence;
- applicability and limitations;
- provenance and timestamps.

The **error signature** is created by normalizing the error text: lowercase, remove UUIDs, hashes, timestamps, ports, absolute paths and addresses, but keep exception class, error code and failing symbol. This makes similar failures retrievable without embeddings.

## Knowledge states and confidence

| State | Meaning |
|---|---|
| `observed` | Retrieved from a source but not independently validated |
| `hypothesised` | An explanation awaiting verification |
| `verified` | Supported by matching evidence and a passing check |
| `superseded` | Replaced by newer knowledge |

A verified state requires a verification run whose project and commit match the claim. A fix verified in project A does **not** become verified in project B automatically.

EIS defines an **Evidence Confidence Score (ECS)**, a transparent 0–100 score:

```text
ECS = 100 * (0.45*V + 0.25*E + 0.20*A + 0.10*R)
```

- **V** — verification status
- **E** — evidence quality
- **A** — applicability to the target context
- **R** — recency

ECS is not a probability and is not generated by a model. It is a ranking and display aid with a stored component breakdown. The weights are a documented heuristic until research calibrates them.

## Source-of-truth boundaries

| Question | Source |
|---|---|
| What is the code at this commit? | The project's Git repository |
| What did EIS observe and conclude? | EIS SQLite |
| What evidence supports a claim? | Artifact store, referenced by hash |
| What is semantically similar? | PAM, optional and candidate-only |
| What should a human read? | Obsidian projection, marked generated |
| What did EIS execute? | Run ledger and audit chain |

The database never becomes the source of code, and Obsidian never becomes the database.

## Implemented vs planned

| Feature | Status |
|---|---|
| Provider consent/audit schema and Alembic migrations | Implemented |
| SQLite connection, WAL, foreign keys, busy timeout | Implemented |
| Append-only hash-chained `audit_events` and verifier | Implemented; tamper-evident only |
| External audit-anchor checkpoint interface | Implemented/tested with fake sink and an optional S3 Object Lock adapter tested with mocked AWS clients; operator `eis anchor create`/`verify` commands exist; no real bucket configured; local event is a receipt only |
| Chained policy decisions | Implemented through `PolicyService`; queryable projection in migration 0003 |
| A3 approvals and execution runs | Implemented; `execution_runs` successful rows are durable evidence for task/plan completion and execute retry recovery; broader approvals/actions planned |
| Cancellation + human-review state transitions | Migration `0009`; atomic `cancelled`, `blocked->running`, `human_review`, `skipped/failed cancelled`; successful `execution_runs` prevents cancellation |
| Sessions/tasks and lifecycle audit | Implemented in migration 0004; messages planned |
| Durable task plans and ordered steps | Implemented in migration 0006 (ADR-043); hashes, statuses and guarded transitions only |
| Read-only tool audit events | Implemented in hash chain; no separate tool-call projection |
| M2 repository walker | In-memory metadata-only scan; no schema migration; persisted labels/exclusions/scan timestamps/snapshots remain planned |
| M2 Git metadata adapter | In-memory branch/commit/repository-kind/aggregate working-tree metadata; no schema migration or persistence |
| M2 filename detector | In-memory heuristic detections with relative evidence/rule/confidence; no schema migration, content reads or persistence; profiles remain planned |
| M2 manifest parser | Normalized summaries for seven allowlisted filenames; safe-access reads under strict caps; no execution/network |
| M2 settings/snapshot persistence | Migration 0011: `project_scan_settings` (versioned labels/exclusions) + append-only `project_snapshots` (provenance/hashes/summaries, one current per project, lifecycle triggers); stale history preserved on config/root changes |
| M2 durable profiles | Migration 0012: immutable `project_profiles` derived from stored snapshots (deterministic hash, bounded normalized fields/evidence, completeness/confidence); lifecycle-only transitions, one current per project, stale propagation without deletion |
| M2 retention tombstones | Migration 0013: permanent `project_retention_tombstones` + conditional delete triggers; purge deletes only unreferenced superseded/stale rows atomically with audit, preserving tombstone/audit provenance; bodies unrecoverable without backup |
| M2 incremental rescan | No schema change: baseline binding (scan ID/summary hash/mode/counts) lives in the snapshot summary `incremental` block under the existing append-only triggers; fresh walker metadata is ground truth, manifest reuse is hash-verified, uncertainty falls back to full scan |
| M2 project API | No schema change: HTTP reads/writes go through the existing root/scan stores (reconciliation + audit transactions preserved); cursors are HMAC-signed with the local token and bind project/kind/head item; no new tables or migrations |
| M3 incident knowledge v1 | Migration 0014: content-immutable `incidents` (normalized private text, versioned signature/norm versions, hypothesised→verified lifecycle trigger) + append-only `incident_verifications`; metadata-only audit payloads; registered-project validation in the store transaction |
| M3 incident FTS5 index | Migration 0015: external-content `incidents_fts` (unicode61, diacritic-insensitive) + rebuild backfill + sync triggers; shadow tables carry private-text sensitivity; search is parameterized, project-filtered, deadline-bounded and never audits queries |
| M3 ECS scores | Migration 0016: append-only `incident_scores` (components, formula/facts/context hashes, basis enums, safe source-facts JSON; unique incident+facts hash for idempotency); deterministic `ecs-v1` mapped only from recorded verifications + explicit applicability; no incident text stored |
| M3 retrieval (RRF) | No schema change: read-only fusion of FTS + signature/error-code + structured candidates (k=60), ECS rerank (matched persisted or ephemeral compute, labelled), counted applicability exclusions; retrieval writes no scores or audit events |
| M3 reuse assessments | Migration 0017: append-only `reuse_assessments` (verdict, dimension outcomes/differences JSON, context/facts hashes, solution hash only); five profile-evidenced dimensions, <3 comparable → insufficient_evidence, missing/stale/partial profiles fail closed |
| M3 PAM adapter | No schema change: null default; bounded consent-gated HTTP adapter for the §7 contract only (strict validation, snippets discarded, circuit breaker); remote candidates untrusted/scope-rechecked, failures fall back locally; durable `pam` C2 consent via existing gate |
| M3 Obsidian projection | Migration 0018: `obsidian_projections` metadata keyed by vault fingerprint (never the path) + lifecycle trigger; metadata-only deterministic notes under `<vault>/EIS/`, drift refusal, archive-not-delete, atomic writes; SQLite authoritative |
| M4 skill packages v1 | Migration 0019: append-only `skill_packages` quarantine registry (package hash unique/idempotent, trust classes, stage results + report hash, relative quarantine path); V1–V9 inert validation, reserved-capability rejection, atomic content-free audit |
| M4 skill activation | Migration 0020: `skill_active_versions` one pointer per skill name (identity-immutable lifecycle trigger); declarative-only atomic activate/switch/deactivate/revoke with content-free audit, idempotent re-activation, immediate next-lookup effect |
| M4 skill grants | Migration 0021: append-only `skill_grants` (version-hash/principal binding, expiring effective set, policy version/hash, partial unique active index); grants = requested ∩ approved ∩ ceiling via recorded policy gate; pure per-check re-resolution, immediate revocation |
| M4 skill T2 evaluation | Migration 0022: append-only `skill_evaluations` keyed by package/harness/image-digest/seccomp-profile binding (idempotent, no automatic retry); stores safe result/reason codes, bounded exit/timeout/duration metadata and hashed bounded output only — evaluation is activation-neutral evidence |
| M4 built-in skill invocation | Migration 0023: append-only `skill_invocations` started/terminated event rows (one start per task, terminal must match start metadata, update/delete abort); records only IDs, skill/package/effective-capability/input/output hashes, UTF-8 byte counts, timestamps, terminal status and safe reason code — never prompt/response/instruction/tool text; written audit-atomically with task lifecycle |
| M4 A5 executable activation gate | Migration 0024: rebuilds shared `approvals` in place preserving A3 rows/triggers, adds `skill.install`/`A5` binding fields, statuses `revoked`/`expired`, action-specific transitions and `approvals_no_delete`; approvals bind package/eval/profile/requested+effective capabilities/grant-state/policy/requester/expiry; activation atomically consumes approval + updates global pointer with content-free audit events |
| M4 executable invocation runtime | Migration 0025: append-only `skill_execution_events` started/terminated rows with immutable package/eval/approval/principal/project-ID/policy/profile bindings, `running|completed|failed|execution_unverified`, hashes/byte-counts/timing only, matching-start and update/delete triggers; orphan starts reconcile to `execution_unverified`, never auto-retry |
| Full domain schema, repositories, retention jobs | Planned for M1/M3 |
| FTS5 index and ranking | Planned for M3 |
| Incident reuse and adaptation | Planned for M3 |
| PAM adapter and Obsidian projection | Planned for M3 |
| Experience graph queries | Planned for M3/M5 |

## Try it

The provider consent/audit database can be inspected locally:

```powershell
uv run eis consent list
uv run eis audit verify
uv run eis policy-evaluate --principal user --action project.read --resource project:example
uv run eis policy-decisions
uv run eis approval list
uv run eis session create --title "Example" --project example
uv run eis session list
```

There is no incident/retrieval database to query yet. Read the entity map and the `incidents` table in [`docs/EIS_DATABASE_SCHEMA.md`](../docs/EIS_DATABASE_SCHEMA.md), then find the same fields in [`docs/EIS_MEMORY_ARCHITECTURE.md`](../docs/EIS_MEMORY_ARCHITECTURE.md). The repetition is intentional: the specification must agree with itself.

Next: [LLMs and the provider gateway](05-llms-and-ollama.md).
