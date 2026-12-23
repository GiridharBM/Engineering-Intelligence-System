# 8. Agent Runtime, Specialists and Skills

**Status:** A durable session/task runtime exists with a bounded model loop: up to 3 policy-gated completions and 2 read-only tool calls per run, driven by a strict JSON envelope (ADR-042). Every response is validated before dispatch, identity/root/policy fields from the model are rejected, and successful answers stop for human review. M4 skill foundations are implemented through ADR-074: validated/quarantined packages, declarative activation pointers, version-bound grants, T2 evaluation evidence, five pinned instructions-only built-in skills with explicit task selection and append-only invocation records, a digest-bound A5 approval gate for executable-trust skill activation, and an explicit local CLI-only T2 executable invocation runtime with hash-only records and execution_unverified recovery. A bounded bearer-authenticated read-only skill API exposes built-ins, package validation summaries, pointers, T2 evaluations, invocations and execution records as safe hashes/counts/statuses only; declarative pointer mutation now uses bearer-authenticated POST routes sharing CLI services; executable activation/A5, evaluation and invocation remain CLI-only; user grants/revokes are available through narrow bearer-authenticated API routes sharing CLI services. M4 software acceptance is passed per [M4_ACCEPTANCE_MATRIX.md](../docs/M4_ACCEPTANCE_MATRIX.md); project-scoped activation and extra API operations are future extensions, and skill evolution/outcome metrics stay under M8. M5 has started with the specialist role foundation (ADR-077): six versioned roles with bounded advisory instructions, least-privilege capability ceilings and hard delegation limits, strict typed delegation request/result contracts, `eis role list|show|validate`, and `eis ask --role <role>` through the same gateway, consent, policy and approval boundary. The second slice adds durable delegation records and bounded specialist execution through the existing gateway and audit chain, with strict typed results and explicit recovery of interrupted runs (ADR-078). Primary synthesis now aggregates validated results deterministically, preserves conflicts and dissent, ranks debugging hypotheses and records only metadata and hashes (ADR-079). Opt-in specialist review is now integrated into task execution (`eis ask --delegate`) with deterministic debugging-first selection, authorized evidence resolution and preserved conflicts/dissent (ADR-080). All six roles now participate in opt-in review through documented deterministic selection under a total budget, with durable audited task links that survive restart (ADR-081). The review timeline now presents ranked hypotheses, checks, uncertainty, conflicts and dissent read-only from durable records, with authenticated API pagination and a local CLI view (ADR-082). UI timeline/dashboard work remains M10. M5 software acceptance is passed per [M5_ACCEPTANCE_MATRIX.md](../docs/M5_ACCEPTANCE_MATRIX.md); milestone completion is an owner decision. M6 starts with the integrity monitor gating approvals and execution (ADR-083) plus verified SQLite backup/restore with a hash manifest and atomic staged restore (ADR-084) centralized egress authorization with a content-free ledger (ADR-085) hardened T1 process-tree termination with platform limitation reporting (ADR-086), approval review UX (ADR-087) and incident-response drills (ADR-088). M6 software acceptance is passed per [M6_ACCEPTANCE_MATRIX.md](../docs/M6_ACCEPTANCE_MATRIX.md); operator requirements remain open. M7 has started with the Gitleaks adapter and verification run ledger (ADR-089) continued with the Semgrep adapter (ADR-090) the offline OSV-Scanner adapter (ADR-091) and the offline Trivy filesystem adapter (ADR-092). Full plan/act/observe loop (delegation, broader approvals), specialist execution and skill evolution remain specified and planned.
**Specs:** [`docs/EIS_AGENT_ARCHITECTURE.md`](../docs/EIS_AGENT_ARCHITECTURE.md), [`docs/EIS_AGENT_RUNTIME_DESIGN.md`](../docs/EIS_AGENT_RUNTIME_DESIGN.md), [`docs/EIS_SKILL_SYSTEM.md`](../docs/EIS_SKILL_SYSTEM.md), [`docs/EIS_SKILL_EVOLUTION.md`](../docs/EIS_SKILL_EVOLUTION.md)

## What an agent is here

An agent is a loop around a model:

1. understand the goal;
2. assemble context;
3. ask the model for a typed action (plan, tool call, delegation or final answer);
4. validate the action;
5. pass it through policy and execution;
6. record evidence;
7. repeat or stop.

The model is not the agent. The runtime owns state, limits, tool routing and evidence.

EIS plans a **hybrid multi-agent** design: one primary agent plus six specialist roles in the same runtime. They are roles, not separate services. They share the policy engine, execution gateway and evidence ledger.

## Planned task states

```text
created -> planned -> awaiting_approval -> running -> verifying -> completed
   |          |              |               |          |
   |          |              |               |          +-> failed
   |          |              |               +------------> cancelled
   |          |              +----------------------------> rejected
   |          +-------------------------------------------> blocked
   +------------------------------------------------------> failed
```

A task is persisted before side effects. A crash should leave a resumable record, not a lost conversation.

## The six specialist roles

| Role | Focus | Typical output |
|---|---|---|
| Primary | Understand, plan, delegate, synthesise, request approval | Plan, answer, approval request |
| Debugging | Failure investigation and root cause | Hypotheses, proposed patch, verification plan |
| Security | Scanner coordination, triage, remediation | Findings, risk assessment, coverage statement |
| Testing | Test selection, execution, regression analysis | Run summary, failure clusters |
| Architecture | Components, dependencies, contracts, impact | Component map, impact report, ADR draft |
| Release | Readiness gates and release evidence | Readiness report, unresolved risks |
| Knowledge | Capture, link, extract patterns, propose skill changes | Incident record, reuse assessment |

The primary role coordinates. A specialist receives a bounded task and cannot expand its capabilities or bypass the gateway.

## Delegation

A delegation is a structured record, not a free-form chat:

```json
{
  "role": "eis.debugging",
  "objective": "Determine why the migration fails",
  "project_scope": ["prj_..."],
  "constraints": {"read_only": true, "max_steps": 15},
  "expected_output_schema": "delegation.debugging.v1"
}
```

The child task gets the intersection of the parent's capabilities and the role ceiling. It can return `blocked` if it needs something it does not have. Delegation depth is capped at one in v1 to bound cost and complexity.

Outputs distinguish:

- **fact** — supported by a resolvable evidence reference;
- **hypothesis** — plausible, not yet verified;
- **recommendation** — a proposed action with trade-offs.

A fact without evidence is rejected by the planned schema.

## What a skill is

A skill is a reusable procedure, not a tool. Tools perform side effects; skills describe how to reason and which tools to request.

Current M4 package format is a ZIP containing root `SKILL.md` (strict Agent Skills-compatible frontmatter subset plus instructions) and root `eis-manifest.json` (`manifest_version`, `name`, `version`, `capabilities`, optional contained `entrypoint`). Built-in v1 skills ship as trusted two-file resources (`skills/builtins/<name>/SKILL.md` + `eis-manifest.json`) with empty capabilities, no entrypoint, pinned SHA-256 package hashes, and instructions-only guidance. The richer directory layout below remains the long-term design for later lifecycle/evaluation slices:

```text
skill-name/
  SKILL.md          # Agent Skills-compatible instructions
  manifest.yaml     # EIS identity, risk, provenance, evaluation
  permissions.yaml  # declared capabilities and limits
  tests/            # structural and safety checks
  evaluations/      # behavioural cases
  changelog.md      # version history
  scripts/          # optional executable content
```

`SKILL.md` uses the Agent Skills format (`name`, `description`, optional `license`, `compatibility`, `metadata`, `allowed-tools`). EIS-specific data stays in the manifest, not in non-standard frontmatter. Built-ins selected with `eis task submit --skill <name>` add only bounded redacted guidance to the model request; `eis skill builtins` and `eis skill invocations` expose safe summaries, and invocation records are append-only and never auto-retried after interruption/cancellation/failure.

## Trust classes

| Class | Source | Default |
|---|---|---|
| Built-in | Shipped with EIS | Enabled |
| Verified | Curated, signed | Enabled after approval |
| Private | User-authored | Enabled after validation |
| Community | Public contribution | Disabled; declarative only unless elevated |
| Experimental | Author-flagged | Disabled; T2 only |

A community skill is untrusted. Installation must not execute package code. Validation includes archive safety, schema checks, secret and URL scans, permission analysis, static analysis, behavioural evaluation in T2 and human review for elevated risk.

## Controlled evolution

EIS may improve a skill **within its existing permission boundary**. It may not grant itself new tools, network access, dependencies or executable code.

| Change class | Example | Activation |
|---|---|---|
| E0 | Clarify wording or examples | Automatic if evaluation is non-inferior |
| E1 | Better retrieval hints or trigger description | Automatic if evaluation is non-inferior |
| E2 | Use an already-granted read-only tool in a new step | Approval by default; auto only with explicit opt-in |
| E3 | New capability, dependency or network use | Human approval |
| E4 | Add or change executable code | Human approval + T2 |
| E5 | Policy or security change | Human approval + ADR |

The planned loop:

```mermaid
flowchart TD
    T["Engineering task"] --> K["Knowledge retrieval"]
    K --> S["Select skill version"]
    S --> D["Delegate to specialist"]
    D --> E["Policy-governed execution"]
    E --> V["Verification"]
    V --> C["Capture incident and evidence"]
    C --> P["Skill improvement proposal"]
    P --> EV["Evaluation and regression"]
    EV -->|pass, no permission change| A["Activate new version"]
    EV -->|permission or code change| H["Human approval"]
    H --> A
    A --> W["Rollback watchdog"]
    W -->|regression| R["Rollback"]
```

Automatic activation requires:

- enough executions and samples;
- a non-inferiority check with confidence intervals, not a single run;
- 100% critical-case pass;
- no permission diff;
- a rollback reference.

Any critical failure triggers rollback. The previous version stays immutable and resolvable.

## Why this is not "self-modifying code"

The skill's instructions may improve. The authority boundary does not. A candidate cannot:

- add a capability or tool;
- add a dependency;
- add network access;
- edit the evaluation suite to remove failures;
- change its own thresholds;
- modify another skill.

Those changes become ordinary reviewed changes, not automatic evolution.

## Implemented vs planned

| Feature | Status |
|---|---|
| Session/task persistence and recovery | Minimal durable sessions/tasks and plans implemented; full recovery planned |
| Durable task plans (ADR-043) | Up to six dependency-gated read-only steps, guarded transitions, content-free audit; `eis plan run/show/steps`; no delegation or blocked-plan resume |
| Read-only project tools | Explicit `task invoke-tool` calls and the bounded model loop (ADR-042: strict envelope, ≤3 completions, ≤2 tool calls, repeated-call stop); durable root registry, strict schema, policy decision, audited start/outcome |
| Agent roles, task states, delegation protocol | Specified |
| Specialist agents | Planned for M5 |
| Skill format, validation, registry | M4 foundations implemented: package validation/quarantine (ADR-068), declarative activation pointers (ADR-069), version-bound grants (ADR-070), T2 evaluation evidence (ADR-071) |
| Built-in declarative skills and invocation records | Five pinned instructions-only built-ins (catalog §15) selected explicitly via `eis task submit --skill <name>`; bounded redacted guidance only; append-only `skill_invocations` start/terminal records; interrupted/cancelled/failed runs never auto-retry (ADR-072) |
| Executable skill activation gate (ADR-073) | A5 approval bound to current passed T2 evaluation/profile and requested/effective capability/grant/policy/requester/expiry; explicit human decision + recheck at approval/activation; atomic consume + global pointer update; `eis skill request-activation|activate-approved|revoke-activation-approval`, existing approval CLI/API decision route |
| Executable skill execution metrics and evolution | Planned; explicit invocation and A5-capped grants are implemented above; metrics, broader lifecycle/API and skill evolution remain future work |
| Executable skill invocation runtime (ADR-074) | Explicit local CLI `eis skill invoke|executions`; rechecked current evaluation/A5/pointer/A5-capped unexpired grants/policy/audit; fixed T2 harness on filtered disposable project copy; hash-only append-only start/terminal records; output untrusted and never dispatched; orphans become `execution_unverified` without auto-retry |
| Skill evolution, evaluation, rollback | Planned for M8 |
| Approval gate and execution gateway | A3 writes and fixed T1 profiles implemented; broader gate/T2 planned |
| T2 verification backend (ADR-044) | Fail-closed Linux-container backend for registered profiles/untrusted projects; unavailable on Windows; no model-supplied executable, image, mount or flags |
| Approval API routes (ADR-046) | `POST /api/v1/approvals/{id}/decision|execute` bearer-authenticated, digest-bound, policy/root/content rechecked; execute retry recovers from `execution_runs` without repeating writes; `tests/test_api_approvals.py` |
| Cancellation + human-review continuation (ADR-047) | `eis task cancel`, `eis plan continue-review`; `POST /api/v1/tasks/{id}/cancel`, `POST /api/v1/tasks/{id}/review/continue`; `task.cancel`/`task.run`, atomic events, successful execution wins, no permission grant; `tests/test_task_cancellation_review.py` |
| Crash recovery (ADR-045/046/049) | Read-only steps may retry once; successful writes reconcile idempotently; consumed approval without success evidence fails closed `execution_unverified`; no auto-resume; `tests/test_m1_crash_recovery.py` |

There is no full plan/act agent loop to run today. The runtime runs a bounded read-only loop — at most three completions and two tool calls per run — or a bounded plan of at most six dependency-ordered read-only steps; both stop for human review or with a content-free failure code. Plans store only hashes and statuses, and their text is shown only with `--show-proposal`. A selected built-in skill adds only a bounded, redacted guidance message to the existing task model request; it grants no tools or capabilities, and its invocation is recorded as append-only hashed metadata (`eis skill builtins`, `eis skill invocations`). Delegation, executable-trust activation, broader approvals, broader blocked-plan recovery, a real external anchor deployment and a CLI policy evaluator remain manual or planned; hosted CI exercises the real T2 backend.

## Try it

Read the task state machine and delegation envelope in [`docs/EIS_AGENT_ARCHITECTURE.md`](../docs/EIS_AGENT_ARCHITECTURE.md). Then read the skill package example in [`docs/EIS_SKILL_SYSTEM.md`](../docs/EIS_SKILL_SYSTEM.md). Ask: which fields would a reviewer need to decide whether a skill is safe?

Next: [Architecture map](09-architecture-map.md).
