# M4 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-18 audit against ADRs 068–076).
M4 milestone scope is complete for software acceptance; optional future extensions and M8
evolution work are listed separately below. External operator requirements are recorded
separately and are not software-acceptance failures.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_SKILL_SYSTEM.md](EIS_SKILL_SYSTEM.md), [M1_ACCEPTANCE_MATRIX.md](M1_ACCEPTANCE_MATRIX.md)

---

## 1. Method

Each M4 requirement from the roadmap and skill-system specification was traced to
(1) the decision that defines it (ADR-068–076), (2) the migration and service/CLI/API code
that implements it, and (3) at least one executable test that fails if the requirement is
removed. Evidence was collected from the repository at the audit commit; the audit ran the
focused skill suites, the full local suite, and the hosted Linux CI T2 jobs (real container
backend). No `.env` was read and no live provider or cloud call was made.

Migration chain: `0019_skill_packages` → `0020_skill_activation` → `0021_skill_grants` →
`0022_skill_evaluations` → `0023_skill_invocations` → `0024_skill_approval_gate` →
`0025_skill_execution_runtime`.

---

## 2. Roadmap requirements

Legend: **PASS** = implementation and executable verification evidence exist.

| ID | Roadmap requirement | Implementation | Verification evidence | Status |
|---|---|---|---|---|
| M4-R1 | Package format and Agent Skills-compatible `SKILL.md` parser | `eis.core.skill_packages` strict subset parser; `EIS_SKILL_SYSTEM.md` | `test_skill_packages.py::test_skill_md_parser_subset_and_rejections`, `::test_valid_package_loads_declarative_and_never_executes` (standard frontmatter + EIS manifest) | PASS |
| M4-R2 | Manifest/permissions schemas with reserved and wildcard rejection | Manifest schema + `REQUESTABLE_CAPABILITIES`/`RESERVED_CAPABILITIES` allowlist | `test_skill_packages.py::test_capability_and_consistency_rejections` (`project.write`, `secret.read`, `skill.install`, wildcards) | PASS |
| M4-R3 | Quarantine extraction and hostile-archive handling | Quarantine-confined extraction in `skill_packages.py` | `test_skill_packages.py::test_malicious_archive_corpus`, `::test_quarantine_symlink_swap_fails_closed` | PASS |
| M4-R4 | Validation stages V1–V9 and deterministic report hashes | Stage pipeline + report hash | `test_skill_packages.py::test_valid_package_loads_declarative_and_never_executes` (all stages pass, deterministic report) | PASS |
| M4-R5 | Trust classes | `quarantined-declarative` / `quarantined-executable` / invalid classes | `test_skill_packages.py::test_executable_entrypoint_is_quarantined_executable`, `::test_valid_package_loads_declarative_and_never_executes` | PASS |
| M4-R6 | Registry storage and version pointers | `0019_skill_packages`, `0020_skill_activation`; `SkillPackageStore` | `test_skill_activation.py::test_activate_switch_idempotent_and_history`, `::test_migration_upgrade_from_0019` | PASS |
| M4-R7 | Skill grants (least privilege, intersection, revocation) | ADR-070; `0021_skill_grants`; `eis.core.skill_grants` | `test_skill_grants.py` (9 tests), `test_skill_grant_api.py` (7 tests) | PASS |
| M4-R8 | Execution recording and T2 evaluation | ADR-071/074; `0022_skill_evaluations`, `0025_skill_execution_runtime`; `skill_evaluation.py`, `skill_runtime.py` | `test_skill_evaluation.py` (9 local + hosted), `test_skill_execution_runtime.py` (9 local + hosted) | PASS |
| M4-R9 | Built-in skills v1 (declarative), five skills | `src/eis/core/builtin_skills.py` + pinned resources | `test_builtin_skill_invocations.py::test_builtin_catalog_is_pinned_validated_and_declarative` | PASS |
| M4-R10 | CLI surface | `eis skill` subcommands: validate, quarantine, status, builtins, activate, deactivate, revoke, pointers, grant, grants, revoke-grant, effective, evaluate, evaluation-status, request-activation, activate-approved, revoke-activation-approval, invoke, executions, invocations | CLI tests in each suite | PASS |
| M4-R11 | API surface (bounded) | 7 bearer-authenticated GET routes and 6 POST routes (activation, grant/revoke); see §5 | `test_skill_api.py` (5), `test_skill_activation_api.py` (5), `test_skill_grant_api.py` (7), `test_api_auth.py` | PASS |
| M4-R12 | Validation reports | Deterministic `SkillValidationReport` with safe summaries | `test_skill_packages.py::test_valid_package_loads_declarative_and_never_executes`, `::test_cli_validate_status_privacy` | PASS |
| M4-R13 | Malicious archive corpus | Fixture corpus in package tests | `test_skill_packages.py::test_malicious_archive_corpus` | PASS |
| M4-R14 | T2 evaluation of executable packages | ADR-071; fixed harness/profile; hosted `t2-linux` job | `test_skill_evaluation.py::test_hosted_linux_real_t2_skill_evaluation` (hosted Linux) | PASS (hosted) |
| M4-R15 | SEC-08 and executable = T2 + A5 | ADR-071/073/074; policy + approvals | `test_skill_activation_approval.py` (9 tests), hosted T2 tests | PASS |
| M4-R16 | Dependency changes require approval | No package installation path exists; dependency changes stay approval-bound outside skills | `test_skill_packages.py` (no install/execute path), `test_skill_execution_runtime.py` (no network/host write) | PASS |

Roadmap acceptance statements:

| Acceptance statement | Evidence | Status |
|---|---|---|
| A package with path traversal is quarantined | `test_malicious_archive_corpus` (traversal, drive, UNC, backslash names) | PASS |
| A skill requesting `project.write` cannot write | Package validation rejects `project.write` (`test_capability_and_consistency_rejections`); grant validation rejects it (`test_skill_grants.py`); no package code executes at install (`test_valid_package_loads_declarative_and_never_executes`) | PASS |
| Revocation takes effect on the next request | `test_skill_grants.py::test_expiry_revocation_and_version_switch`; `test_skill_grant_api.py::test_wrong_pointer_expiry_and_revocation_take_effect` | PASS |
| A standard Agent Skills package loads with EIS metadata | `test_valid_package_loads_declarative_and_never_executes` | PASS |

---

## 3. The six acceptance criteria

| # | Criterion | Implementation | Executable evidence | Status |
|---|---|---|---|---|
| 1 | Malicious packages are quarantined safely | Traversal/drive/UNC/backslash rejection via raw names, symlink/special/encrypted rejection, duplicate/case-collision rejection, bomb limits, quarantine-confined extraction | `test_skill_packages.py::test_malicious_archive_corpus`, `::test_quarantine_symlink_swap_fails_closed`, `::test_audit_atomicity_and_broken_chain` | PASS |
| 2 | Reserved capabilities cannot be granted | `RESERVED_CAPABILITIES` checked at package validation and again in `validate_capability_tokens`; `net.egress*` rejected; policy ceiling cannot add reserved tokens | `test_skill_packages.py::test_capability_and_consistency_rejections`; `test_skill_grants.py::test_empty_intersection_and_denied_capability_classes` (`project.write`, `secret.read`, `skill.install`); `test_skill_grant_api.py::test_strict_request_validation_and_policy_default_deny` | PASS |
| 3 | Effective permissions = request ∩ approval ∩ policy | `intersect_capabilities` over package-requested, operator-approved and `policy_ceiling`; executable grants additionally capped by the A5 envelope | `test_skill_grants.py::test_grant_intersection_and_effective_check`, `::test_empty_intersection_and_denied_capability_classes`; `test_skill_grant_api.py::test_executable_grant_requires_a5_envelope` | PASS |
| 4 | Installation never executes package code | Quarantine only inspects/extracts; activation and grants never run package code; executable code runs only through explicit T2 invocation | `test_skill_packages.py::test_valid_package_loads_declarative_and_never_executes` (script present, marker absent); `test_skill_evaluation.py::test_evaluation_is_evidence_only_and_changes_no_state`; `test_skill_activation_approval.py` (no invocation) | PASS |
| 5 | Executable skills require real T2 protection and digest-bound A5 approval | Fail-closed T2 backend with full protection probe; A5 digest binds package/evaluation/profile/permissions/grant state/policy/requester/expiry; activation rechecks and consumes atomically | Hosted `t2-linux`: `test_hosted_linux_real_t2_skill_evaluation`, `test_hosted_linux_real_t2_skill_execution`; `test_skill_activation_approval.py::test_proposal_requires_passed_current_t2_and_records_safe_binding`, `::test_binding_tampering_wrong_principal_replay_and_expiry`, `::test_bound_context_changes_invalidate_approval` | PASS (hosted T2) |
| 6 | Revocation takes effect on next authorization check | `effective_capabilities` re-resolves pointer/package/grant/expiry/ceiling with no cache; pointer deactivation/revocation filtered by `status='active'`; runtime rechecks immediately before execution | `test_skill_grants.py::test_expiry_revocation_and_version_switch`; `test_skill_grant_api.py::test_wrong_pointer_expiry_and_revocation_take_effect`; `test_skill_execution_runtime.py::test_stale_evaluation_profile_pointer_grant_policy_and_approval_fail_closed` | PASS |

Note on criterion 5: real T2 protection can only run on a Linux host with the pinned container
image; the two T2 tests are skipped on Windows and executed by the hosted `t2-linux` CI job.
Hosted evidence for this audit is recorded in the handoff after the final CI run.

---

## 4. Lifecycle, records, rollback, recovery, privacy and built-ins

| Area | Implementation | Evidence | Status |
|---|---|---|---|
| Activation lifecycle (activate/switch/idempotent/deactivate/revoke/reactivate) | `0020_skill_activation`; `activate_skill`/`deactivate_skill`/`revoke_skill`; API ADR-075 | `test_skill_activation.py` (7), `test_skill_activation_api.py` (5) | PASS |
| A5 executable activation lifecycle | `0024_skill_approval_gate`; request/approve/activate-approved/revoke; shared approval store and API decision route | `test_skill_activation_approval.py` (9) | PASS |
| Invocation records | `0023_skill_invocations` append-only start/terminal rows, content-free fields, terminal-requires-start trigger | `test_builtin_skill_invocations.py` (11), invocations route in `test_skill_api.py` | PASS |
| Execution records and crash recovery | `0025_skill_execution_runtime`; orphan reconcile to `execution_unverified`, no auto-retry or duplicate execution | `test_skill_execution_runtime.py::test_audit_failure_broken_chain_and_crash_recovery_never_retry`, `::test_cli_invoke_and_list_are_safe_and_orphans_become_unverified`; invocation interruption/resume tests | PASS |
| Audit rollback | Immediate transactions couple state changes with audit events; failures roll back | `test_skill_activation.py::test_pointer_rollback_on_audit_failure`; `test_skill_grants.py::test_grant_audit_atomicity`; `test_skill_activation_approval.py::test_activation_atomic_audit_failure_broken_chain_and_no_invocation`, `::test_decision_revocation_and_expiry_audit_failure_rolls_back`; `test_skill_grant_api.py::test_broken_chain_and_audit_failure_roll_back_grants` | PASS |
| Privacy | Safe responses/logs only (IDs, hashes, counts, statuses, reason codes); content-free audit payloads; sentinel tests | `test_skill_api.py::test_skill_logs_never_include_sensitive_values`; CLI privacy tests across suites; `test_api_auth.py` | PASS |
| Five built-ins | Pinned two-file packages with SHA-256 hashes; instructions-only, no capabilities | `test_builtin_skill_invocations.py::test_builtin_catalog_is_pinned_validated_and_declarative` | PASS |
| Append-only storage | Triggers on packages, pointers, grants, evaluations, invocations and execution events | Migration tests in each suite (update/delete abort) | PASS |

---

## 5. API surface analysis

Implemented (bearer token, loopback only):

- GET `/api/v1/skills/builtins`, `/packages`, `/packages/{package_id}`, `/pointers`,
  `/evaluations`, `/invocations`, `/executions`
- POST `/api/v1/skills/activate`, `/{skill_name}/deactivate`, `/{skill_name}/revoke`,
  `/grant`, `/revoke-grant`, `/revoke-grant/{grant_id}`

No M4 requirement mandates a specific HTTP operation beyond a bounded CLI/API surface. The
M4 acceptance criteria are all satisfiable through CLI and are additionally covered by the
API mutation routes above. The following are **optional future operations**, not M4
requirements:

- grant listing/detail and `effective` check over HTTP (deliberately CLI-only today);
- A5 activation request/decision over a dedicated skill route (decision already exists on the
  shared approvals route; request/activation stay CLI);
- evaluation, invocation, upload or executable-activation routes (deliberately absent);
- the remaining planned `/skills` surface in the API specification: package upload
  (`POST /skills/install`), skill detail and version list, re-validation, rollback and
  execution metrics (`GET /skills`, `/skills/{name}`, `/skills/{name}/versions`,
  `/skills/{name}/validate`, `/skills/{name}/rollback`, `/skills/{name}/executions`).
  Rollback and metrics are evolution concerns (M8); upload is intentionally CLI-only.
- project-scoped activation/approval routes (see §6).

Adding any of these would require its own ADR, strict schemas, policy/audit gates and tests.

---

## 6. Project-scoped activation

The M4 roadmap has no explicit project-scoped activation requirement. ADR-073 records the
scope decision: `skill.install` is a user-delegated action on `skill:<name>@<version>` with no
project dimension, and there is one global pointer per skill name. Project access for
executable invocation is expressed through existing exact policy resources
(`project:<id>` plus a `project.read` grant), not through per-project pointers.

Conclusion: **not an M4 requirement; future extension.** If adopted, it requires a policy
resource scope and per-project pointer model (ADR-073 already states this), not a relaxation
of the A5 gate.

---

## 7. M8 items kept out of M4

Per the roadmap (`M4 → M8` dependency), these remain under **M8 Controlled Skill Evolution**:
skill improvement proposals, evaluation-driven evolution, activation/rollback of improved
versions, and outcome metrics. M4 provides the substrate (evaluation evidence, grants,
pointers, invocation/execution records) but does not implement evolution or outcome metrics.

---

## 8. Design notes and residual risks

- The API grant/revoke gate accepts a recorded allow for the authenticated `user` principal or, for CLI compatibility, `agent:operator`. Both represent the single local human/agent authority. A deployment that wants API mutations to require an explicit `user` rule should omit `agent:operator` from `skill.grant_capability`.
- Executable invocation requires the consumed A5 activation approval to be unexpired at invocation time. After it expires, a new A5 activation cycle is required. This is documented, tested fail-closed behavior, not an implicit retry.
- `effective_capabilities` fails closed to the empty set on any inconsistency; executable invocation adds exact package ID/version, approval-expiry and policy rechecks immediately before execution.
- Grant listing/detail and `effective` checks are CLI-only, so HTTP clients cannot inspect grants beyond the mutation responses.
- Agent Skills compatibility is the documented strict subset (`name`, `description`, `license`, `compatibility`). Frontmatter that could widen authority (`allowed-tools`, `tools`, `permissions`, `capabilities`) is deliberately rejected with `security_field_rejected`; EIS capabilities come only from the validated manifest and explicit policy-gated grants (ADR-068).

## 9. External operator requirements (not software acceptance)

- GitHub branch protection for `main` remains unverified (admin action).
- Real S3 Object Lock audit-anchor bucket provisioning/retention verification remains pending
  (see ADR-048/ADR anchor docs; mocked adapter only).
- macOS hosted runners are subject to intermittent capacity cancellations; green CI may
  require reruns.

---

## 10. Declaration

Every required M4 software criterion in §2 and §3 has implementation and executable
verification evidence, including hosted Linux T2 evidence for executable skills.
**M4 software acceptance: PASSED.** External operator requirements in §8 remain open and are
not software failures. Optional extensions in §5 and §6 are future work, and evolution/metrics
belong to M8.
