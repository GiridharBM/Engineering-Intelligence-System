# M5 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-22 audit against ADRs 077–082).
Hosted verification details are recorded separately in §10. Dashboard/UI work is M10.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_AGENT_ARCHITECTURE.md](EIS_AGENT_ARCHITECTURE.md),
[EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md),
[M4_ACCEPTANCE_MATRIX.md](M4_ACCEPTANCE_MATRIX.md)

---

## 1. Method

Each M5 roadmap requirement and specialist-agent acceptance criterion was traced to
(1) its ADR, (2) the migration/service/CLI/API code that implements it, and (3) at least one
executable test that fails if the requirement is removed. M5 code lives in
`src/eis/core/specialists.py`, `delegation.py`, `synthesis.py`, `evidence.py`,
`specialist_review.py`, `task_links.py`, `review_records.py`, `timeline.py`, the matching
`src/eis/storage` modules, and migrations `0026`–`0029`. M5 test files:
`tests/test_specialists.py` (12), `tests/test_specialist_delegation.py` (9),
`tests/test_synthesis.py` (9), `tests/test_specialist_review.py` (13),
`tests/test_review_timeline.py` (7) — 50 tests.

No `.env` was read and no live provider or cloud call was made; all model paths use fake
providers.

---

## 2. Roadmap requirements

| ID | M5 roadmap requirement | Implementation | Verification evidence | Status |
|---|---|---|---|---|
| M5-R1 | Role registry and ceilings | `specialists.py`: six immutable versioned roles, `ROLE_REGISTRY`, `RoleLimits` | `test_specialists.py::test_all_six_role_configurations_validate`, `::test_unknown_roles_and_wildcards_are_rejected` | PASS |
| M5-R2 | Delegation protocol | `DelegationRequest`/`DelegationResult` strict contracts | `test_specialists.py::test_delegation_request_strict_contract_and_depth`, `::test_result_claims_require_evidence_or_are_marked_hypothetical` | PASS |
| M5-R3 | Specialist prompts/policies | Bounded role instructions + advisory guidance in runtime messages; `agent:eis.<role>` principal | `test_specialists.py::test_role_task_uses_shared_gateway_and_keeps_audit_private`, `::test_prompt_injection_cannot_change_role_definition` | PASS |
| M5-R4 | Output envelope validation | `parse_delegation_result` + `validate_delegation_result` | `test_specialists.py::test_oversized_and_malformed_outputs_fail_safely`, `::test_usage_and_child_budgets_are_enforced` | PASS |
| M5-R5 | Conflict resolution (preserve, never force) | `synthesis.py` conflict/dissent records; timeline presentation | `test_synthesis.py::test_conflicting_specialists_preserve_dissent_and_provenance`, `test_review_timeline.py::test_conflicts_hypotheses_and_dissent_remain_visible` | PASS |
| M5-R6 | Evidence aggregation | `rebuild_synthesis_aggregate`, `LocalEvidenceResolver` | `test_synthesis.py::test_duplicate_evidence_is_merged_deterministically`, `test_review_timeline.py::test_task_isolation_and_unauthorized_evidence` | PASS |
| M5-R7 | All six roles defined | Debugging, Security, Testing, Architecture, Release, Knowledge | `test_specialists.py::test_all_six_role_configurations_validate` | PASS |
| M5-R8 | Delegation persistence | Migrations `0026`/`0027`/`0028`/`0029`; append-only events, results, links, review decisions | `test_specialist_delegation.py::test_audit_failure_restart_and_interrupted_recovery`, `test_specialist_review.py::test_task_links_survive_restart_and_reject_cross_task` | PASS |
| M5-R9 | UI timeline | Not implemented: this repository has no frontend | Recorded under M10 in §8 | M10 |
| M5-R10 | `eis ask --role debugging` | CLI role commands + `ask --role` | `test_specialists.py::test_cli_role_commands_and_ask_role_selection` | PASS |
| M5-R11 | Automatic delegation (opt-in) | `eis ask --delegate` at the plan human-review boundary | `test_specialist_review.py::test_debugging_task_delegates_validates_evidence_and_synthesizes`, `::test_disabled_delegation_preserves_existing_task_behavior` | PASS |
| M5-R12 | Six role configs and typed outputs | `ROLE_REGISTRY` + typed contracts | `test_specialists.py::test_all_six_role_configurations_validate` | PASS |

Roadmap tests:

| Roadmap test | Evidence | Status |
|---|---|---|
| Ceiling escape attempts | `test_specialists.py::test_capability_escalation_and_reserved_permissions_are_denied`, `::test_policy_ceiling_is_intersected_per_capability`; `test_specialist_delegation.py::test_permission_escalation_and_depth_are_denied` | PASS |
| Delegation depth | `test_specialists.py::test_delegation_request_strict_contract_and_depth`; `test_specialist_delegation.py::test_permission_escalation_and_depth_are_denied`; `test_specialist_review.py::test_depth_violation_denied` | PASS |
| Fact without evidence rejection | `test_specialists.py::test_result_claims_require_evidence_or_are_marked_hypothetical`; `test_specialist_delegation.py::test_invalid_output_missing_evidence_injection_and_dissent` | PASS |
| Dissent recorded | `test_synthesis.py::test_conflicting_specialists_preserve_dissent_and_provenance`; `test_review_timeline.py::test_conflicts_hypotheses_and_dissent_remain_visible` | PASS |
| Budget enforcement | `test_specialists.py::test_usage_and_child_budgets_are_enforced`; `test_specialist_delegation.py::test_deadline_and_token_budget_violations`; `test_specialist_review.py::test_partial_failure_and_review_budget` | PASS |
| Role-specific golden cases | `test_specialist_review.py::test_role_selection_golden_cases_order_and_budget` covers selection for all six; `::test_debugging_task_delegates_validates_evidence_and_synthesizes` is the end-to-end debugging golden case. Role-specific execution workflows for the other five remain roadmap follow-ups. | PASS (scope) |
| Security: shared gateway, no expansion | `test_specialists.py::test_role_task_uses_shared_gateway_and_keeps_audit_private`; `test_specialist_delegation.py::test_policy_and_consent_denial_before_provider` | PASS |
| Prompt injection corpus per role | Shared injection tests: `test_specialists.py::test_prompt_injection_cannot_change_role_definition`, `test_specialist_delegation.py::test_invalid_output_missing_evidence_injection_and_dissent`, `test_specialist_review.py::test_prompt_injection_cannot_change_role_definitions`. Not a per-role corpus. | PARTIAL (documented) |

**Roadmap acceptance statement:** "A debugging task delegates, returns ranked hypotheses with
discriminating checks, and the primary synthesises without hiding disagreements."
Evidence: `test_specialist_review.py::test_debugging_task_delegates_validates_evidence_and_synthesizes`
(task → plan → delegation → authorized evidence → synthesis → `PlanOutcome` with ranked
hypotheses and checks), plus the conflict-preservation tests above. **PASS.**

---

## 3. Role coverage

| Role | Config/ceiling | Deterministic selection | Shared execution path |
|---|---|---|---|
| Debugging | `test_all_six_role_configurations_validate` | golden case + end-to-end review | end-to-end review test |
| Security | same | golden case; multi-role precedence test | shared `run_delegation`; partial-failure test |
| Testing | same | golden case | shared path |
| Architecture | same | golden case | shared path |
| Release | same | golden case | shared path |
| Knowledge | same | golden case | shared path |

Selection is goal-only, whole-word, case-insensitive, fixed precedence
(debugging → security → testing → architecture → release → knowledge), keeps every match up
to a hard cap of three, and reviews all matches without averaging. Ambiguity and truncation
are asserted in `test_role_selection_golden_cases_order_and_budget`.

---

## 4. Security and failure criteria

| Criterion | Evidence | Status |
|---|---|---|
| Permission escalation denied | `test_specialists.py::test_capability_escalation_and_reserved_permissions_are_denied`; `test_specialist_delegation.py::test_permission_escalation_and_depth_are_denied` | PASS |
| Reserved permissions denied | same | PASS |
| Unauthorized evidence | `test_specialist_review.py::test_unknown_evidence_and_permission_denial_fail_closed`; `test_review_timeline.py::test_task_isolation_and_unauthorized_evidence` | PASS |
| Prompt injection cannot change roles/permissions | `test_specialists.py::test_prompt_injection_cannot_change_role_definition`; `test_specialist_review.py::test_prompt_injection_cannot_change_role_definitions` | PASS |
| Policy denial before provider | `test_specialist_delegation.py::test_policy_and_consent_denial_before_provider`; `test_synthesis.py::test_policy_consent_and_budget_denials` | PASS |
| Consent denial before provider | same | PASS |
| Malformed/oversized outputs fail safely | `test_specialists.py::test_oversized_and_malformed_outputs_fail_safely`; `test_synthesis.py::test_unknown_evidence_mismatched_ids_tampered_and_unsupported_fail` | PASS |
| No duplicate provider calls | `test_specialist_delegation.py::test_cancellation_records_terminal_without_duplicate_call`, `::test_audit_failure_restart_and_interrupted_recovery`; `test_synthesis.py::test_restart_interrupted_and_repeated_requests`; `test_specialist_review.py::test_restart_orphan_and_audit_failure_do_not_duplicate`, `::test_cancellation_preserves_completed_work`, `::test_link_audit_failure_rolls_back_without_duplicate_calls` | PASS |
| Audit failure blocks/rolls back state | `test_specialist_delegation.py::test_audit_failure_restart_and_interrupted_recovery`; `test_synthesis.py::test_audit_failure_rolls_back_synthesis`; `test_specialists.py::test_audit_failure_blocks_role_task_creation`; `test_specialist_review.py::test_link_audit_failure_rolls_back_without_duplicate_calls` | PASS |
| Privacy (no prompts/raw output/secrets in audit or default output) | `test_specialists.py::test_role_task_uses_shared_gateway_and_keeps_audit_private`; `test_specialist_delegation.py::test_cli_delegation_run_status_list_recover_privacy`; `test_synthesis.py::test_cli_synthesis_privacy_and_narrow_commands`; `test_specialist_review.py::test_cli_ask_delegate_and_task_status_are_safe`; `test_review_timeline.py::test_api_timeline_is_authenticated_strict_and_private`, `::test_cli_timeline_default_output_is_private` | PASS |

---

## 5. Timeline criteria

| Criterion | Evidence | Status |
|---|---|---|
| Chronological ordering and stable pagination | `test_review_timeline.py::test_timeline_ordering_stable_pagination_restart_and_read_only` | PASS |
| Task isolation and unauthorized evidence rejection | `::test_task_isolation_and_unauthorized_evidence` | PASS |
| Conflicting hypotheses and dissent visible | `::test_conflicts_hypotheses_and_dissent_remain_visible` | PASS |
| Partial failure, cancellation, interrupted, missing records | `::test_partial_failure_cancellation_interrupted_and_missing_records` (includes the regression that an orphaned synthesis start shows `interrupted`/`awaiting_recovery`) | PASS |
| Restart persistence and read-only behavior | `::test_timeline_ordering_stable_pagination_restart_and_read_only` (table counts and audit head unchanged) | PASS |
| Invalid IDs, cursors and limits | `::test_invalid_ids_cursors_and_limits`; API strict checks in `::test_api_timeline_is_authenticated_strict_and_private` | PASS |
| No private text/secrets in responses, logs or errors | `::test_api_timeline_is_authenticated_strict_and_private`, `::test_cli_timeline_default_output_is_private` | PASS |
| Existing M5 behavior intact | Focused M5 regression selection (84 passed) and the full suite | PASS |

---

## 6. API surface

Implemented: `GET /api/v1/tasks/{task_id}/review-timeline` (bearer, loopback, strict
`limit`/`cursor`, HMAC-signed task-bound cursor, 1–50 page size, safe 404/422). All M5
mutation surfaces remain CLI-only or the previously delivered task/approval routes. No new
M5 API operation is required by the roadmap.

---

## 7. External/operator items

- GitHub branch protection remains an admin verification item.
- Real S3 Object Lock retention remains an operator item (M1).
- macOS hosted runner capacity has been intermittently cancelling jobs before any step runs
  (§10).

---

## 8. M10 items

Dashboard and UI timeline visualization are M10 work. This repository has no frontend; the
timeline is exposed through the API and the CLI only. The M10 dashboard should consume the
existing read-only endpoint rather than introducing new state.

---

## 9. Declaration

Every required M5 software criterion has implementation and executable verification
evidence, including the roadmap acceptance statement. **M5 software acceptance: PASSED.**
Milestone completion remains an owner decision, and outstanding hosted verification is
recorded honestly in §10.

---

## 10. Hosted verification

- Feature commit `b3b3733` (review timeline): run `51008278505` reached **13/13 jobs
  success on attempt 3**, including Ubuntu/Windows/macOS 3.11/3.12, the real T2 Linux job and
  the serve smoke job.
- Final commit `6bdf18b` (handoff only, one Markdown line): run `51015620592` was retried four
  times; both `test (macos-latest, 3.11|3.12)` jobs were **cancelled by runner capacity with
  zero steps** on every attempt. All other 11 jobs passed. This is a GitHub macOS runner
  outage, not a test failure, and the same code passed the macOS jobs on the feature commit.
  Outstanding verification: macOS jobs for `6bdf18b` once capacity is available.
- Later audit commits have their own runs recorded in the handoff; no empty commits or
  repeated pushes were made solely to obtain green CI.
