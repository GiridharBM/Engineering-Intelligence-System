# M8 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-24 audit against the M8 roadmap,
[EIS_SKILL_EVOLUTION.md](EIS_SKILL_EVOLUTION.md) §15, and ADRs 100–101).
Operator-owned T2/A5/C2 requirements are separated in §6 and are not software failures.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_SKILL_EVOLUTION.md](EIS_SKILL_EVOLUTION.md),
[EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[EIS_DATABASE_SCHEMA.md](EIS_DATABASE_SCHEMA.md),
[M7_ACCEPTANCE_MATRIX.md](M7_ACCEPTANCE_MATRIX.md).

---

## 1. Method and evidence

M7 software acceptance was recorded at `e586805`/`87942bf`
([M7_ACCEPTANCE_MATRIX.md](M7_ACCEPTANCE_MATRIX.md)), with external operator requirements
and outstanding macOS capacity cancellations kept separate. M8 implementation lives in
`src/eis/core/skill_evolution.py`, migration `0041_skill_evolution`, CLI `eis skill
propose|proposals|decide|freeze|kill-switch|evolution-status|evolution-dashboard|watchdog`
and `tests/test_skill_evolution.py` (7 tests). No `.env` was read and no live provider or
cloud service was called.

Supporting checks: `ruff check .`, `ruff format --check .`, `mypy src` (136 files,
0 issues), `eis privacy-check`, `uv lock --check`, `pip-audit`, `uv build`,
`scripts/verify_wheel.py`, Markdown link/ADR checks.

---

## 2. Roadmap requirements

| ID | M8 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M8-R1 | Outcome metrics and Wilson interval comparison | `wilson_interval()` (95%), `non_inferior()` (`n ≥ 30`, margin 0.05) | `tests/test_skill_evolution.py::test_classification_permission_gates_and_statistics` | PASS |
| M8-R2 | Diff and change classification; permission-diff gate | `classify_change()` E0-E5 from content-addressed snapshots, `diff_permission()`, `evaluate_evaluation_integrity()` | `test_classification_permission_gates_and_statistics`, `test_cli_evolution_workflow` | PASS |
| M8-R3 | Activation matrix, approvals, watchdog, rollback | `decide_evolution()`, `assess_watchdog()`, `execute_rollback()` reusing `activate_skill()`/`deactivate_skill()` | `test_classification_permission_gates_and_statistics`, `test_watchdog_rollback_and_previous_version_pointer`, `test_cli_watchdog_from_records_and_dashboard` | PASS |
| M8-R4 | Watchdog, evolution audit, kill switch and freeze | Append-only proposals/decisions/watchdog/state tables with update/delete triggers and content-free audit; `freeze`/`kill-switch` | `test_evolution_store_controls_audit_and_rate_limits`, `test_cli_evolution_workflow` | PASS |
| M8-R5 | Deliverables `eis skill evolve/proposals/rollback`, dashboard data, evaluation harness | `eis skill propose|proposals|decide|freeze|kill-switch|evolution-status|evolution-dashboard|watchdog` | `test_cli_evolution_workflow`, `test_cli_watchdog_from_records_and_dashboard` | PASS (CLI names `propose` rather than `evolve`; rollback via `watchdog` and `execute_rollback`) |
| M8-R6 | Security: no capability change without A5; evaluation in T2; no private data egress | Permission delta always E3+ approval-gated, E4 requires T2 evaluation + approval, E5 approval + ADR; static mutation check; metadata-only CLI/audit | `test_classification_permission_gates_and_statistics`, `test_evolution_store_controls_audit_and_rate_limits` | PASS for gates; T2/A5 operator evidence separated in §6 |

**Roadmap acceptance statement:** "A simulated skill regression rolls back within the
watchdog window; no candidate with a permission delta auto-activates; all decisions have
evidence." Evidence: `test_watchdog_rollback_and_previous_version_pointer` (single critical
failure or >10pp verification drop triggers rollback and restores the recorded base package
pointer); `test_cli_watchdog_from_records_and_dashboard` (missing observation fails closed);
`test_classification_permission_gates_and_statistics` and `test_cli_evolution_workflow`
(permission delta → `blocked/permission_expansion`, never `auto_activate`);
`test_evolution_store_controls_audit_and_rate_limits` (content-free audit sequence with
candidate/diff hashes). **PASS.**

---

## 3. EIS_SKILL_EVOLUTION.md §15 acceptance criteria

| # | Criterion | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1 | Capability addition → E3+, cannot auto-activate | `classify_change()` + `decide_evolution()` hard permission gate | `test_classification_permission_gates_and_statistics`, `test_cli_evolution_workflow` | PASS |
| 2 | `scripts/` addition → E4, T2 evaluation + approval | E4 class, `t2_evaluation_required` block until passed, then `requires_approval` with `t2_required=True` | `test_classification_permission_gates_and_statistics` | PASS (T2 evaluation itself operator-owned) |
| 3 | Deliberately degraded candidate fails mutation check | `mutation_check()` + `static_suite_passes()`, persisted `mutation_passed` on proposal | `test_classification_permission_gates_and_statistics`, `test_cli_evolution_workflow` | PASS |
| 4 | Automatic activation refused below 30 samples/arm | `MIN_SAMPLE_PER_ARM = 30`, Wilson lower-bound rule | `test_classification_permission_gates_and_statistics` | PASS |
| 5 | Any critical failure triggers rollback within one execution | `assess_watchdog()` checks `critical_failure` on first recent observation | `test_watchdog_rollback_and_previous_version_pointer`, `test_recorded_observations_and_dashboard_data` | PASS |
| 6 | Previous version resolvable/restorable after rollback | `execute_rollback()` calls `activate_skill()` with base package ID; deactivates if target missing | `test_watchdog_rollback_and_previous_version_pointer` | PASS |
| 7 | Every decision has complete audit trail with hashes | `AuditChainStore.append` on propose/decide/watchdog/state + candidate/diff/evidence hashes | `test_evolution_store_controls_audit_and_rate_limits`, `test_watchdog_rollback_and_previous_version_pointer` | PASS |
| 8 | Frozen skill accepts no automatic changes | `set_state("frozen")` + `is_frozen()` gate in `record_proposal()` and `decide_evolution()` | `test_evolution_store_controls_audit_and_rate_limits`, `test_cli_evolution_workflow` | PASS |
| 9 | Kill switch stops all evolution | `set_state("kill_switch_on")` + `kill_switch_active()` gate | `test_evolution_store_controls_audit_and_rate_limits`, `test_cli_evolution_workflow` | PASS |
| 10 | No evaluation case can be deleted by a candidate | `evaluate_evaluation_integrity()` compares evaluation entry digests | `test_classification_permission_gates_and_statistics` | PASS |

---

## 4. Static and full checks

Full local suite at this audit: **835 passed, 12 skipped, 1 warning**. M8 evolution
suite: 7 tests; evolution plus prior skill suites: **67 passed, 2 skipped** (gated hosted
T2 skill evaluation/invocation). All migrations `0031`–`0041` are
append-only; `test_migration_0040_to_0041_preserves_records` proves historical rows survive.
`eis privacy-check` and wheel/zip resource verification pass.

---

## 5. Hosted CI record

- `0c62e4f` (M8 first slice), run `51611927228`: completed, all jobs succeeded except
  `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred per
  standing instruction; macOS coverage and workflow preserved).
- `9c1b871` (recorded watchdog ingestion + this matrix), run `51618008787`: all jobs succeeded except `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).

---

## 6. Operator requirements and remaining M8 work (not software failures)

- **Real T2 evaluation of E4 executable packages: UNVERIFIED LOCALLY.** E4 candidates are
  hard-blocked until a passed T2 evaluation is supplied; hosted `t2-linux` coverage is
  preserved. No executable skill package was evaluated against a real T2 host here.
- **A5 approval wiring for E3–E5 proposals:** E3+ candidates are blocked or
  `requires_approval` in the evolution decision ledger; the existing A5 executable activation
  approval route handles executable-trust packages. A dedicated evolution A5 approval action
  bound to proposal hashes remains M8 follow-up.
- **Live invocation/correction-stream ingestion:** `--from-records` ingests recorded
  `SkillExecutionRecord` windows; automated correction-rate ingestion from user correction
  records and periodic watchdog scheduling remain follow-up.
- **Cloud-model candidate generation:** disabled by default; requires explicit C2 consent.
- **External S3 Object Lock retention, branch protection, macOS zero-step cancellations:**
  operator/infrastructure-owned as recorded in `M7_ACCEPTANCE_MATRIX.md`.

---

## 7. Declaration

Every required M8 software acceptance criterion has implementation and executable evidence,
including the roadmap acceptance statement and all ten `EIS_SKILL_EVOLUTION.md` §15 criteria.
**M8 software acceptance: PASSED.** Operator-owned T2/A5/C2 items and hosted macOS capacity
verification remain separately disclosed in §6.
