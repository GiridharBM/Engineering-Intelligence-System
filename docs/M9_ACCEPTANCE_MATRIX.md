# M9 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-24 audit against the M9 roadmap,
ADRs 100–102, and `tests/test_automation.py`). Operator-owned A3 write-approval wiring,
real external trigger sources and continuous daemon operation are separated in §5.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[EIS_DATABASE_SCHEMA.md](EIS_DATABASE_SCHEMA.md),
[M8_ACCEPTANCE_MATRIX.md](M8_ACCEPTANCE_MATRIX.md).

---

## 1. Method and evidence

M8 software acceptance was recorded at `9c1b871`
([M8_ACCEPTANCE_MATRIX.md](M8_ACCEPTANCE_MATRIX.md)). M9 implementation lives in
`src/eis/core/automation.py`, migration `0042_automation_jobs`, CLI `eis job|worker` and
`tests/test_automation.py` (7 tests). No `.env` was read and no live provider or cloud
service was called.

---

## 2. Roadmap requirements

| ID | M9 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M9-R1 | Job model and worker | Append-only `automation_jobs`, `automation_job_state`, `automation_run_keys`, `automation_runs`, `automation_notifications`; `AutomationStore` / `AutomationWorker` | `tests/test_automation.py` (7) | PASS |
| M9-R2 | Cron and event triggers | Bounded 5-field UTC cron + interval evaluation; `eis job trigger <name> --event <key>` with `event:` idempotency keys | `test_schedule_evaluation_and_backoff`, `test_event_triggers_templates_and_approval_resume`, `test_cli_templates_events_and_resume` | PASS |
| M9-R3 | Retry/backoff/dead-letter and lease recovery | Exponential backoff (60s base, 1h cap), `claim_retry`, `dead_letter`, `recover_expired_leases` on expired running leases | `test_worker_daily_scan_restart_duplicate_suppression_and_approval_pause`, `test_retry_backoff_dead_letter_policy_and_append_only` | PASS |
| M9-R4 | Approval pause/resume; no auto-approval | `write` actions always `paused_for_approval` before any executor; `resume_paused` refuses `write` (`resume_requires_a3_approval`) and re-queues non-write runs under least capability | `test_worker_daily_scan_restart_duplicate_suppression_and_approval_pause`, `test_event_triggers_templates_and_approval_resume` | PASS |
| M9-R5 | Automation definitions and templates | `AUTOMATION_TEMPLATES` (`nightly-scan`, `project-health`, `pre-release-readiness`), `eis job templates|apply|define|pause|resume|list|runs|notifications` | `test_cli_job_and_worker`, `test_cli_templates_events_and_resume` | PASS |
| M9-R6 | Run records and local-only notifications | Content-free audit-linked append-only run transition events and `automation_notifications`; metadata-only CLI output | `test_retry_backoff_dead_letter_policy_and_append_only`, `test_cli_job_and_worker` | PASS |
| M9-R7 | Security: least capability, network denied by default, consequential steps pause | Default-deny `automation.run` policy gate; bundled executor is a read-only local verification-evidence metadata check (no scanner launch, writes or network); `write` pause | `test_retry_backoff_dead_letter_policy_and_append_only`, `test_cli_job_and_worker` | PASS |

**Roadmap acceptance statement:** "A nightly scan job survives a worker restart, produces
one run record, and pauses for approval before any write." Evidence:
`test_worker_daily_scan_restart_duplicate_suppression_and_approval_pause` defines
`nightly-scan`, verifies one run per slot across repeated worker ticks, simulates a killed
worker via an expired lease (`recovered` + re-claimable), and shows `nightly-write` pauses
with `paused_for_approval` before the executor is called;
`test_event_triggers_templates_and_approval_resume` proves `resume_requires_a3_approval`
for write actions. **PASS.**

---

## 3. Static and full checks

Full local suite at this audit: **842 passed, 12 skipped, 1 warning**. Automation focused
suite: 7 tests; automation + evolution + storage + report focused selection: **33 passed**. `ruff check .`, `ruff format --check .`, `mypy src` (138 files, 0 issues),
`eis privacy-check`, `uv lock --check`, `pip-audit`, `uv build`, wheel verification,
Markdown link and ADR checks all pass. Migration `0041`->`0042` preserves prior records.

---

## 4. Hosted CI record

- `11ad48b` (M9 first slice), run `51624547204`: completed, all jobs succeeded except
  `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred per
  standing instruction; macOS coverage preserved).
- `ce91fa0` (event triggers + this matrix), run `51629543480`: all jobs succeeded except `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved).

---

## 5. Operator requirements and remaining M9 work (not software failures)

- **A3 approval wiring for consequential write runs:** write runs pause and cannot be
  auto-resumed; connecting `paused_for_approval` to a digest-bound `ApprovalStore` A3
  approval and executing the approved write under least capability remains follow-up.
- **Real scheduled scanner invocation:** the bundled worker performs a read-only local
  evidence check; invoking approved scanner binaries through `ExecutionGateway` on a
  schedule requires operator-configured scanner identities and T2 infrastructure.
- **Continuous worker daemon:** `eis worker --continuous` fails closed; external
  scheduling of one bounded `eis worker` pass is an operator responsibility.
- **External event sources / correction-stream triggers:** `eis job trigger` provides an
  idempotent local entry point; external webhook/event adapters are not included.
- **macOS zero-step cancellations:** infrastructure-owned, recorded in prior matrices.

---

## 6. Declaration

Every required M9 software acceptance criterion has implementation and executable evidence,
including the roadmap acceptance statement. **M9 software acceptance: PASSED.** Operator
A3 write-approval wiring, real scanner scheduling, continuous daemon execution and hosted
macOS capacity verification remain separately disclosed in §5/§4.
