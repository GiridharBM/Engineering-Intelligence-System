# M6 Security and Execution Hardening Baseline

Status: **four slices implemented** (2026-12-22): bounded local integrity monitor
(ADR-083), verified SQLite backup/restore (ADR-084), centralized egress authorization
with a content-free ledger (ADR-085) hardened T1 process-tree termination (ADR-086), consistent approval review (ADR-087) and incident-response runbook plus isolated restore drills (ADR-088). **M6 software acceptance is passed** per [M6_ACCEPTANCE_MATRIX.md](M6_ACCEPTANCE_MATRIX.md); operator requirements and macOS runner cancellations are recorded separately. This document inventories the controls that already exist
and the gaps that remain, with code and test evidence.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md),
[M1_ACCEPTANCE_MATRIX.md](M1_ACCEPTANCE_MATRIX.md),
[M4_ACCEPTANCE_MATRIX.md](M4_ACCEPTANCE_MATRIX.md),
[M5_ACCEPTANCE_MATRIX.md](M5_ACCEPTANCE_MATRIX.md)

---

## 1. Existing controls

| Control | Implementation | Evidence | Remaining gap |
|---|---|---|---|
| T2 Linux container isolation | `src/eis/core/sandbox.py`, `skill_evaluation.py`, `skill_runtime.py` | `tests/test_t2_sandbox.py`; hosted `T2 Linux container (real backend)` job | T2 unavailable on Windows; point-in-time runner evidence, not a compromised-runner/kernel defence |
| T1 bounded execution | `src/eis/core/execution.py`, sandbox backend | `tests/test_approval_execution.py`, `tests/test_runtime.py`, `tests/test_process_control.py` | T1 is not a Windows security boundary (ADR-009); Windows tree control depends on Job Objects |
| Digest-bound approvals (A3/A4/A5) | `src/eis/storage/approvals.py`, `src/eis/core/execution.py`, shared approvals API | `tests/test_api_approvals.py`, `tests/test_approval_execution.py`, `tests/test_skill_activation_approval.py` | Approval UX remains partial |
| Hash-chained audit log | `src/eis/core/audit_chain.py`, `src/eis/storage/audit_chain.py` | Chain tests across the suite | Verification was write-time only; now also an explicit read-only monitor |
| External anchor adapter | `src/eis/core/audit_anchor.py`, `audit_anchor_s3.py`, `eis anchor` CLI | `tests/test_audit_anchor.py`, `tests/test_audit_anchor_s3.py`, `tests/test_anchor_cli.py` | No real bucket provisioned or independently verified; external verification reports unavailable |
| Provider egress redaction and audit | `src/eis/core/audit.py`, `model_gateway.py`, `redaction.py` | Provider/gateway tests; hosted `privacy` job | Redaction remains defence in depth |
| Centralized egress authorization and ledger | `src/eis/core/egress.py`, `src/eis/storage/egress_ledger.py`, migration `0030`, `eis egress` CLI | `tests/test_egress.py`, `tests/test_pam_adapter.py` | No egress UI; operator must add `egress.connect` policy rules |
| Project-write backups | `ExecutionGateway` backup directory | `tests/test_approval_execution.py` | Covered by the verified backup/restore slice below |
| Privacy guard | `eis privacy-check` | Hosted `privacy` job | Pattern-based; defence in depth only |
| Integrity monitor (this slice) | `src/eis/core/integrity.py`, gating in CLI/API approval paths | `tests/test_integrity.py` | See §2 limits |
| Verified backup/restore and drill | `src/eis/core/backup.py`, `eis backup create|verify|restore|drill`, `docs/INCIDENT_RESPONSE_RUNBOOK.md` | `tests/test_backup_restore.py` | Monthly drill execution and the external anchor remain operator items |

---

## 2. Integrity monitor (ADR-083)

`eis.core.integrity.check_integrity(database, deep=..., anchor_service=...)` is read-only and
bounded. It reports only statuses, counts, sequence numbers and fixed codes.

Checked always:
- Audit chain: recomputed event hashes, contiguous sequence from 1, previous-hash/genesis
  binding (reusing the existing verifier).
- Required cross-record references: delegation/synthesis terminals without starts, missing
  parent tasks, validated results without a matching terminal hash, task links whose target
  does not belong to the task, review records without tasks, approvals without policy
  decisions, grants without packages.

Checked on request:
- `--deep`: SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check`.
- `--anchor`: the latest recorded anchor receipt is verified through the explicitly
  configured backend. States: `not_configured`, `unavailable`, `verified`, `mismatch`,
  `failed`.

Not checked / honest limits:
- A valid chain prefix cannot prove tail truncation. Without an external receipt the
  monitor reports `external_anchor_not_configured` instead of claiming detection.
- It does not repair, truncate or rewrite anything, and does not scan file contents,
  quarantine data or provider state.
- Database corruption is reported as a safe unreadable code, never as raw SQLite text.

Gating: `require_integrity` runs before approval grant/reject/execute in the CLI and before
the approval decision/execute API routes. Failures return `integrity_check_failed`
(HTTP 503 on the API) before any side effect.

---

## 3. Backup contents and privacy

`eis backup create` captures the SQLite database and only the EIS-managed artifacts registered by existing storage contracts. **Backups may contain private incident text, prompts, approvals, project paths and other local data** and must be protected like the live data directory. The operator configuration directory (which may hold the API token or a `.env` file), credentials and arbitrary project roots are never included. CLI output contains no paths or content.

## 4. Remaining M6 work

- Provision and independently verify a real external anchor backend (operator item).
- Monthly restore drill executed by the operator (tooling exists in ADR-084).
- Egress operator UX/UI beyond `eis egress status|ledger` (implemented: centralized authorization and ledger, ADR-085).
- Incident-response runbook.
- Windows limitation warnings in CLI/operator surfaces.
- Broader approval UX (CLI/API).
- Full M6 acceptance matrix when the remaining slices are implemented.
