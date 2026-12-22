# M6 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-22 audit against ADRs 083–088 and the M6
roadmap). Operator-only requirements are recorded separately in §9 and are not software
failures. macOS runner cancellations are recorded separately in §10.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[M6_SECURITY_BASELINE.md](M6_SECURITY_BASELINE.md),
[INCIDENT_RESPONSE_RUNBOOK.md](INCIDENT_RESPONSE_RUNBOOK.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md),
[M1_ACCEPTANCE_MATRIX.md](M1_ACCEPTANCE_MATRIX.md),
[M4_ACCEPTANCE_MATRIX.md](M4_ACCEPTANCE_MATRIX.md),
[M5_ACCEPTANCE_MATRIX.md](M5_ACCEPTANCE_MATRIX.md)

---

## 1. Method

Each M6 roadmap requirement and security acceptance criterion was traced to its ADR
(083–088), the code that implements it and an executable test. M6 implementation lives in
`src/eis/core/integrity.py`, `backup.py`, `egress.py`, `execution.py`, `approval_review.py`,
`src/eis/storage/egress_ledger.py`, migrations `0030` (egress ledger), the T2 backend
(`sandbox.py`) and CLI/API wiring. No `.env` was read and no live provider or cloud call was
made.

Counts: `tests/test_t2_sandbox.py` 11, `tests/test_process_control.py` 6,
`tests/test_egress.py` 16, `tests/test_integrity.py` 6, `tests/test_backup_restore.py` 12,
`tests/test_approval_review.py` 6, plus the existing approval, runtime and skill suites.

---

## 2. Roadmap requirements

| ID | M6 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M6-R1 | T2 container backend (Docker/Podman) | `src/eis/core/sandbox.py` `LinuxContainerBackend`, fail-closed probe | `tests/test_t2_sandbox.py` (11); hosted `T2 Linux container (real backend)` job | PASS (hosted) |
| M6-R2 | T1 hardening (process groups, env scrub, limits) | `src/eis/core/execution.py` `_run_limited`, `_ProcessControl`, `_WindowsJob` (ADR-086) | `tests/test_process_control.py` (6) | PASS |
| M6-R3 | Network egress controller and ledger | `src/eis/core/egress.py`, `src/eis/storage/egress_ledger.py`, migration `0030` (ADR-085) | `tests/test_egress.py` (16) | PASS |
| M6-R4 | Destructive operation flow with backups | `ExecutionGateway` backup before atomic replace; verified backup/restore (ADR-084) | `tests/test_approval_execution.py`, `tests/test_backup_restore.py` | PASS |
| M6-R5 | Approval UX (CLI/API) | `src/eis/core/approval_review.py`, CLI `approval show|review|grant`, API safe fields (ADR-087) | `tests/test_approval_review.py` (6), `tests/test_api_approvals.py`, `tests/test_approval_execution.py` | PASS |
| M6-R6 | Backup/restore tooling | `eis backup create|verify|restore|drill` (ADR-084/088) | `tests/test_backup_restore.py` (12) | PASS |
| M6-R7 | Integrity monitor | `src/eis/core/integrity.py`, protected-path gating (ADR-083) | `tests/test_integrity.py` (6) | PASS |
| M6-R8 | Incident response runbook | `docs/INCIDENT_RESPONSE_RUNBOOK.md` (ADR-088) | §7 below; commands checked against the CLI | PASS |
| M6-R9 | Windows limitation warnings | `eis doctor` platform line/warning; execution output warning (ADR-086) | `tests/test_process_control.py::test_doctor_reports_platform_limitations_without_secrets` | PASS |
| M6-R10 | T2 profiles | Profile configuration validation in `sandbox.py` | `test_t2_sandbox.py::test_profile_configuration_rejects_secret_and_unsafe_values`, `::test_container_argv_enforces_all_required_protections` | PASS |

Roadmap tests: sandbox limit suite (`test_t2_sandbox.py`), escape containment (§3), egress
denial and DNS rebinding (`test_egress.py`), restore drill (`test_backup_restore.py`), audit
tamper detection (`test_integrity.py`), backup integrity (`test_backup_restore.py`), T2
non-root/no-network validation (hosted T2 job + `test_container_argv_enforces_all_required_protections`).

**Roadmap acceptance statement:** "A T2 run cannot reach the network or write outside its
mount; a simulated compromise is contained; restore reproduces the database and artifact
hashes; the integrity monitor blocks approvals after tampering." Evidence: hosted T2 job
(real backend, protections probe), `test_skill_execution_runtime.py::test_hosted_linux_real_t2_skill_execution`
(no network, no host write, filtered secret-free env, expected output hash), drill tests
(manifest/database/artifact hashes re-verified), and
`test_integrity.py::test_broken_integrity_blocks_approval_and_execution_before_side_effects`.
**PASS.**

---

## 3. T2 isolation

| Criterion | Code | Evidence | Status |
|---|---|---|---|
| Real hosted Linux backend blocks network and host writes | `LinuxContainerBackend`, fixed container argv | Hosted `T2 Linux container (real backend)` job; `test_container_argv_enforces_all_required_protections` (no network, read-only mounts, non-root, caps dropped); `test_hosted_linux_real_t2_skill_execution` | PASS (hosted) |
| Required protections fail closed | `probe_linux_container` / `_parse_probe` | `test_linux_backend_requires_verified_protections`, `test_probe_parser_rejects_missing_protection` | PASS |
| Simulated compromise stays within the tested boundary | Disposable read-only workspace, no network, no host secrets | `test_writable_profile_uses_disposable_copy_and_cleans_up`; hosted T2 execution test (untrusted package output; no host write or network) | PASS (hosted) |

T2 availability is host-dependent; on Windows it is unavailable and operations requiring
it are refused (`isolation_unavailable`) with no T1 fallback
(`test_untrusted_project_routes_to_t2_and_fails_closed_without_it`).

---

## 4. T1 hardening

| Criterion | Evidence | Status |
|---|---|---|
| Process-tree termination | `test_process_control.py::test_timeout_terminates_the_process_tree` (real child + grandchild; Job Object on Windows, process group on POSIX) | PASS |
| Timeout and output limits | `::test_output_overflow_is_bounded_and_terminates`; `tests/test_approval_execution.py` timeout tests | PASS |
| Environment scrubbing and fixed argv | `::test_environment_scrubbing_and_fixed_argv` | PASS |
| Windows limitation warnings | `::test_doctor_reports_platform_limitations_without_secrets`; approval-execution `warning=t1_not_a_security_boundary` | PASS |
| Cleanup failure handling | `::test_cleanup_failure_is_reported_with_a_safe_code`; `::test_unavailable_executable_raises` | PASS |

---

## 5. Network egress

| Criterion | Evidence | Status |
|---|---|---|
| Default deny, policy authorization, consent | `test_egress.py::test_default_denial_explicit_allow_consent_expiry_and_c3` | PASS |
| C3 denial | same (`c3_forbidden`) | PASS |
| DNS rebinding and SSRF | `::test_address_validation_ssrf_and_loopback`, `::test_dns_rebinding_pinning_and_transport` | PASS |
| Pinned connections and redirect handling | `::test_dns_rebinding_pinning_and_transport` (pinned IP, Host/SNI, no redirect follow) | PASS |
| Ledger integrity | `::test_ledger_is_safe_append_only_and_persists` | PASS |
| Audit failure prevents outbound connection | `::test_policy_denial_and_audit_failure_prevent_transport` | PASS |
| URL/host/port/IPv4/IPv6 validation | `::test_url_validation` (10 cases), `::test_address_validation_ssrf_and_loopback` | PASS |
| Existing provider/PAM compatibility | PAM pinned-destination test; provider suites unchanged; `build_sqlite_gateway` egress optional | PASS |

---

## 6. Approval security

| Criterion | Evidence | Status |
|---|---|---|
| Digest binding, expiry, policy rechecks, confirmation | `test_approval_review.py::test_expired_rejected_and_consumed_states`, `::test_incomplete_material_and_changed_policy_are_blocked`; `test_api_approvals.py::test_bad_digest_is_rejected_and_changes_nothing`; `test_approval_execution.py::test_approval_cannot_be_granted_with_another_digest`, `::test_approval_expiry_blocks_grant_and_execution` | PASS |
| Integrity monitor blocks protected actions after tampering | `test_integrity.py::test_broken_integrity_blocks_approval_and_execution_before_side_effects` | PASS |
| CLI/API review output and privacy | `test_approval_review.py::test_a3_review_summary_is_private_and_complete`; `test_api_approvals.py` detail fields; `test_approval_execution.py::test_cli_approval_propose_grant_execute_and_reject` | PASS |

---

## 7. Backup and restore

| Criterion | Evidence | Status |
|---|---|---|
| Consistent SQLite backup including committed WAL | `test_backup_restore.py::test_backup_with_active_wal_and_restore`, `::test_restore_drill_verifies_isolated_copy_with_wal` | PASS |
| Database, artifact, manifest and audit-chain verification | `::test_manifest_hashes_and_audit_continuity`, `::test_registered_quarantine_artifacts_are_included`, `::test_corrupt_database_manifest_and_artifact_fail` | PASS |
| Restore drill cannot overwrite live data | `::test_restore_drill_verifies_isolated_copy_with_wal` (live hash/head unchanged), `::test_reject_path_escapes_symlinks_and_existing_destination` (`live_database_protected`) | PASS |
| Corruption, interruption and cleanup failure handling | `::test_restore_drill_rejects_corrupt_backups`, `::test_interrupted_backup_and_restore_leave_no_partial_result`, `::test_restore_drill_interrupted_and_cleanup_failure` | PASS |
| Restored database cannot bypass integrity gates | `::test_restored_database_cannot_bypass_integrity_gates` | PASS |

---

## 8. Incident response

`docs/INCIDENT_RESPONSE_RUNBOOK.md` covers audit tampering (§3.1), compromised credentials
(§3.2), suspicious egress (§3.3), failed sandbox isolation (§3.4), corrupted databases
(§3.5) and interrupted execution (§3.6), each with detection, containment, evidence
preservation, recovery and verification, plus first-15-minutes, restore, platform
limitations and operator responsibilities. Commands were checked against the CLI: one
mismatch was found and fixed (`eis audit events` does not exist; the runbook now uses
`eis audit verify` and the authenticated `GET /api/v1/audit/events`). **PASS.**

---

## 9. Operator requirements (not software acceptance)

- **Real S3 Object Lock retention: UNVERIFIED.** The adapter exists and is mock-tested only;
  no bucket is provisioned or independently verified.
- **GitHub branch protection: UNVERIFIED.** Admin action; not evidenced in this repository.
- **Executed monthly restore drill:** the tooling exists (`eis backup drill`), but the
  recurring drill is an operator responsibility.

---

## 10. Hosted CI record

- Software evidence for T2, serve smoke, security, package and privacy comes from hosted
  runs; the `T2 Linux container (real backend)` job has passed in every run of the recent
  M6 commits (for example run `51116295912` at head `41e181b`).
- **macOS zero-step cancellations (separate from test failures):** several recent runs had
  `test (macos-latest, 3.11|3.12)` cancelled by GitHub runner capacity with **zero steps
  executed**. These are infrastructure cancellations, not failures; all other jobs passed.
  Outstanding verification: those jobs when capacity returns.
- The final commit's run for this audit is recorded in the handoff.

---

## 11. Declaration

Every required M6 software criterion has implementation and executable evidence, including
the roadmap acceptance statement. **M6 software acceptance: PASSED.** Operator requirements
in §9 remain unverified, and the macOS cancellations in §10 are not software failures.
