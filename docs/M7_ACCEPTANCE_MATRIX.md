# M7 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-24 audit against the M7 roadmap,
FR-VERIFY-01..06 in [EIS_PRODUCT_SPEC.md](EIS_PRODUCT_SPEC.md), and ADRs 089–099).
Operator-only requirements and unexecuted real-tool/hosted checks are recorded separately
in §8 and are not software failures.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_PRODUCT_SPEC.md](EIS_PRODUCT_SPEC.md),
[EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md),
[EIS_DATABASE_SCHEMA.md](EIS_DATABASE_SCHEMA.md),
[EIS_API_SPECIFICATION.md](EIS_API_SPECIFICATION.md),
[M6_ACCEPTANCE_MATRIX.md](M6_ACCEPTANCE_MATRIX.md).

---

## 1. Method and test evidence

Each M7 requirement was traced to its ADR, implementation, migration and executable
test. No `.env` was read, no live provider or cloud service was called, no security
control was weakened, and historical migrations `0031`–`0039` were never edited.

Local suite at audit head: **828 passed, 12 skipped, 1 warning** (skips are POSIX-only
`openat`, six case-sensitive-filesystem tests, two gated benchmarks, the gated hosted
serve smoke, and two gated hosted T2 skill tests). M7 verification suites: 64 tests
(`test_verification.py` 30, `test_pytest_verification.py` 10,
`test_flutter_verification.py` 7, `test_container_verification.py` 6,
`test_node_verification.py` 4, `test_verification_reports.py` 4,
`test_java_verification.py` 3).

Supporting checks: `ruff check .`, `ruff format --check .` (229 files),
`mypy src` (134 files, 0 issues), `eis privacy-check`, `uv lock --check`,
`pip-audit`, `uv build`, `scripts/verify_wheel.py` and Markdown link/ADR checks.

---

## 2. Roadmap requirements (ADRs 089–099)

| ID | M7 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M7-R1 | Adapter interface and detection; Gitleaks/Semgrep/OSV/Trivy adapters | `src/eis/core/verification.py`, `verification_runtime.py`, ADR-089–092, migrations `0031`–`0034` | `tests/test_verification.py` (30); `eis verify --scanner gitleaks|semgrep|osv-scanner|trivy` | PASS |
| M7-R2 | Python, Node, Flutter, Java and container-build runners | `pytest_profile`, `node_test_profile`, `flutter_test_profile`, `java_test_profile`, `container_build_profile`, ADR-093–097, migrations `0035`–`0039` | `tests/test_pytest_verification.py` (10), `test_node_verification.py` (4), `test_java_verification.py` (3), `test_flutter_verification.py` (7), `test_container_verification.py` (6) | PASS |
| M7-R3 | Normalization and fingerprinting; deduplication; run ledger | DTD-free bounded normalizers, stable secret-free fingerprints, deterministic dedup, append-only verification tables + `verification_test_results` | `tests/test_verification.py::test_synthetic_corpus_precision_recall_and_dedup`, `::test_fingerprints_are_stable_across_runs`, `::test_malicious_paths_are_rejected`, `test_storage.py` | PASS |
| M7-R4 | Coverage disclosure and no silent success | `Coverage` limitations, exit/evidence consistency checks, `completed` only for valid untruncated evidence, nonzero CLI exit otherwise | `tests/test_verification.py`, all runner suites, §3 below | PASS |
| M7-R5 | Security and readiness reports; accepted-risk workflow; export preview | `src/eis/core/verification_reports.py`, migration `0040_accepted_risks`, `eis report security|readiness`, `eis risk-accept|risks`, `eis export --preview`, ADR-098/099 | `tests/test_verification_reports.py` (4) | PASS |
| M7-R6 | Deliverables `eis verify`, `eis findings`, `eis report security|readiness`, run ledger | CLI wiring in `src/eis/cli.py`; `eis run-status`, `eis readiness-items` | `tests/test_verification.py::test_cli_privacy_and_unavailable_scanner`, `test_verification_reports.py::test_cli_reports_risk_export_and_preview` | PASS |

**Roadmap acceptance statement:** "On a seeded fixture, the report finds the planted
issues, states coverage and untested areas, and never claims a pass without a run record."
Evidence: `tests/test_verification.py` planted secret finding normalized with a stable
fingerprint and secret-free title; `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview`
and `::test_cli_reports_risk_export_and_preview` derive severity counts, coverage,
limitations and untested checkers only from recorded runs; `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview`
shows `not_assessed` lasts until a `completed` run exists and accepted risk never creates
a pass. **PASS (synthetic/fake-runner fixtures; real scanner binaries unavailable locally — see §8).**

---

## 3. Functional requirements FR-VERIFY-01..06

| ID | Requirement | Implementation / honest scope | Evidence | Status |
|---|---|---|---|---|
| FR-VERIFY-01 | Verification runs record project, commit, tool and version, command, environment, timestamps, exit status, summary, artifacts and integrity hash | Ledger persists project ID, scanner ID, tool SHA-256, fixed profile ID, principal, policy decision/version/hash, bounds, start/end/duration, status/reason, output/report hashes, coverage and content-free audit sequence. Raw argv/env values and absolute paths are intentionally not persisted for privacy; the fixed profile plus binary digest determine argv deterministically. `assessed_commit` is an explicit operator input to reports, not inferred from untrusted project state. | `src/eis/storage/verification.py`, `src/eis/core/verification_reports.py`, `tests/test_verification.py`, `test_verification_reports.py` | PASS (metadata-equivalent; raw env/argv omitted by privacy design) |
| FR-VERIFY-02 | Missing scanner or test tooling reported as `unavailable`, never a pass | `verify_scanner_binary` preflight and `scanner_unavailable`/`executable_unavailable` terminal outcomes; missing T2 → `unavailable/isolation_unavailable` | `tests/test_verification.py::test_missing_and_unapproved_binaries_never_execute`, runner suites identity/isolation tests | PASS |
| FR-VERIFY-03 | Findings normalize to a common schema with fingerprint, severity, component, evidence reference | `Finding` dataclass with scanner, rule ID, severity, category, relative path, line, trusted title, fingerprint, evidence ref and optional package/ecosystem/advisory ID | `tests/test_verification.py::test_synthetic_corpus_precision_recall_and_dedup`, `::test_fingerprints_are_stable_across_runs` | PASS |
| FR-VERIFY-04 | Reports state coverage, limitations, untested areas and assessed commit | `build_report()` / `eis report security|readiness` with explicit `unknown` commit disclosure and `partial_coverage` limitation | `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview`, `::test_cli_reports_risk_export_and_preview` | PASS |
| FR-VERIFY-05 | Readiness items use `not-assessed`, `in-progress`, `passed`, `failed`, `accepted-risk` | Canonical states `not_assessed`, `in_progress`, `passed`, `failed`, `accepted_risk` derived only from ledger + unexpired risks | `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview` | PASS |
| FR-VERIFY-06 | Accepted risk records rationale, approver and expiry | Migration `0040_accepted_risks`, append-only triggers, `project.risk_accept` default-deny gate, content-free audit, `eis risk-accept|risks` | `tests/test_verification_reports.py::test_accepted_risk_validation_policy_and_append_only` | PASS |

---

## 4. Scanner and runner controls

| Criterion | Implementation | Evidence | Status |
|---|---|---|---|
| Digest-approved binaries, staged copies, identity checked before/after | `verify_scanner_binary`, `VerifiedScanner`, private staging | `tests/test_verification.py`, `test_flutter_verification.py::test_flutter_identity_timeout_overflow_cleanup_policy_and_t2`, `test_container_verification.py::test_container_build_identity_policy_cleanup_and_recovery` | PASS |
| Fixed offline argv; no downloads, installs, telemetry or caller arguments | Scanner/runner profiles in `verification_runtime.py`, T2-only Flutter profile, offline container `--pull=false --network=none --no-cache` | Profile tests in all runner suites; `tests/test_container_verification.py::test_container_build_profile_is_fixed_and_offline` | PASS |
| Policy, integrity, registered roots, T2-for-untrusted | `ExecutionGateway`, `PolicyService`, `AuditChainStore`, `LinuxContainerBackend` | `tests/test_verification.py::test_audit_failure_before_execution`, `test_flutter_verification.py::test_flutter_audit_rollback_and_restart_recovery`, hosted `t2-linux` job | PASS |
| Structured count-only evidence, bounded parsing, no raw output/names/logs/paths persisted | `normalize_flutter_machine`, `normalize_container_build`, `normalize_junit_xml`, `aggregate_junit_reports` | Privacy assertions in all runner suites; `tests/test_flutter_verification.py::test_flutter_verifier_evidence_mapping_and_privacy`; `eis privacy-check` | PASS |
| Empty, skipped-only, malformed, truncated, oversized, incomplete or inconsistent evidence never passes | Terminal status mapping + `done.success`/exit-code consistency + image-ID validation | Passing/failing/mixed/skipped/empty/protocol/overflow tests in all runner suites | PASS |
| Atomic terminal outcome + test results + content-free audit; explicit recovery without rerun | `SqliteVerificationStore.record_terminal`, `recover_unverified` | `tests/test_verification.py::test_terminal_audit_failure_restart_and_explicit_recovery`, Flutter/container recovery tests | PASS |
| Append-only migrations preserving history and wheel packaging | `0031`–`0040`, `scripts/verify_wheel.py` | `test_storage.py`, migration upgrade tests, wheel verification | PASS |

---

## 5. Reporting, risk and export controls

| Criterion | Implementation | Evidence | Status |
|---|---|---|---|
| No pass claim without a run record | State derivation only from `verification_runs`/`outcomes` | `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview` | PASS |
| Expiry reverts accepted risk to failed | `AcceptedRiskStore.list_active` filter `expires_at > now` | `tests/test_verification_reports.py::test_report_states_evidence_and_export_preview` (`expired` assertion) | PASS |
| Default-deny risk acceptance; rationale/approver absent from audit and reports | `project.risk_accept` policy gate, content-free audit payload, metadata-only preview | `tests/test_verification_reports.py::test_accepted_risk_validation_policy_and_append_only`, `::test_cli_reports_risk_export_and_preview` | PASS |
| Export preview redacted; full export fails closed | `export_preview`, `export_error: c2_approval_required` | `tests/test_verification_reports.py::test_cli_reports_risk_export_and_preview` | PASS |

---

## 6. Documentation

ADRs 089–099, the roadmap, product-spec traceability, schema, execution/permission
model, security architecture, threat model, CLI/API specification, README, CHANGELOG,
learning guide 07 and the append-only `learning/CODEX_OPENCODE_HANDOFF.md` all describe
the shipped scope, supported identities, protocol semantics, limitations and recovery.
Markdown links and ADR entries were checked. **PASS.**

---

## 7. Defects found and fixed during audit

- `PytestVerifier` passed `PYTEST_PROFILE_ID` to `ExecutionGateway` for all runner kinds
  while the profile override used a runner-specific ID, which would raise
  `ExecutionDenied("profile override mismatch")` on real Node/Java/Flutter gateway runs.
  Fixed by passing `self._profile_id` (matching the override) in `src/eis/core/verification_runtime.py`.
- `normalize_flutter_machine()` initially ignored `error` events arriving after `testDone`,
  which the Dart JSON reporter explicitly permits; fixed to make such tests visible
  failures and added `tests/test_flutter_verification.py` late-error coverage.
- Hosted Gitleaks flagged the hex-suffixed privacy sentinel
  `EIS-PRIVATE-SENTINEL-7f3a` in `tests/test_flutter_verification.py`; replaced with
  `FLUTTER-PRIVATE-SENTINEL` and verified hosted success at `983c26c` (run `51591353899`).
- `eis risk-accept` without `--policy-file` initially skipped policy evaluation; fixed to
  always use default-deny `PolicyService` and covered by
  `tests/test_verification_reports.py::test_cli_reports_risk_export_and_preview`.

---

## 8. Operator requirements and honest limitations (not software failures)

- **Real approved scanner/runtime/SDK/engine identities: UNVERIFIED.** No approved Gitleaks,
  Semgrep, OSV-Scanner, Trivy, pytest, Node, Java JUnit launcher, container engine/daemon or
  T2-capable Linux host was configured for local execution. Automated evidence is
  synthetic/fake-runner; real flags and report layouts remain unverified except for a
  disposable local Flutter 3.47.7 offline probe confirming `--suppress-analytics test
  --machine --no-pub .` and protocol 0.1.1 semantics. Incompatible binaries/images fail
  as unavailable or invalid evidence and can never pass.
- **Trusted operator state.** Approved binaries' digests pin executable files only; Dart VM,
  `flutter_tools.snapshot`, pub cache, project dependencies, the JUnit launcher/JVM
  classpath, container daemon/socket, pinned base images and approved Dockerfiles are
  trusted operator state. Flutter requires T2 with a disposable writable workspace;
  container builds require an engine honouring `--network=none` and `--pull=false`.
- **External C2 export and consent: UNVERIFIED.** Only the metadata-only preview is
  implemented; real export requires explicit operator consent/approval and is not performed.
- **External S3 Object Lock retention and GitHub branch protection: UNVERIFIED**
  (carried from M6; operator-owned).
- **Hosted CI (exact evidence):**
  - `983c26c` (Flutter + Gitleaks sentinel fix), run `51591353899`: **ALL_JOBS_SUCCESS** (attempt 1, including macOS and security).
  - `2c0b570` (container build), run `51597169870`: all jobs succeeded except
    `test (macos-latest, 3.11)` cancelled with zero steps by runner capacity
    (deferred per standing instruction; macOS coverage and workflow preserved).
  - `1b7e42a` (reports, accepted risks, export preview), run `51600871498`:
    **ALL_JOBS_SUCCESS** (attempt 1).
  - `e586805` (this matrix), run `51603267210`: all jobs succeeded except
    `test (macos-latest, 3.12)` cancelled with zero steps by runner capacity (deferred).
  Zero-step macOS cancellations are infrastructure issues, not software failures.

---

## 9. Declaration

Every required M7 software acceptance criterion has implementation and executable
evidence, including the roadmap acceptance statement and FR-VERIFY-01..06.
**M7 software acceptance: PASSED.** Operator-owned binaries/hosts, external C2 export,
S3 Object Lock retention and branch protection remain unverified as disclosed in §8.
