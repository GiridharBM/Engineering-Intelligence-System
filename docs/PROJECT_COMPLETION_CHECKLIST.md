# Project Completion Checklist (Final Audit, 2026-12-25)

> **Commit IDs:** the IDs in these documents were updated on 30 December 2026, after the commit history was rewritten to change author details. File contents did not change. GitHub Actions runs from before that date still show the earlier IDs.

Scope: every acceptance requirement in [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md)
(M0–M12), all milestone acceptance matrices
([M1](M1_ACCEPTANCE_MATRIX.md), [M4](M4_ACCEPTANCE_MATRIX.md),
[M5](M5_ACCEPTANCE_MATRIX.md), [M6](M6_ACCEPTANCE_MATRIX.md),
[M7](M7_ACCEPTANCE_MATRIX.md), [M8](M8_ACCEPTANCE_MATRIX.md),
[M9](M9_ACCEPTANCE_MATRIX.md), [M10](M10_ACCEPTANCE_MATRIX.md),
[M11](M11_ACCEPTANCE_MATRIX.md), [M12](M12_ACCEPTANCE_MATRIX.md)), and the append-only
[handoff](../learning/CODEX_OPENCODE_HANDOFF.md),
[OWNER_RELEASE_RUNBOOK.md](OWNER_RELEASE_RUNBOOK.md) and
[RELEASE_DRY_RUN.md](RELEASE_DRY_RUN.md).

**Overall status:** ALL locally implementable software-owned requirements are implemented
and evidenced. **Full project completion is NOT declared** while owner/operator actions,
independent verification and optional future work in §2–§4 remain unverified. No releases
were published, no cloud resources were provisioned, no money was spent, no GitHub
protections were changed and no live providers were called during this audit.

**Classification:** `Software work` (complete locally with executable evidence),
`Owner/operator action` (external admin/configuration), `Independent verification`
(third-party or real-environment execution), `Optional future work` (non-blocking roadmap
extensions).

Local final evidence: **852 passed, 12 skipped, 1 warning** (850 before the 2 completion/
integration manifest tests); Ruff (248 files), mypy (141 files, 0 issues),
`eis privacy-check`, `eis release-check --strict`, `uv lock --check`, pip-audit,
`uv build`, wheel/SBOM verification, Markdown checks; `npm --prefix web run build`,
3 component/axe tests, 1 Playwright E2E/axe test. Final hosted CI for `bdbe864` run
`51660046029`: **ALL_JOBS_SUCCESS**.

---

## 1. Exact acceptance requirements and evidence

| Milestone | Exact acceptance requirement | Classification | Current evidence | Remaining action | Responsible person | Expected completion evidence |
|---|---|---|---|---|---|---|
| M0 | Every foundation document exists, has decisions/criteria, cross-references resolve, audit records actual repo state | Software work | `docs/EIS_ARCHITECTURE_DECISIONS.md` ADR-001–106; `test_repository_privacy.py`, Markdown link checks | None | Maintainer | Existing checks green |
| M1 | Clean clone installs and runs pytest (≥1 passing); CI blocks on privacy failure; no `.gitmodules`; repo-root guard passes | Software work | `docs/M1_ACCEPTANCE_MATRIX.md`; CI `lint`/`privacy`; `eis privacy-check`; `test_ci_workflow.py` | None (external items §2) | Maintainer | Full suite green |
| M2 | Profiles derived from content, every field has evidence, removed file marks stale rather than deleting history; 50k scan meets NFR-01 | Software work | `docs/EIS_IMPLEMENTATION_ROADMAP.md` M2; `tests/test_project_profiles.py`, `test_project_incremental_scans.py` | None | Maintainer | Full suite green |
| M3 | Given target failure and synthetic source incident, returns source in top 3, states 3 concrete differences, labels reused fix as hypothesis | Software work | `docs/EIS_IMPLEMENTATION_ROADMAP.md` M3; `tests/test_reuse_assessment.py`, `test_incident_ecs.py` | None | Maintainer | Full suite green |
| M4 | Path-traversal package quarantined; `project.write` skill cannot write; revocation next request; standard Agent Skills package loads with EIS metadata | Software work | `docs/M4_ACCEPTANCE_MATRIX.md` PASSED; `tests/test_skill_packages.py`, `test_skill_grants.py` | None (external items §2) | Maintainer | Full suite green |
| M5 | Debugging task delegates, returns ranked hypotheses with discriminating checks, primary synthesises without hiding disagreements | Software work | `docs/M5_ACCEPTANCE_MATRIX.md` PASSED; `tests/test_specialist_delegation.py`, `test_synthesis.py` | None | Maintainer | Full suite green |
| M6 | T2 run cannot reach network or write outside mount; simulated compromise contained; restore reproduces DB/artifact hashes; integrity monitor blocks approvals after tampering | Software work | `docs/M6_ACCEPTANCE_MATRIX.md` PASSED; hosted `t2-linux` job; `tests/test_t2_sandbox.py`, `test_backup_restore.py`, `test_integrity.py` | None (external drill §2, macOS §3) | Maintainer | Hosted CI green |
| M7 | On seeded fixture, report finds planted issues, states coverage and untested areas, never claims pass without run record | Software work | `docs/M7_ACCEPTANCE_MATRIX.md` PASSED; `tests/test_verification.py`, `test_verification_reports.py`, ADR-089–099 | None (real tools §2) | Maintainer | Full suite + hosted CI |
| M8 | Simulated skill regression rolls back within watchdog window; no candidate with permission delta auto-activates; all decisions have evidence | Software work | `docs/M8_ACCEPTANCE_MATRIX.md` PASSED; `tests/test_skill_evolution.py`, ADR-100/101 | None (T2/A5 §2) | Maintainer | Full suite + hosted CI |
| M9 | Nightly scan job survives worker restart, produces one run record, pauses for approval before any write | Software work | `docs/M9_ACCEPTANCE_MATRIX.md` PASSED; `tests/test_automation.py`, ADR-102 | None (A3 wiring §4) | Maintainer | Full suite + hosted CI |
| M10 | New user can add root, scan, ask question, approve diff, run verification, export report without CLI; WCAG 2.2 AA on primary flows | Software work + Owner/operator action | `docs/M10_ACCEPTANCE_MATRIX.md` PASSED with documented CLI-only boundaries; `eis completion`, `eis integration-manifest`, 3 component/axe + 1 E2E/axe tests, ADR-103/104 | Root registration, scanner invocation and full C2 export remain CLI/operator-owned (§2); manual accessibility review (§4) | Maintainer / Operator | Public API + dashboard checks green; operator signs off boundaries |
| M11 | External developer installs, profiles sample and runs verification in <30 min using public docs; release checklist zero unresolved items | Software work + Owner/operator action | `docs/M11_ACCEPTANCE_MATRIX.md` software PASSED; `docs/INSTALL.md`, samples, SBOM, `eis release-check --strict`, ADR-105 | Tagged/signed release, three-OS installs, branch protection, trademark, live disclosure (§2) | Operator | Public tag + signed artifacts + external install reports |
| M12 | Independent run reproduces headline result within reported CI, or discrepancy documented | Software work + Independent verification | `docs/M12_ACCEPTANCE_MATRIX.md` harness PASSED; `benchmarks/`, `eis benchmark run`, pre-registration & threats docs, ADR-106 | Real dataset/provider study and independent replication (§3) | Owner / Independent researcher | Pre-registered study + independent replication report |

---

## 2. Owner / operator actions (explicitly UNVERIFIED)

Actionable commands, prerequisites, expected results and evidence to retain for every
item in ?2??4 are in [OWNER_RELEASE_RUNBOOK.md](OWNER_RELEASE_RUNBOOK.md); local
offline dry-run evidence is in [RELEASE_DRY_RUN.md](RELEASE_DRY_RUN.md). Minimum action
sets for a private usable release (?7A) and a public beta (?7B) are defined there.

| Requirement | Classification | Current evidence | Remaining action | Responsible person | Expected completion evidence |
|---|---|---|---|---|---|
| Real S3 Object Lock audit retention (M0.2/M1/M4/M6) | Owner/operator action | Mock-only adapter (`eis anchor status|create|verify`), `docs/M6_SECURITY_BASELINE.md` | Provision versioned Object Lock bucket, select COMPLIANCE/GOVERNANCE + duration, grant least-privilege IAM, run `eis anchor create|verify` against real receipt | Repository owner / cloud admin | Real bucket receipt, mode, retain-until and verified `eis anchor verify` output |
| GitHub branch protection on `main` | Owner/operator action | Not configured by agent; `test_ci_workflow.py` enforces workflow guardrails | Enable required status checks and review policy in GitHub admin | GitHub repository admin | GitHub settings screenshot/API evidence showing required checks |
| Approved real scanner/runtime/SDK/engine identities and T2 host | Owner/operator action | Fixed offline profiles and digest checks implemented; local evidence synthetic/fake-runner; one Flutter 3.47.7 offline probe | Approve binary/image digests, provide T2-capable Linux host, run real scanner/verifier suite | Operator | Real `eis verify` runs with approved digests and pass/fail evidence |
| T2 evaluation of E4 executable skills and evolution A5 approval action | Owner/operator action | E4 hard-gated on `t2_evaluation_passed`; E3+ approval-gated in evolution ledger | Run hosted T2 evaluation for executable packages; wire dedicated A5 approval digest to proposal hashes | Owner | Passed T2 evaluation record + A5 approval evidence |
| Automation A3 write-approval execution | Owner/operator action | `write` jobs always `paused_for_approval`; `resume_requires_a3_approval` | Connect paused runs to digest-bound A3 approval and approved executor | Owner | Approved write run with audit digest and no unauthorized side effects |
| Root registration, scanner invocation and full C2 export via UI/API | Owner/operator action | Deliberate CLI-only security boundaries documented in `docs/EIS_INTEGRATION_GUIDE.md`; metadata-only export preview implemented | Decide whether to expose guarded root registration/scanner trigger/C2 export routes under explicit consent | Owner | Documented policy decision and, if approved, policy-gated routes with tests |
| Tagged/signed beta release, three-OS clean installs, upgrade rehearsal, trademark/domain check, live vulnerability disclosure | Owner/operator action | `Dockerfile`, docs, samples, SBOM and `eis release-check --strict` implemented; no tag, signature or external install performed | Approve name/trademark, publish signed tag, run Windows/Linux/macOS clean installs and upgrade from prior tag, activate disclosure channel | Owner / Release manager | Signed release artifacts, three-OS install logs, disclosure channel live |
| Monthly restore drill execution | Owner/operator action | `eis backup drill` implemented and tested | Execute recurring restore drill on operator schedule | Operator | Dated drill report with verified hashes |

---

## 3. Independent verification (explicitly UNVERIFIED)

| Requirement | Classification | Current evidence | Remaining action | Responsible person | Expected completion evidence |
|---|---|---|---|---|---|
| Hosted macOS test jobs for past zero-step capacity cancellations | Independent verification | `bdbe864` run `51660046029` **ALL_JOBS_SUCCESS**; final audit head `80bfa84` run `51726884230` all jobs passed except `test (macos-latest, 3.11)` zero-step capacity cancellation | Await a capacity-stable macOS run for final head `80bfa84` (no repeated retries) | CI infrastructure / Maintainer | Green macOS job for `80bfa84` or documented capacity outage |
| Real T2 container protections on operator Linux host | Independent verification | Hosted `t2-linux` CI job green; `scripts/verify_t2_linux.py` | Run T2 probe on operator's target Linux host/image | Operator | Probe output showing all capabilities sufficient |
| Real approved scanner/runtime precision/recall on seeded real fixture | Independent verification | Synthetic corpus tests and fake-runner evidence only | Run approved Gitleaks/Semgrep/OSV/Trivy/pytest/Node/Java/Flutter/container binaries on seeded fixture | Operator / Independent reviewer | Real normalized findings, coverage and audit-linked runs |
| External developer <30-minute install/profile/verify rehearsal | Independent verification | Public docs and synthetic samples exist | External developer follows `docs/INSTALL.md` timed | External beta tester | Timed report with commands and outcomes |
| M12 independent replication of real headline result | Independent verification | Synthetic harness reproduction only (`result_hash c4667652...`, F1 0.8); threats documented | Pre-registered real study + independent rerun within reported interval or documented discrepancy | Owner / Independent researcher | Replication report and artifact digest |

---

## 4. Optional future work (non-blocking)

| Item | Classification | Current evidence | Remaining action | Responsible person | Expected completion evidence |
|---|---|---|---|---|---|
| Packaged IDE-specific extension (VS Code / OpenCode plugin) | Optional future work | `eis integration-manifest`, `/api/v1/openapi.json`, `docs/EIS_INTEGRATION_GUIDE.md` | Build and publish extension if desired | Owner / Contributor | Extension package + integration test |
| Manual screen-reader / assistive-technology review beyond automated axe | Optional future work | axe-core component + Playwright E2E zero violations | Conduct manual WCAG 2.2 AA audit on primary flows | Accessibility reviewer | Signed-off audit report |
| Hosted documentation site | Optional future work | Markdown docs in `docs/`, `README.md`, integration guide | Publish docs site with versioning if desired | Owner | Public docs URL + build check |
| M12 literature review, ablations and paper draft | Optional future work | Pre-registration and threats-to-validity docs | Approve research scope/venue and execute with authorized dataset/provider | Owner / Researcher | Paper draft + reproducible artifact package |

---

## 5. Declaration

All software-owned roadmap requirements through M12 have implementation and executable
evidence; the final full suite is **852 passed, 12 skipped, 1 warning** and hosted CI for
`bdbe864` (`51660046029`) passed all jobs. Full project completion is **not declared**
until the owner/operator actions in §2 and independent verification in §3 are evidenced.
External requirements remain explicitly unverified.

Handoff history is append-only; migrations `0031`–`0042` are historical and unedited.
