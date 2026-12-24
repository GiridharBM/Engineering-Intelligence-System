# M11 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-25 audit against the M11 roadmap,
ADR-105 and `tests/test_release_readiness.py`). External publishing, three-OS clean
installs, branch protection and signed artifacts are operator-owned in §5.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[docs/INSTALL.md](INSTALL.md),
[docs/CONTRIBUTING.md](CONTRIBUTING.md),
[docs/SECURITY.md](SECURITY.md),
[docs/RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md),
[docs/SBOM.json](SBOM.json),
[M10_ACCEPTANCE_MATRIX.md](M10_ACCEPTANCE_MATRIX.md).

---

## 1. Method and evidence

M10 software acceptance passed at `3c665e9` ([M10_ACCEPTANCE_MATRIX.md](M10_ACCEPTANCE_MATRIX.md)).
M11 locally checkable implementation lives in `scripts/generate_sbom.py`, `Dockerfile`,
`.dockerignore`, public docs, `.github/` templates, `samples/` and `eis release-check`
(`tests/test_release_readiness.py`, 3 tests). Full local suite: **847 passed, 12 skipped,
1 warning**. No `.env` was read and no live provider/cloud call was made.

---

## 2. Roadmap requirements

| ID | M11 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M11-R1 | Documentation site / public docs | `docs/INSTALL.md`, `CONTRIBUTING.md`, `SECURITY.md`, `RELEASE_CHECKLIST.md`, `EIS_INTEGRATION_GUIDE.md`, `README.md` | `test_public_docs_samples_and_templates`, `eis release-check --strict` | PASS (static docs; hosted site remains operator choice) |
| M11-R2 | Install guides per OS | Windows 11, Linux x86_64 and macOS commands and T2 limitations in `docs/INSTALL.md` | `test_public_docs_samples_and_templates`, `eis release-check --strict` | PASS (docs; real three-OS runs in §5) |
| M11-R3 | Sample synthetic projects | `samples/synthetic-python`, `samples/synthetic-node`; no credentials or real vulnerabilities | `test_public_docs_samples_and_templates`, `find_violations(samples, use_git=False) == []` | PASS |
| M11-R4 | Contributor workflow, issue/PR templates, CODEOWNERS | `docs/CONTRIBUTING.md`, `.github/CODEOWNERS`, issue/PR templates | `test_public_docs_samples_and_templates`, `eis release-check --strict` | PASS |
| M11-R5 | Release checklist and readiness check | `docs/RELEASE_CHECKLIST.md`, `eis release-check --strict` | `test_release_check_cli_safe_metadata` (exit 0, metadata only) | PASS (software items; operator checkboxes in §5) |
| M11-R6 | SBOM | Deterministic offline `scripts/generate_sbom.py` + committed `docs/SBOM.json` (`--check`) | `test_sbom_is_deterministic_and_matches_locks` | PASS |
| M11-R7 | Container image | `Dockerfile` + `.dockerignore` requiring digest-pinned `BASE_IMAGE`, `--no-index` wheel install, non-root uid 10001 | `test_public_docs_samples_and_templates` | PASS (build definition; published image operator-owned) |
| M11-R8 | Security: no private data; signed artifacts; disclosure live | Privacy checks, synthetic-only samples, `docs/SECURITY.md`; no private data in artifacts | `eis privacy-check`, `test_release_check_cli_safe_metadata` | PASS locally; signing and live disclosure operator-owned (§5) |

**Roadmap acceptance statement:** "An external developer installs, profiles a sample
project and runs a verification in under 30 minutes using public docs; the release
checklist has zero unresolved items." Evidence: `docs/INSTALL.md` provides end-to-end
commands against `samples/synthetic-python`, and all software-checkable items in
`docs/RELEASE_CHECKLIST.md` are verified by `eis release-check --strict` and the full
suite. **Operator items** (branch protection, S3 retention, tagged/signed release, real
three-OS clean installs, trademark check, live disclosure) are deliberately unverified
here and are NOT counted as resolved; therefore **full external beta acceptance awaits
owner action**, while M11 software acceptance is passed.

---

## 3. Static and full checks

`ruff check .`, `ruff format --check .` (246 files), `mypy src` (140 files, 0 issues),
`eis privacy-check`, `eis release-check --strict`, `uv lock --check`, `pip-audit`,
`uv build`, `scripts/verify_wheel.py`, `scripts/generate_sbom.py --check`, Markdown
link checks, `npm --prefix web run build`, `npm --prefix web test` and
`npm --prefix web run test:e2e`.

---

## 4. Hosted CI record

- `a779dad` (M11 implementation + this matrix), run `51655279852`: all jobs succeeded including `frontend`, except `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage preserved). Prior M10 head
`41fbdeb` run `51649842509` passed `frontend` on `ubuntu-24.04`, with only zero-step
macOS capacity cancellations (deferred per standing instruction).

---

## 5. Operator requirements (not software acceptance)

- **Tagged public release and signed artifacts:** no tag or signature created; release
  automation credentials are owner-controlled.
- **Branch protection and S3 Object Lock retention:** operator-owned, unverified.
- **Three-OS clean install and upgrade rehearsal:** docs provided; real Windows/Linux/macOS
  external installs and upgrade from a prior tag require owner execution.
- **Name/trademark/domain check and live vulnerability disclosure:** operator-owned.
- **macOS zero-step cancellations:** infrastructure-owned, recorded in prior matrices.

---

## 6. Declaration

Every locally implementable M11 software acceptance criterion has executable evidence,
and operator-owned external release requirements are explicitly separated.
**M11 software acceptance: PASSED; full public beta release remains operator-owned.**
