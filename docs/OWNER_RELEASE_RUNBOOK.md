# Owner-Operated Release Validation Runbook

Related: [PROJECT_COMPLETION_CHECKLIST.md](PROJECT_COMPLETION_CHECKLIST.md),
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md), [RELEASE_DRY_RUN.md](RELEASE_DRY_RUN.md),
[INSTALL.md](INSTALL.md), [SECURITY.md](SECURITY.md), [EIS_INTEGRATION_GUIDE.md](EIS_INTEGRATION_GUIDE.md),
[M11_ACCEPTANCE_MATRIX.md](M11_ACCEPTANCE_MATRIX.md),
[M6_SECURITY_BASELINE.md](M6_SECURITY_BASELINE.md),
[INCIDENT_RESPONSE_RUNBOOK.md](INCIDENT_RESPONSE_RUNBOOK.md).

**Authority boundary.** This runbook is written for the repository owner/operator.
The agent has NOT provisioned cloud resources, spent money, published releases,
changed GitHub protections, called live providers or read `.env`. Every step marked
`OWNER ONLY` must be executed and evidenced by the owner. Keep all external items
open until real evidence is retained.

---

## 0. Prerequisites and evidence convention

- Clean checkout of `main`, Python 3.11–3.12 with `uv` 0.11+, Node 24 with npm 12+
  for dashboard/CI validation.
- Local credentials/configuration stay outside the repository; never commit `.env`,
  tokens, keys or private project data. Use `EIS_DISABLE_DOTENV=1` for dry runs.
- Retain evidence in a private operator folder (outside the repository), e.g.
  `artifacts/release-evidence/<date>/`, with command transcripts, exit codes,
  digests, run IDs, anchor IDs and screenshots of admin settings.
- Every verification run must be recorded in EIS's append-only audit chain; never
  edit historical migrations `0031`–`0042` or rewrite handoff history.

---

## 1. Local verification (safe, offline, no admin rights)

Run from the repository root. Expected exit code is 0 unless a step explicitly
documents a fail-closed result.

| Step | Exact command | Expected result | Evidence to retain |
|---|---|---|---|
| L1 Locked sync | `uv sync --locked --all-extras` | Resolved packages, no lock drift | Transcript |
| L2 Full suite | `uv run --locked pytest -q` | **852 passed, 12 skipped, 1 warning** | Transcript, skip reasons |
| L3 Static checks | `uv run --locked ruff check . && uv run --locked ruff format --check . && uv run --locked mypy src` | All checks passed; 249 files formatted; 141 files, 0 issues | Transcript |
| L4 Privacy and release readiness | `uv run --locked eis privacy-check && uv run --locked eis release-check --strict` | `privacy: ok`; `release_check=pass failures=none` | Transcript + SBOM digest |
| L5 Dependencies and audit | `uv lock --check && uv run --locked pip-audit` | Lock ok; no known vulnerabilities | Transcript |
| L6 Build and wheel | `uv build && uv run --locked python scripts/verify_wheel.py` | `eis-0.1.0a0-py3-none-any.whl: packaged resources ok` | `dist/*.whl` SHA-256 |
| L7 SBOM freshness | `uv run --locked python scripts/generate_sbom.py --check` | `sbom=ok digest=95bfe157c969dd06ec937946bf162a09622ba1912d23188d1ed2ad2dd8d6b6a6` | `docs/SBOM.json` copy |
| L8 Frontend | `npm ci --prefix web && npm --prefix web run build && npm --prefix web test && npm --prefix web run test:e2e` | Build ok; 3 component/axe tests; 1 Playwright E2E/axe test | Transcripts |
| L9 Markdown/links | Check every relative link in `docs/**/*.md` resolves | 0 broken links | Link-check output |
| L10 Doctor | `uv run --locked eis doctor` | `runtime_outside_repository=true`, default-deny policy; on Windows explicit T1 warning | Transcript |

Baseline observed locally: [RELEASE_DRY_RUN.md](RELEASE_DRY_RUN.md).

---

## 2. Safe dry-run checks (no cloud, no GitHub writes, no live providers)

Use isolated temporary data/config dirs so no operator data is touched:

```powershell
$env:EIS_DATA_DIR = "<temp>\data"
$env:EIS_CONFIG_DIR = "<temp>\config"
$env:EIS_DISABLE_DOTENV = "1"
uv run --locked eis release-check --strict
uv run --locked eis doctor
uv run --locked eis benchmark run
uv run --locked eis project register demo-synth samples/synthetic-python
uv run --locked eis project scan demo-synth
uv run --locked eis verify demo-synth --scanner pytest     # expected exit 1: scanner_unavailable
uv run --locked eis report readiness demo-synth            # all items not_assessed, no pass claim
uv run --python 3.12 --isolated --no-project --with "dist/eis-0.1.0a0-py3-none-any.whl" eis version
```

Expected results (verified locally 2026-12-25): `release_check=pass failures=none`;
`benchmark=ok` with dataset digest
`ed856cccbf4def5975f31935e16f3dd5af9c4bc4630797f75504b5dabf5a359a`, result hash
`c46676523c5dd86f1b93acb4f36b18f74d166bbd89642a6b0e7030f47bca50b0`, headline A / F1 0.8
(synthetic reproducibility only); `verify` fails closed with `scanner_unavailable`;
`report readiness` discloses `assessed_commit_unknown`, `partial_coverage` and all nine
untested checkers; isolated wheel reports `eis 0.1.0a0`.

Additional offline rehearsals:
- `uv run --locked eis backup drill` — verifies backup/restore tooling locally.
- `uv run --locked eis anchor status` — expected `not_configured` unless operator sets S3 config.
- `uv run --locked eis integration-manifest` and `uv run --locked eis completion bash` —
  metadata/script-only outputs, no server contact.

---

## 3. GitHub admin actions (`OWNER ONLY`)

No agent action. Required for public beta, not for a private local usable release.

1. Enable branch protection on `main` with required status checks:
   `lint`, `typecheck`, `test` (all matrix legs), `security`, `privacy`, `package`,
   `frontend`, `t2-linux`, `serve-smoke`; require linear history and >=1 approving review.
2. Enable GitHub Security Advisories / private vulnerability reporting.
3. Configure signed releases / artifact signing credentials for the release manager.
4. Verify (read-only) after configuration:
   ```bash
   gh api repos/GiridharBM/Engineering-Intelligence-System/branches/main/protection
   ```
   Expected: required status checks match the CI job names above; enforcement enabled.
5. Retain: settings screenshot or `gh api` JSON transcript in private evidence folder.

---

## 4. AWS / S3 Object Lock actions (`OWNER ONLY`, may incur cost)

No agent action. Required only if external audit anchoring is part of the release.

1. Create a versioned S3 bucket with Object Lock enabled; choose COMPLIANCE or
   GOVERNANCE mode and an operator-approved retention duration.
2. Grant least-privilege IAM to the EIS operator identity for that single bucket
   (GetObject, PutObject with retention, GetObjectRetention/GetObjectLegalHold as needed).
3. Set operator environment (never commit values, never paste into transcripts):
   `EIS_ANCHOR_BACKEND=s3`, `EIS_ANCHOR_S3_BUCKET`, `EIS_ANCHOR_S3_ACCOUNT_ID`,
   `EIS_ANCHOR_S3_REGION`, `EIS_ANCHOR_S3_RETENTION_MODE`,
   `EIS_ANCHOR_S3_RETENTION_DAYS`, optional `EIS_ANCHOR_S3_KEY_PREFIX`.
4. Run and retain evidence:
   ```bash
   uv run --locked eis anchor status
   uv run --locked eis anchor create
   uv run --locked eis anchor verify <anchor_id>
   ```
   Expected: `anchor_create=ok`, `anchor_verify=ok` with matching `anchor_hash`,
   `external_ref`, `external_version`, `receipt_hash`, mode and retain-until date.
5. Retain: AWS Object Lock configuration output, receipt metadata (no credentials),
   EIS anchor IDs and verification transcript.

---

## 5. Real-tool and T2 operator validation (`OWNER ONLY` / independent)

Local CI evidence is synthetic/fake-runner for most binaries. To close real-tool gaps:

1. Approve absolute executable paths and SHA-256 digests for the installed tools:
   `EIS_GITLEAKS_*`, `EIS_SEMGREP_*`, `EIS_OSV_SCANNER_*` + `EIS_OSV_DATABASE_*`,
   `EIS_TRIVY_*` + `EIS_TRIVY_DATABASE_*`, `EIS_PYTEST_PYTHON*`,
   `EIS_NODE_PATH`/`EIS_NODE_SHA256`, `EIS_JAVA_*`, `EIS_FLUTTER_*`,
   `EIS_CONTAINER_*`. See `docs/EIS_ARCHITECTURE_DECISIONS.md` ADR-089–097.
2. On a T2-capable Linux host, set `EIS_T2_IMAGE` to an immutable `@sha256:` digest
   and `EIS_T2_SECCOMP` to an approved profile, then run
   `uv run --locked python scripts/verify_t2_linux.py` and the hosted `t2-linux` probe.
   Expected: all `probe_*` capabilities true and `cleanup=no_leftover_containers`.
3. Run approved scanners/test runners against a seeded synthetic fixture and retain
   `eis findings`, `eis run-status <run_id>` and `eis audit verify` transcripts.
   Expected: findings normalized with safe fingerprints, coverage limitations disclosed,
   no pass without completed evidence.
4. T2 E4 skill evaluation and evolution A5 / automation A3 approval wiring remain
   owner decisions (see checklist §2); until wired, E4 stays blocked and `write`
   automation stays `paused_for_approval`.

---

## 6. Independent release and research verification

- **Three-OS clean install / upgrade:** external tester follows [INSTALL.md](INSTALL.md)
  on Windows 11, Linux x86_64 and macOS, profiles `samples/synthetic-python`, runs
  `eis verify --scanner pytest` with approved digests, and times the flow (<30 min for
  public beta acceptance). Retain dated transcripts per OS.
- **macOS hosted capacity:** final audit head `5c56802` run `51726884230` had one
  zero-step macOS 3.11 cancellation; obtain a capacity-stable green run for the final
  release head without repeated retries.
- **M12 independent replication:** owner approves real/public dataset provenance and
  provider authorization, runs the pre-registered study
  ([M12_PRE_REGISTRATION.md](M12_PRE_REGISTRATION.md)), and an independent researcher
  reproduces the headline result within the reported interval or documents discrepancy
  ([M12_THREATS_TO_VALIDITY.md](M12_THREATS_TO_VALIDITY.md)).

---

## 7. Minimum actions for release levels

### A. Private usable release (operator machine, no publication)
1. Steps L1–L10 (§1) plus dry-run checks (§2) on the target OS.
2. Approve at least one real test runner identity (e.g. `EIS_PYTEST_PYTHON*` or
   `EIS_NODE_*`) and run `eis verify` on `samples/synthetic-python` with real evidence.
3. Retain local wheel SHA-256, SBOM, `eis release-check --strict` and audit-chain
   verification (`eis audit verify`) in a private evidence folder.
4. Decide explicitly whether S3 Object Lock retention is required for this private
   release; if required, complete §4.

### B. Public beta (all of A plus)
1. GitHub branch protection and security advisories (§3).
2. External S3 Object Lock retention verified with real receipt (§4) if audit anchoring
   is part of the beta contract.
3. Name/trademark/domain check, signed tag and signed artifacts.
4. Three-OS clean install and upgrade rehearsal (§6).
5. Live vulnerability disclosure channel and recurring monthly restore drill schedule.
6. Operator sign-off on CLI-only boundaries (root registration, scanner trigger, full
   C2 export) and `docs/RELEASE_CHECKLIST.md` having zero unresolved items.

M12 empirical publication is **not** required for a usable private or public beta; it
remains separate owner research work.

---

## 8. Owner decisions still open

1. Approve real tool/image digests and T2 host (§5).
2. Decide on T2 E4 evolution A5 wiring and automation A3 write-approval execution.
3. Decide whether root registration, scanner invocation and full C2 export should ever
   get guarded HTTP routes, or remain CLI/operator-only.
4. Approve S3 retention mode/duration (if used) and budget.
5. Approve public beta name/trademark, signed release credentials and disclosure channel.
6. Approve M12 dataset provenance, provider authorization and publication venue.

**Status:** all items above remain **UNVERIFIED** until the owner executes them and
retains the specified evidence.
