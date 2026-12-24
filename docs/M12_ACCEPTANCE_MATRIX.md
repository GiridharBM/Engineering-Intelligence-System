# M12 Software Acceptance Matrix (Benchmark Harness Slice)

Status: **software harness reproducibility PASSED**; empirical study and independent
external replication remain **owner-owned / UNVERIFIED** (§5).

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md) (ADR-106),
[docs/M12_PRE_REGISTRATION.md](M12_PRE_REGISTRATION.md),
[docs/M12_THREATS_TO_VALIDITY.md](M12_THREATS_TO_VALIDITY.md),
[docs/M11_ACCEPTANCE_MATRIX.md](M11_ACCEPTANCE_MATRIX.md).

---

## 1. Method and evidence

M11 software acceptance passed at `a779dad` ([M11_ACCEPTANCE_MATRIX.md](M11_ACCEPTANCE_MATRIX.md)).
M12 harness implementation lives in `src/eis/core/benchmark.py`, `benchmarks/`,
`eis benchmark run|report` and `tests/test_benchmark_harness.py` (3 tests). No `.env`
was read and no live provider/cloud call was made.

---

## 2. Roadmap requirements

| ID | M12 roadmap item | Implementation | Evidence | Status |
|---|---|---|---|---|
| M12-R1 | Pre-registration | `docs/M12_PRE_REGISTRATION.md` fixes corpus, primary F1, Wilson 95% rule and headline | Document + deterministic result hash | PASS |
| M12-R2 | Benchmark fixtures and dataset digest | `benchmarks/manifest.json` pins 10 synthetic fixture SHA-256 digests; drift fails closed | `test_dataset_integrity_and_deterministic_baselines`, `test_fixture_drift_and_missing_manifest_fail_closed` | PASS |
| M12-R3 | Baseline harness A/B/C and intervals | `run_variant()` A/B/C + `wilson_interval()`; deterministic headline variant A, F1 0.8 | `test_dataset_integrity_and_deterministic_baselines` | PASS |
| M12-R4 | Artifact package and audit | `eis benchmark run --out result.json`, `result_hash`, content-free audit event binding dataset/result digests | `test_cli_benchmark_run_and_report_metadata` | PASS |
| M12-R5 | Literature review, real/public dataset, ablation study, paper | Not performed | — | OWNER DECISION (§5) |
| M12-R6 | Independent reproduction of real headline result | Not performed | — | OWNER DECISION (§5) |

**Roadmap acceptance statement:** "An independent run reproduces the headline result
within the reported confidence interval, or the discrepancy is documented."
**Software reproducibility:** `eis benchmark run` reproduces dataset digest
`ed856cccbf...`, result hash `c4667652...` and headline variant A / F1 0.8 across
repeated runs on the pinned synthetic corpus (`test_dataset_integrity_and_deterministic_baselines`).
**External empirical acceptance:** UNVERIFIED because the corpus is synthetic and no
independent study/replication exists (see `docs/M12_THREATS_TO_VALIDITY.md`).
**M12 software harness acceptance: PASSED; empirical acceptance awaits owner authorization.**

---

## 3. Static and full checks

Full local suite: **850 passed, 12 skipped, 1 warning** (847 before 3 benchmark tests).
`ruff check .`, `ruff format --check .`, `mypy src`, `eis privacy-check`,
`eis release-check --strict`, `uv lock --check`, pip-audit, `uv build`, wheel and SBOM
verification, Markdown link checks and frontend checks all pass.

---

## 4. Hosted CI record

- `5bc8c2b` (M12 harness + this matrix), run `51660046029`: **ALL_JOBS_SUCCESS** (attempt 1, including frontend and macOS). Prior M11 head
`a779dad` run `51655279852` passed all non-macOS jobs, including `frontend`, with only
zero-step macOS capacity cancellations (deferred).

---

## 5. Owner decisions and limitations

- **Real empirical study:** approve dataset provenance/public release, provider
  authorization (no live provider calls were made here), ablation design and
  publication venue; then conduct literature review, experiment runs and paper draft.
- **Independent replication:** external researcher reproduction of a real headline
  result within the reported confidence interval remains unverified.
- **Prior operator items:** S3 Object Lock retention, branch protection, tagged/signed
  beta release, three-OS clean installs, M10 shell completion/IDE extension.
- **macOS zero-step cancellations:** infrastructure-owned, recorded in prior matrices.

---

## 6. Declaration

The M12 deterministic software harness has implementation and executable evidence
with honest synthetic-only limitations. **M12 software harness acceptance: PASSED;
empirical research acceptance is not claimed.**
