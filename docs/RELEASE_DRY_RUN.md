# Release Dry-Run Evidence (Local, Offline, 2026-12-25)

Executed with `EIS_DATA_DIR`/`EIS_CONFIG_DIR` pointed at temporary directories and
`EIS_DISABLE_DOTENV=1`. No `.env` was read; no cloud, GitHub write or live provider
call occurred. See [OWNER_RELEASE_RUNBOOK.md](OWNER_RELEASE_RUNBOOK.md) for the
step IDs and owner actions.

## L4 / L7 / L10 — readiness, SBOM, doctor
```
$ uv run --locked eis release-check --strict
sbom_digest=95bfe157c969dd06ec937946bf162a09622ba1912d23188d1ed2ad2dd8d6b6a6
release_check=pass failures=none

$ uv run --locked python scripts/generate_sbom.py --check
sbom=ok digest=95bfe157c969dd06ec937946bf162a09622ba1912d23188d1ed2ad2dd8d6b6a6

$ uv run --locked eis doctor
python=3.12.13
runtime_outside_repository=true
project_roots=0
model_provider=none
model_configured=false
allow_cloud=false
policy_default=deny
untrusted_execution=require_t2_or_refuse
platform=nt
t1_windows_not_a_security_boundary=true
warning: T1 is not a security boundary on Windows; untrusted content requires T2, which is unavailable on this host
```

## L6 — wheel resources
```
$ uv run --locked python scripts/verify_wheel.py
eis-0.1.0a0-py3-none-any.whl: packaged resources ok
```

## §2 — deterministic synthetic benchmark
```
$ uv run --locked eis benchmark run
benchmark=ok dataset_digest=ed856cccbf4def5975f31935e16f3dd5af9c4bc4630797f75504b5dabf5a359a
result_hash=c46676523c5dd86f1b93acb4f36b18f74d166bbd89642a6b0e7030f47bca50b0
cases=10 headline_variant=A headline_f1=0.8 audit_seq=4
```
This is a software reproducibility check only, not an empirical performance claim.

## §2 — synthetic sample profile, scan, fail-closed verification, readiness report
```
$ uv run --locked eis project register demo-synth samples/synthetic-python
project_id=demo-synth status=registered root_sha256=d48297cba38e0d06b84c2dd196ec504904c944183448a4ea198661706c7e467d

$ uv run --locked eis project scan demo-synth
project_id=demo-synth scan_id=scan_15ea57d644dd4d36b9d413342ef835e5 status=current
scan=complete files=4 directories=3 total_bytes=469 limit_reason=none

$ uv run --locked eis verify demo-synth --scanner pytest
verification_error: scanner_unavailable
exit=1

$ uv run --locked eis report readiness demo-synth
project_id=demo-synth report=readiness
assessed_commit=unknown commit_disclosed=false
... all nine items state=not_assessed ...
untested=gitleaks,semgrep,osv-scanner,trivy,pytest,node-test,java-test,flutter-test,container-build
limitations=assessed_commit_unknown,partial_coverage
accepted_risk_count=0
finding_total=0
```

## §2 — isolated wheel install
```
$ uv run --python 3.12 --isolated --no-project --with "dist/eis-0.1.0a0-py3-none-any.whl" eis version
eis 0.1.0a0
```

## Conclusion
Local install instructions, packaged resources, deterministic SBOM, synthetic sample
profiling and fail-closed verification behave as documented. Real approved tool
identities, T2 isolation, external anchoring, branch protection and independent
installs remain owner/operator-unverified.
