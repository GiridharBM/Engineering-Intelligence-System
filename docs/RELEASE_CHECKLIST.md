# M11 Release Checklist

Operator procedure: [OWNER_RELEASE_RUNBOOK.md](OWNER_RELEASE_RUNBOOK.md); local offline
evidence: [RELEASE_DRY_RUN.md](RELEASE_DRY_RUN.md).

Operator-owned (must be evidenced before tagging a public release):
- [ ] Branch protection enabled on `main` with required status checks.
- [ ] External S3 Object Lock retention verified with a real bucket/receipt.
- [ ] Name/trademark/domain availability check completed.
- [ ] Signed artifact / release automation credentials configured.
- [ ] Vulnerability disclosure channel live.
- [ ] Clean install verified on Windows 11, Linux x86_64 and macOS.
- [ ] Upgrade from previous tagged release verified.

Software-verifiable locally with `eis release-check --strict`:
- [x] Locked Python and frontend dependencies (`uv.lock`, `web/package-lock.json`).
- [x] Full test suite, Ruff, format, mypy, privacy, pip-audit, wheel, SBOM.
- [x] Synthetic sample projects and public install/contributor/security docs.
- [x] Issue/PR templates and CODEOWNERS.
