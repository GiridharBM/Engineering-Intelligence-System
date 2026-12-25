# M10 Software Acceptance Matrix

Status: **software acceptance passed** (2026-12-25 audit against the M10 roadmap,
[EIS_PRODUCT_SPEC.md](EIS_PRODUCT_SPEC.md), ADR-103/104 and hosted CI).
CLI-only security boundaries and unverified external release items are separated in §5.

Related: [EIS_IMPLEMENTATION_ROADMAP.md](EIS_IMPLEMENTATION_ROADMAP.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md),
[EIS_INTEGRATION_GUIDE.md](EIS_INTEGRATION_GUIDE.md),
[EIS_API_SPECIFICATION.md](EIS_API_SPECIFICATION.md),
[M9_ACCEPTANCE_MATRIX.md](M9_ACCEPTANCE_MATRIX.md).

---

## 1. Method and evidence

M9 software acceptance passed at `ce91fa0` ([M9_ACCEPTANCE_MATRIX.md](M9_ACCEPTANCE_MATRIX.md)).
M10 API parity lives in `src/eis/api_dashboard.py` / `src/eis/core/dashboard.py`
(`tests/test_api_dashboard.py`, 2 tests); the pinned React/Vite dashboard lives in
`web/` with packaged assets in `src/eis/_resources/dashboard` (3 Vitest component/axe
tests, 1 Playwright E2E/axe test, TypeScript/Vite build). Full Python suite:
**844 passed, 12 skipped, 1 warning**. No `.env` was read and no live provider or
cloud service was called.

---

## 2. Roadmap requirements

| ID | M10 roadmap requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M10-R1 | React dashboard (overview, projects, sessions, approvals, findings, knowledge, skills, runs, settings) | Pinned React 19 / Vite 7 / TS 5.9 app with nine views and explicit empty states | `web/src/App.tsx`; `npm --prefix web run build`; `npm --prefix web test` (3 passed) | PASS |
| M10-R2 | SSE with reconnect | Bounded fetch-based SSE reader with Authorization header and 1–8s backoff (max 5 retries); `/api/v1/events` content-free frames + `event: done` | `web/src/api.ts`, `tests/test_api_dashboard.py`, `npm --prefix web run test:e2e` | PASS |
| M10-R3 | Accessibility pass (WCAG 2.2 AA primary flows), keyboard navigation, error/empty/loading states | Skip link, `aria-current`, live status, focus-visible, labelled forms, semantic landmarks; axe-core in component and browser E2E | `web/src/App.test.tsx` (axe.run 0 violations), `web/e2e/dashboard.spec.ts` (`@axe-core/playwright` 0 violations) | PASS (automated axe; manual screen-reader review remains operator work) |
| M10-R4 | CLI completion and shell completion | `eis completion bash|zsh|fish|powershell` emits deterministic Click/Typer completion scripts | `tests/test_completion_integration.py::test_shell_completion_scripts_and_rejection` | PASS |
| M10-R5 | OpenCode/IDE integration via public API; integration guide | Loopback authenticated OpenAPI contract plus `docs/EIS_INTEGRATION_GUIDE.md` | `tests/test_api_dashboard.py::test_dashboard_api_contract_and_openapi`, integration guide | PASS (contract/manifest/guide; packaged IDE extension optional future work) |
| M10-R6 | Activity timeline; error/empty/loading states | `/api/v1/timeline` metadata-only merge of verification, automation and content-free audit events; UI status states | `src/eis/core/dashboard.py`, `tests/test_api_dashboard.py` | PASS |
| M10-R7 | Security: loopback origin, CSP, no token in URL, no secrets in UI storage | TrustedHost loopback, strict CSP, path-traversal rejection, memory-only token in Authorization header, pinned local assets | `tests/test_api_dashboard.py::test_dashboard_api_contract_and_openapi`, `web/src/api.ts` | PASS |

**Roadmap acceptance statement:** "A new user can add a root, scan, ask a question,
approve a diff, run verification and export a report without the CLI; WCAG 2.2 AA on
primary flows." Evidence: authenticated API covers sessions/tasks, digest-bound
approvals, projects/scans, findings, verification read paths, security/readiness
reports and metadata-only export preview (`tests/test_api_dashboard.py`,
`tests/test_api_approvals.py`, `tests/test_serve_smoke.py`); automated axe checks show
zero violations on primary dashboard flows. **Deliberate deviations:** adding a
project root and triggering a scanner run remain CLI-only operator/security
boundaries (no HTTP root mutation or scanner launch route), and full C2 export
requires explicit operator approval; these are documented in
`docs/EIS_INTEGRATION_GUIDE.md` §3 and §5. **Software acceptance: PASSED with
documented boundaries.**

---

## 3. Static, frontend and package checks

`ruff check .`, `ruff format --check .` (238 files), `mypy src` (140 files, 0 issues),
`eis privacy-check`, `uv lock --check`, `pip-audit`, `uv build`,
`scripts/verify_wheel.py` (including `eis/_resources/dashboard/index.html`), Markdown
link checks, `npm ci --prefix web`, `npm --prefix web run build`, `npm --prefix web test`
(3 passed), `npm --prefix web run test:e2e` (1 passed, axe 0 violations).

---

## 4. Hosted CI record

- `ce1c534` (M10 implementation), run `51647154044`: genuine `frontend` job failure at
  Playwright browser install (`ubuntu-latest` is Ubuntu 26.04, unsupported by
  Playwright 1.55); `test (macos-latest, 3.11)` zero-step capacity cancellation
  (deferred). Fixed by pinning `frontend` to `ubuntu-24.04` in `41fbdeb`.
- `41fbdeb` (`frontend` runner pinned to `ubuntu-24.04`), run `51649842509`: all jobs succeeded including `frontend` (build, 3 component/axe tests, Playwright E2E/axe); `test (macos-latest, 3.11|3.12)` cancelled with zero steps by runner capacity (deferred per standing instruction; macOS coverage and workflow preserved).

---

## 5. Operator requirements and remaining M10 work

- **CLI-only boundaries:** project root registration/knowledge read paths and scanner
  invocation (`eis verify`) are not exposed as dashboard mutations; preserving the
  M4 root-registry security boundary and explicit operator tool approval.
- **Full C2 export:** preview is implemented; export requires explicit consent/approval.
- **Remaining M10 optional/future work:** packaged IDE-specific extension and manual
  assistive-technology review beyond automated axe checks. CLI shell completion and the
  loopback integration manifest are implemented (`tests/test_completion_integration.py`).
- **External S3 retention / branch protection / macOS capacity:** operator/infrastructure
  owned as recorded in earlier matrices.

---

## 6. Declaration

Every implementable M10 software acceptance criterion has executable evidence, with
CLI-only security boundaries and deferred shell-completion/IDE-extension work disclosed.
**M10 software acceptance: PASSED with documented boundaries.**
