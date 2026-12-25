# EIS Dashboard and Integration Guide (M10)

Related: [EIS_API_SPECIFICATION.md](EIS_API_SPECIFICATION.md),
[EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md) (ADR-103/104),
[EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md).

---

## 1. Local dashboard

1. Build the pinned frontend once: `npm ci --prefix web && npm --prefix web run build`.
   This type-checks, builds `web/dist` and copies the assets into
   `src/eis/_resources/dashboard` (packaged in the wheel).
2. Start the local API: `eis serve --host 127.0.0.1 --port 8765` (loopback only,
   `TrustedHostMiddleware` allows `127.0.0.1`, `localhost` and `[::1]`).
3. Open `http://127.0.0.1:8765/dashboard` and paste the local token from
   `eis api-token` into **Settings → Local API token**. The token is held in React
   memory only (never in URL, localStorage or sessionStorage) and sent in the
   `Authorization: Bearer <token>` header.
4. Navigate with the tab-accessible sidebar (Overview, Projects, Sessions,
   Approvals, Findings, Knowledge, Skills, Runs, Settings). Loading, empty and
   error states are explicit; `Skip to content` is the first focusable element.

Static assets are served with a strict CSP (`default-src 'self'`,
`connect-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`) and
path-traversal rejection. No CDN, external font or remote endpoint is used.

## 2. Loopback API for IDE / OpenCode integrations

All routes except `/health`, `/api/v1/meta`, `/api/v1/openapi.json` and static
`/dashboard` assets require the local bearer token. Unknown query parameters are
rejected (400). Every request carries a validated `X-Correlation-ID`; structured
logs are content-free.

| Need | Route |
|---|---|
| Sessions / tasks | `POST/GET /api/v1/sessions`, `POST /api/v1/sessions/{id}/tasks`, `GET /api/v1/tasks/{id}` |
| Approvals (digest-bound) | `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decision`, `POST /api/v1/approvals/{id}/execute` |
| Verification runs / tests | `GET /api/v1/verifications`, `GET /api/v1/verifications/{run_id}` |
| Findings | `GET /api/v1/findings?run_id=...` |
| Security / readiness reports | `GET /api/v1/reports/security?project_id=...`, `GET /api/v1/reports/readiness?project_id=...` |
| Export preview (no export) | `GET /api/v1/exports/preview?project_id=...` |
| Activity timeline / SSE | `GET /api/v1/timeline`, `GET /api/v1/events` |

SSE emits content-free audit frames (`seq`, `event_type`, `actor`, `subject_type`,
`event_hash`, `occurred_at_ms`) followed by `event: done`. The dashboard's
`subscribeEvents()` uses `fetch` with `Authorization` header and bounded
reconnect (max 5 retries, 1–8s backoff), avoiding tokens in URLs.

## 3. CLI parity and deliberate boundaries

| CLI | API equivalent |
|---|---|
| `eis verify …`, `eis run-status`, `eis findings` | `/api/v1/verifications*`, `/api/v1/findings` |
| `eis report security|readiness`, `eis export --preview` | `/api/v1/reports/*`, `/api/v1/exports/preview` |
| `eis approvals`, `eis approve` | `/api/v1/approvals*` |
| `eis ask`, `eis task show` | `/api/v1/sessions*`, `/api/v1/tasks/{id}` |

**CLI-only by design:** registering or moving a project root (`eis project
register`) and private incident knowledge read paths are not exposed as HTTP
mutation/read routes; roots are an operator security boundary and private
incident text must not enter browser contexts. The Knowledge view discloses this
explicitly. Consequential approval decisions require the exact approval digest
in the API and are never auto-approved by the UI.

## 4. Verification

- `npm --prefix web run build` (TypeScript + Vite + asset copy)
- `npm --prefix web test` (3 Vitest component tests including `axe-core`)
- `npm --prefix web run test:e2e` (Playwright + `@axe-core/playwright` against a
  real `eis serve` subprocess with `EIS_DISABLE_DOTENV=1`)
- Hosted `frontend` CI job uses pinned actions and Node 24.

## 4.1 CLI completion and IDE manifest

```bash
eis completion bash   # or zsh, fish, powershell
eis integration-manifest
```

`eis integration-manifest` prints a deterministic metadata-only manifest (loopback base,
bearer auth scheme, OpenAPI path list, trusted hosts, dashboard path and CLI-only
boundaries) for IDE/OpenCode integration setup without contacting a server.

## 5. Limitations

CLI shell completion and a publishable IDE extension package are not included in
this slice; external integrations can use the documented loopback OpenAPI
contract (`/api/v1/openapi.json`). No cloud provider, external OAuth or remote
dashboard hosting is configured.
