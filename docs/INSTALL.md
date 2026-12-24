# EIS Installation Guides

Requirements: Python 3.11-3.12, `uv` 0.11+, optional Node 24 for the dashboard build,
optional Linux Docker/Podman for T2 isolation.

## Windows 11 (primary development host)
```powershell
uv sync --locked --all-extras
uv run --locked eis doctor
uv run --locked eis serve --host 127.0.0.1 --port 8765
```
T1 on Windows is **not** a security boundary; untrusted project verification requires
T2 on Linux and fails closed with `isolation_unavailable`.

## Linux (x86_64)
```bash
uv sync --locked --all-extras
uv run --locked eis doctor
uv run --locked eis serve --host 127.0.0.1 --port 8765
```
For T2, set `EIS_T2_IMAGE` to an immutable digest and `EIS_T2_SECCOMP` to an approved
profile; see [EIS_EXECUTION_AND_PERMISSION_MODEL.md](EIS_EXECUTION_AND_PERMISSION_MODEL.md).

## macOS (Apple Silicon / Intel)
```bash
uv sync --locked --all-extras
uv run --locked eis doctor
uv run --locked eis serve --host 127.0.0.1 --port 8765
```

## Dashboard
```bash
npm ci --prefix web
npm --prefix web run build
```
Then open `http://127.0.0.1:8765/dashboard` and enter the token from `eis api-token`.

## Quick profile and verification
```bash
uv run --locked eis project register demo samples/synthetic-python
uv run --locked eis project scan demo
uv run --locked eis verify demo --scanner pytest
uv run --locked eis report readiness demo
```
No `.env` is required (`EIS_DISABLE_DOTENV=1` is supported); no provider credentials are
needed for local verification. See [EIS_INTEGRATION_GUIDE.md](EIS_INTEGRATION_GUIDE.md).
