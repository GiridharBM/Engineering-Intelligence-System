# Contributing to EIS

1. Read [ARCHITECTURE.md](../AGENTS.md) if present and [EIS_ARCHITECTURE_DECISIONS.md](EIS_ARCHITECTURE_DECISIONS.md).
2. Run `uv sync --locked --all-extras`, `uv run --locked pytest -q`,
   `uv run --locked ruff check .`, `uv run --locked ruff format --check .`,
   `uv run --locked mypy src`, `uv run --locked eis privacy-check`,
   `uv run --locked python scripts/verify_wheel.py`.
3. For frontend changes also run `npm ci --prefix web`, `npm --prefix web run build`,
   `npm --prefix web test`, `npm --prefix web run test:e2e`.
4. Add an ADR for security-relevant or architectural changes; never edit historical
   migrations or weaken policy, isolation or tests.
5. Use synthetic fixtures only; never commit `.env`, credentials, private project data
   or real vulnerability exploitation payloads.
6. Contributor dry run: `uv run --locked eis release-check --strict` and
   `uv run --locked eis doctor`.
