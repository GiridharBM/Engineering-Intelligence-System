import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  use: { baseURL: "http://127.0.0.1:8765", ...devices["Desktop Chrome"] },
  webServer: {
    command: "uv run --locked python -m eis serve --host 127.0.0.1 --port 8765",
    url: "http://127.0.0.1:8765/health",
    reuseExistingServer: false,
    timeout: 60_000,
    env: { EIS_DISABLE_DOTENV: "1" },
  },
});
