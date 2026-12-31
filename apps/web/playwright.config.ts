import path from "node:path";
import { defineConfig } from "@playwright/test";

/**
 * End-to-end tests run against the real stack in demo mode: the FastAPI backend seeded with
 * labelled example data plus the production Next.js build. Set PLAYWRIGHT_SKIP_SERVERS=1 to run
 * against an already-running instance (base URL via PLAYWRIGHT_BASE_URL).
 */
const WEB_PORT = Number(process.env.CYBERGUARDIAN_E2E_WEB_PORT || 3100);
const API_PORT = Number(process.env.CYBERGUARDIAN_E2E_API_PORT || 8791);
const DATA_DIR = path.join(__dirname, ".e2e-data");
const API_URL = `http://127.0.0.1:${API_PORT}`;
const API_BIN = path.resolve(__dirname, "..", "..", ".venv", "bin", "cyberguardian-api");
export const E2E_PASSWORD = process.env.CYBERGUARDIAN_E2E_PASSWORD || "e2e-password";
const STATE_FILE = path.join(DATA_DIR, "storage-state.json");
const PATH = process.env.PATH ?? "";

export default defineConfig({
  testDir: "./tests/e2e",
  globalSetup: "./tests/e2e/global-setup.ts",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : [["list"]],
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || `http://127.0.0.1:${WEB_PORT}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    storageState: STATE_FILE,
  },
  webServer: process.env.PLAYWRIGHT_SKIP_SERVERS
    ? undefined
    : [
        {
          command: `"${API_BIN}" --host 127.0.0.1 --port ${API_PORT}`,
          url: `${API_URL}/api/v1/health`,
          reuseExistingServer: !process.env.CI,
          timeout: 60_000,
          env: { CYBERGUARDIAN_DEMO_MODE: "true", CYBERGUARDIAN_DATA_DIR: DATA_DIR, CYBERGUARDIAN_ENVIRONMENT: "standalone", PATH },
        },
        {
          command: `next start -p ${WEB_PORT} -H 127.0.0.1`,
          url: `http://127.0.0.1:${WEB_PORT}`,
          reuseExistingServer: !process.env.CI,
          timeout: 120_000,
          env: {
            CYBERGUARDIAN_API_URL: API_URL,
            CYBERGUARDIAN_DATA_DIR: DATA_DIR,
            CYBERGUARDIAN_WEB_PASSWORD: E2E_PASSWORD,
            PATH,
          },
        },
      ],
});
