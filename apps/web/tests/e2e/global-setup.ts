import { request } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/** Signs in once so every test starts with a valid session cookie. */
export default async function globalSetup() {
  const baseURL = process.env.PLAYWRIGHT_BASE_URL || `http://127.0.0.1:${process.env.CYBERGUARDIAN_E2E_WEB_PORT || 3100}`;
  const dataDir = path.join(__dirname, "..", "..", ".e2e-data");
  fs.mkdirSync(dataDir, { recursive: true });
  const context = await request.newContext({ baseURL });
  const res = await context.post("/api/login", { data: { password: process.env.CYBERGUARDIAN_E2E_PASSWORD || "e2e-password" } });
  if (res.status() !== 200) throw new Error(`E2E login failed: HTTP ${res.status()} ${await res.text()}`);
  await context.storageState({ path: path.join(dataDir, "storage-state.json") });
  await context.dispose();
}
