// Captures README screenshots from a running demo-mode stack (no fake data is rendered by the app).
// Usage: node scripts/screenshots.mjs <baseURL> <outputDir>
import { chromium } from "@playwright/test";
import path from "node:path";

const [baseURL = "http://127.0.0.1:3100", out = path.resolve("../../docs/screenshots")] = process.argv.slice(2);
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });

async function shot(name, url, { settle = 1200, fullPage = false } = {}) {
  await page.goto(`${baseURL}${url}`, { waitUntil: "networkidle" });
  await page.waitForTimeout(settle);
  await page.screenshot({ path: path.join(out, `${name}.png`), fullPage });
  console.log(`captured ${name}.png`);
}

await shot("dashboard", "/");
await shot("websites", "/websites");
await shot("scan-detail", "/scans", { settle: 800 });
const scanLink = page.locator('a[href^="/scans/scn_"]').first();
await scanLink.click();
await page.waitForTimeout(1500);
await page.getByText("Evidence and references").first().click().catch(() => {});
await page.waitForTimeout(500);
await page.screenshot({ path: path.join(out, "scan-detail.png") });
console.log("captured scan-detail.png");
await shot("findings", "/findings");
await shot("remediation", "/remediation");
await shot("settings", "/settings");
await browser.close();
