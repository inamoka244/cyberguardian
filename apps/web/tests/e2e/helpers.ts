import { expect, type Page } from "@playwright/test";

/** Pages must never show placeholder artefacts or leak internal errors into the UI. */
export async function expectCleanPage(page: Page) {
  const main = page.locator("main");
  await expect(main).toBeVisible();
  const text = (await main.innerText()) ?? "";
  expect(text, "no 'undefined' in page text").not.toMatch(/\bundefined\b/);
  expect(text, "no 'NaN' in page text").not.toMatch(/\bNaN\b/);
  expect(text, "no '[object Object]' in page text").not.toContain("[object Object]");
}

export const NAV_LABELS = ["Dashboard", "Devices", "Websites", "Repositories", "Scans", "Findings", "Remediation", "AI Assistant", "Reports", "Settings", "About & help"] as const;
