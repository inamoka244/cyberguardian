import { expect, test } from "@playwright/test";
import { expectCleanPage } from "./helpers";

test.describe("scans", () => {
  test("opens a scan and inspects evidence for a check", async ({ page }) => {
    await page.goto("/scans");
    const first = page.getByRole("link", { name: /example\.com|django|Example/i }).first();
    await expect(first).toBeVisible();
    await first.click();
    await expect(page).toHaveURL(/\/scans\/scn_/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText(/example|django/i);
    await expect(page.getByText("Check results")).toBeVisible();
    const disclosure = page.getByText("Evidence and references").first();
    await disclosure.click();
    await expect(page.locator("dl").first()).toBeVisible();
    await expectCleanPage(page);
  });

  test("filters scans by status through the URL", async ({ page }) => {
    await page.goto("/scans");
    await page.getByLabel("Filter scans by status").selectOption("completed");
    await expect(page).toHaveURL(/status=completed/);
    await expect(page.getByText(/with status Completed/)).toBeVisible();
  });

  test("a missing scan renders the not-found page", async ({ page }) => {
    // With streaming, the HTTP status is already sent when notFound() runs, so assert the UI.
    await page.goto("/scans/scn_missing");
    await expect(page.getByText(/not found|couldn't find/i)).toBeVisible();
  });
});
