import { expect, test } from "@playwright/test";
import { expectCleanPage } from "./helpers";

test.describe("dashboard", () => {
  test("labels demo data and shows a deterministic score", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("status").filter({ hasText: "Demo workspace" })).toBeVisible();
    await expect(page.getByRole("img", { name: /Security score \d+ out of 100/ })).toBeVisible();
    await expect(page.getByText("Deterministic scoring policy")).toBeVisible();
    await expectCleanPage(page);
  });

  test("links recommended actions to the findings page", async ({ page }) => {
    await page.goto("/");
    const first = page.getByRole("link", { name: /Open remediation/ });
    await expect(first).toBeVisible();
    await first.click();
    await expect(page).toHaveURL(/\/remediation$/);
    await expect(page.getByRole("heading", { level: 1, name: "Remediation" })).toBeVisible();
  });
});
