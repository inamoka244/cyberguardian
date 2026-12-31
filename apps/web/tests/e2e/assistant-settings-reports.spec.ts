import { expect, test } from "@playwright/test";

test.describe("AI assistant", () => {
  test("explains that no provider is configured instead of pretending", async ({ page }) => {
    await page.goto("/assistant");
    const configured = await page.getByRole("button", { name: /Send/ }).count();
    if (configured === 0) {
      await expect(page.getByText("No AI provider configured")).toBeVisible();
      await expect(page.getByRole("link", { name: "Open Settings" })).toBeVisible();
    } else {
      await expect(page.getByLabel("Your question")).toBeVisible();
    }
  });
});

test.describe("settings", () => {
  test("shows write-only API key fields and the server summary", async ({ page }) => {
    await page.goto("/settings");
    await expect(page.getByLabel(/API key/).first()).toHaveAttribute("type", "password");
    await expect(page.getByText("Storage backend", { exact: true })).toBeVisible();
    await expect(page.getByText("Scoring policy", { exact: true })).toBeVisible();
  });

  test("saves the remediation policy", async ({ page }) => {
    await page.goto("/settings");
    await page.getByRole("switch", { name: "Allow remediation on this server" }).check();
    await page.getByRole("button", { name: "Save remediation policy" }).click();
    await expect(page.getByText("Remediation policy saved")).toBeVisible();
  });
});

test.describe("reports", () => {
  test("generates a report and downloads it as Markdown", async ({ page }) => {
    await page.goto("/reports");
    await page.getByLabel("Title", { exact: true }).fill(`E2E report ${Date.now()}`);
    await page.getByRole("checkbox").first().check();
    await page.getByRole("button", { name: /Generate report/ }).click();
    await expect(page.getByText("Report generated")).toBeVisible();
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: /Markdown/ }).first().click()]);
    expect(download.suggestedFilename()).toMatch(/\.md$/);
    const path = await download.path();
    const fs = await import("node:fs/promises");
    const content = await fs.readFile(path!, "utf8");
    expect(content).toContain("E2E report");
  });
});
