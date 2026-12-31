import { expect, test } from "@playwright/test";

test.describe("websites", () => {
  test("lists demo assets and refuses local targets in the add form", async ({ page }) => {
    await page.goto("/websites");
    await expect(page.getByRole("heading", { level: 1, name: "Websites" })).toBeVisible();
    await page.getByRole("button", { name: /add website/i }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).fill("Intranet");
    await dialog.getByLabel(/^Hostname/).fill("127.0.0.1");
    const requests: string[] = [];
    page.on("request", (r) => requests.push(r.url()));
    await dialog.getByRole("button", { name: "Add asset" }).click();
    await expect(dialog.getByRole("alert")).toContainText("Local and private addresses cannot be scanned");
    expect(requests.filter((u) => u.includes("/api/v1/assets"))).toEqual([]);
  });

  test("adds a public website asset", async ({ page }) => {
    await page.goto("/websites");
    await page.getByRole("button", { name: /add website/i }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).fill(`E2E site ${Date.now()}`);
    await dialog.getByLabel(/^Hostname/).fill(`${Date.now()}.example.org`);
    await dialog.getByRole("button", { name: "Add asset" }).click();
    await expect(page.getByText("Asset added")).toBeVisible();
    await expect(page.getByRole("link", { name: /E2E site/ })).toBeVisible();
    await page.screenshot({ path: "test-results/websites-after-add.png", fullPage: true });
  });
});
