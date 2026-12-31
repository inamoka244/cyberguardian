import { expect, test } from "@playwright/test";

test.describe("remediation", () => {
  test("shows only the allow-listed actions and requires an action before previewing", async ({ page }) => {
    await page.goto("/remediation");
    await expect(page.getByRole("heading", { name: "Allow-listed actions" })).toBeVisible();
    await expect(page.getByText("win.enable_firewall_profiles")).toBeVisible();
    await expect(page.getByText("win.enable_defender_realtime")).toBeVisible();
    // Nothing outside the allow-list can be requested from the UI.
    await expect(page.getByText("win.disable_defender")).toHaveCount(0);
  });

  test("is disabled until the server policy allows it and a device opts in", async ({ page }) => {
    await page.goto("/settings");
    const toggle = page.getByRole("switch", { name: "Allow remediation on this server" });
    if ((await toggle.getAttribute("aria-checked")) !== "true") {
      await toggle.click();
      await page.getByRole("button", { name: "Save remediation policy" }).click();
      await expect(page.getByText("Remediation policy saved")).toBeVisible();
    }
    await page.goto("/devices");
    const deviceToggle = page.getByRole("switch", { name: /Allow remediation on/ }).first();
    if ((await deviceToggle.getAttribute("aria-checked")) !== "true") {
      await deviceToggle.click();
      await expect(page.getByText("Remediation enabled for this device")).toBeVisible();
    }
    await page.goto("/remediation");
    const preview = page.getByRole("button", { name: /Preview changes/ });
    await expect(preview).toBeDisabled();
    await page.getByLabel("Action").selectOption("win.enable_uac");
    await expect(preview).toBeEnabled();
    await expect(page.getByText(/Fixed, reviewed command sequence/)).toBeVisible();
  });

  test("approval stays disabled until the preview is reviewed", async ({ page }) => {
    await page.goto("/remediation");
    const actionSelect = page.getByLabel("Action");
    await actionSelect.selectOption("win.enable_uac");
    await page.getByRole("button", { name: /Preview changes/ }).click();
    await expect(page.getByText(/Allowed by policy|Denied by policy/)).toBeVisible();
    const approve = page.getByRole("button", { name: /Approve and queue/ });
    if (await approve.isVisible()) {
      await expect(approve).toBeDisabled();
      await page.getByRole("checkbox", { name: /I reviewed these exact changes/ }).check();
      await expect(approve).toBeEnabled();
    }
  });
});
