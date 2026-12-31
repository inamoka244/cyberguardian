import { expect, test } from "@playwright/test";

// Deliberately start without the shared session cookie.
test.use({ storageState: { cookies: [], origins: [] } });

test.describe("hosted-deployment login gate", () => {
  test("redirects anonymous browsers to the login page", async ({ page }) => {
    const response = await page.goto("/websites");
    if (response?.status() === 200 && !page.url().includes("/login")) test.skip("this instance has no web password configured");
    await expect(page).toHaveURL(/\/login\?next=%2Fwebsites/);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  });

  test("refuses API access without a session", async ({ request, baseURL }) => {
    const res = await request.get(`${baseURL}/api/v1/findings`);
    if (res.status() === 200) test.skip("this instance has no web password configured");
    expect(res.status()).toBe(401);
  });

  test("rejects a wrong password, then accepts the right one and honours the redirect", async ({ page }) => {
    await page.goto("/scans");
    if (!page.url().includes("/login")) test.skip("this instance has no web password configured");
    await page.getByLabel("Password").fill("not-the-password");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText("Incorrect password.")).toBeVisible();
    await page.getByLabel("Password").fill(process.env.CYBERGUARDIAN_E2E_PASSWORD || "e2e-password");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/scans$/);
    await expect(page.getByRole("heading", { level: 1, name: "Scans" })).toBeVisible();
  });

  test("rate-limits repeated failures", async ({ request, baseURL }) => {
    const probe = await request.post(`${baseURL}/api/login`, { data: { password: "x" } });
    if (probe.status() === 400) test.skip("this instance has no web password configured");
    let last = probe.status();
    for (let i = 0; i < 6; i += 1) last = (await request.post(`${baseURL}/api/login`, { data: { password: "x" } })).status();
    expect(last).toBe(429);
  });
});
