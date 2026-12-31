import { expect, test } from "@playwright/test";

test.describe("findings", () => {
  test("filters by severity and keeps the filter in the URL", async ({ page }) => {
    await page.goto("/findings");
    await page.getByLabel("Severity").selectOption("high");
    await expect(page).toHaveURL(/severity=high/);
    await expect(page.getByText(/for the asset|shown/i)).toBeVisible();
    const badges = page.locator("article span.uppercase");
    const count = await badges.count();
    expect(count).toBeGreaterThan(0);
    for (let i = 0; i < count; i += 1) await expect(badges.nth(i)).toHaveText("High");
  });

  test("keeps demo findings read-only", async ({ page }) => {
    await page.goto("/findings");
    const demo = page.locator("article", { hasText: "Demo" }).first();
    await expect(demo).toBeVisible();
    await expect(demo.getByLabel("Finding status")).toBeDisabled();
  });

  test("updates a real finding's status with a note", async ({ page, request, baseURL }) => {
    test.setTimeout(150_000);
    // Needs a real scan (public internet). Skip rather than fail when the network is unavailable.
    const asset = await request.post(`${baseURL}/api/v1/assets`, { data: { type: "website", name: `E2E findings ${Date.now()}`, target: "example.com" } });
    expect(asset.status()).toBe(201);
    const assetId = (await asset.json()).id as string;
    const started = await request.post(`${baseURL}/api/v1/scans`, { data: { asset_id: assetId } });
    expect(started.status()).toBe(202);
    const scanId = (await started.json()).id as string;
    let status = "queued";
    for (let i = 0; i < 45 && ["queued", "running"].includes(status); i += 1) {
      await page.waitForTimeout(2000);
      status = (await (await request.get(`${baseURL}/api/v1/scans/${scanId}`)).json()).status;
    }
    const findings = await (await request.get(`${baseURL}/api/v1/findings?asset_id=${assetId}`)).json();
    test.skip(status !== "completed" || findings.length === 0, `scan ended as ${status} with ${findings.length} findings (network?)`);

    await page.goto(`/findings?asset=${assetId}&status=all`);
    const first = page.locator("article").first();
    await first.getByLabel("Finding status").selectOption("accepted_risk");
    await first.getByPlaceholder(/Why is this risk accepted/).fill("Accepted for the e2e run");
    await first.getByRole("button", { name: "Save note" }).click();
    await expect(page.getByText("Finding updated").first()).toBeVisible();
    await expect(first.getByLabel("Finding status")).toHaveValue("accepted_risk");
    await expect(first.getByText(/Accepted for the e2e run/).first()).toBeVisible();
  });

  test("exports open findings as CSV", async ({ request, baseURL }) => {
    const res = await request.get(`${baseURL}/api/v1/findings/export?format=csv&status=open`);
    expect(res.status()).toBe(200);
    expect(res.headers()["content-type"]).toContain("text/csv");
    const body = await res.text();
    expect(body.split("\r\n")[0]).toBe("id,asset,check_id,title,severity,confidence,status,observed,detected_at,remediation");
    // Formula-injection protection: no cell may start with =, + or @ (quotes/commas handled by the CSV writer).
    for (const line of body.split("\r\n").slice(1)) {
      for (const cell of line.split(",")) expect(cell.replace(/^"/, "").replace(/^'/, "")[0] ?? "").not.toMatch(/[=+@]/);
    }
  });
});
