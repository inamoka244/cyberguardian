import { expect, test } from "@playwright/test";
import { expectCleanPage, NAV_LABELS } from "./helpers";

test.describe("navigation and layout", () => {
  test("every navigation entry opens its page with a heading", async ({ page }) => {
    await page.goto("/");
    for (const label of NAV_LABELS) {
      const link = page.locator("nav").getByRole("link", { name: label, exact: true }).first();
      await link.click();
      await expect.poll(() => new URL(page.url()).pathname).toBe(linkDestination(label));
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expectCleanPage(page);
      await expect(link).toHaveAttribute("aria-current", "page");
    }
  });

  test("unknown pages show the not-found screen", async ({ page }) => {
    const response = await page.goto("/does-not-exist");
    expect(response?.status()).toBe(404);
    await expect(page.getByText(/not found|couldn't find/i)).toBeVisible();
  });

  test("the browser never receives the API token", async ({ page }) => {
    const leaks: string[] = [];
    page.on("response", async (res) => {
      const type = res.headers()["content-type"] ?? "";
      if (!type.includes("text") && !type.includes("json")) return;
      try {
        const body = await res.text();
        if (/Bearer\s+[A-Za-z0-9_\-]{20,}/.test(body)) leaks.push(res.url());
      } catch {
        // streaming body: ignore
      }
    });
    await page.goto("/settings");
    await page.goto("/websites");
    expect(leaks).toEqual([]);
  });
});

const DESTINATIONS: Record<string, string> = {
  Dashboard: "/",
  Devices: "/devices",
  Websites: "/websites",
  Repositories: "/repositories",
  Scans: "/scans",
  Findings: "/findings",
  Remediation: "/remediation",
  "AI Assistant": "/assistant",
  Reports: "/reports",
  Settings: "/settings",
  "About & help": "/about",
};

function linkDestination(label: string): string {
  const destination = DESTINATIONS[label];
  if (!destination) throw new Error(`No destination mapped for ${label}`);
  return destination;
}
