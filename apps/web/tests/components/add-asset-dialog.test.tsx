import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AddAssetDialog, repoSchema, websiteSchema } from "@/components/app/add-asset-dialog";
import { ToastProvider } from "@/components/ui";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: vi.fn(), push: vi.fn(), replace: vi.fn() }),
}));

describe("website form schema", () => {
  it("accepts a public hostname", () => {
    expect(websiteSchema.safeParse({ name: "Company site", target: "example.com" }).success).toBe(true);
  });

  it.each(["localhost", "127.0.0.1", "10.0.0.5", "192.168.1.10", "172.16.0.1", "169.254.169.254", "0.0.0.0", "app.localhost"])("rejects local or private target %s before any network call", (target) => {
    const result = websiteSchema.safeParse({ name: "x", target });
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues[0].message).toMatch(/Local and private addresses/);
  });

  it("rejects credentials embedded in URLs and whitespace", () => {
    expect(websiteSchema.safeParse({ name: "x", target: "https://user:pass@example.com" }).success).toBe(false);
    expect(websiteSchema.safeParse({ name: "x", target: "example .com" }).success).toBe(false);
  });

  it("requires a name", () => {
    expect(websiteSchema.safeParse({ name: "", target: "example.com" }).success).toBe(false);
  });
});

describe("repository form schema", () => {
  it("accepts owner/repository and GitHub URLs", () => {
    expect(repoSchema.safeParse({ name: "svc", target: "octocat/Hello-World" }).success).toBe(true);
    expect(repoSchema.safeParse({ name: "svc", target: "https://github.com/octocat/Hello-World.git/" }).success).toBe(true);
  });

  it("rejects paths outside GitHub and malformed tokens", () => {
    expect(repoSchema.safeParse({ name: "svc", target: "https://evil.example/o/r" }).success).toBe(false);
    expect(repoSchema.safeParse({ name: "svc", target: "o/r", token: "not-a-token" }).success).toBe(false);
    expect(repoSchema.safeParse({ name: "svc", target: "o/r", token: "github_pat_abc123" }).success).toBe(true);
  });
});

describe("AddAssetDialog", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows validation errors without calling the API when the target is local", async () => {
    const user = userEvent.setup();
    render(<ToastProvider><AddAssetDialog kind="website" /></ToastProvider>);
    await user.click(screen.getByRole("button", { name: /add website/i }));
    await user.type(screen.getByLabelText("Name"), "Intranet");
    await user.type(screen.getByLabelText(/^Hostname/), "192.168.1.20");
    await user.click(screen.getByRole("button", { name: "Add asset" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Local and private addresses cannot be scanned");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("submits a valid website and keeps the token out of the request body", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe("/api/v1/assets");
      expect(JSON.parse(String(init?.body))).toEqual({ type: "github_repository", name: "Service", target: "octocat/Hello-World" });
      return new Response(JSON.stringify({ id: "ast_9" }), { status: 201 });
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<ToastProvider><AddAssetDialog kind="github_repository" /></ToastProvider>);
    await user.click(screen.getByRole("button", { name: /add repository/i }));
    await user.type(screen.getByLabelText("Name"), "Service");
    await user.type(screen.getByLabelText(/^Repository/), "octocat/Hello-World");
    await user.type(screen.getByLabelText(/GitHub token/), "github_pat_abc123");
    await user.click(screen.getByRole("button", { name: "Add asset" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(window.sessionStorage.getItem("cg:token:ast_9")).toBe("github_pat_abc123");
  });
});
