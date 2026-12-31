import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScanButton, sessionToken } from "@/components/app/scan-button";
import { ToastProvider } from "@/components/ui";

const refresh = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh, push: vi.fn(), replace: vi.fn() }) }));

afterEach(() => {
  vi.unstubAllGlobals();
  refresh.mockClear();
});

describe("ScanButton", () => {
  it("starts a scan and refreshes server data", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ id: "scn_2" }), { status: 202 }));
    vi.stubGlobal("fetch", fetchMock);
    render(<ToastProvider><ScanButton assetId="ast_1" assetType="website" /></ToastProvider>);
    await userEvent.setup().click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(refresh).toHaveBeenCalled());
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/scans", expect.objectContaining({ method: "POST", body: JSON.stringify({ asset_id: "ast_1", extended: false, token: null }) }));
    expect(await screen.findByText("Scan started")).toBeInTheDocument();
  });

  it("requests an extended scan when asked to", async () => {
    const bodies: unknown[] = [];
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({ id: "scn_3" }), { status: 202 });
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<ToastProvider><ScanButton assetId="ast_1" assetType="website" extended /></ToastProvider>);
    await userEvent.setup().click(screen.getByRole("button", { name: "Run extended scan" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(bodies).toEqual([{ asset_id: "ast_1", extended: true, token: null }]);
  });

  it("sends a session token for repository scans and reports failures without refreshing", async () => {
    window.sessionStorage.setItem("cg:token:ast_r", "github_pat_xyz");
    expect(sessionToken("ast_r")).toBe("github_pat_xyz");
    const bodies: { token?: string }[] = [];
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({ detail: "GitHub rate limit exceeded" }), { status: 429 });
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<ToastProvider><ScanButton assetId="ast_r" assetType="github_repository" /></ToastProvider>);
    await userEvent.setup().click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("Could not start scan")).toBeInTheDocument();
    expect(bodies[0]?.token).toBe("github_pat_xyz");
    expect(refresh).not.toHaveBeenCalled();
  });
});
