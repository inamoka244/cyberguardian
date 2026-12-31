import { afterEach, describe, expect, it, vi } from "vitest";
import { describeError, IN_PROGRESS_STATUSES, proxyGet, proxySend, ProxyError } from "@/lib/api-client";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("browser proxy helpers", () => {
  it("POSTs JSON to the same-origin proxy and returns the parsed body", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ id: "scn_1" }), { status: 202, headers: { "content-type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await proxySend<{ id: string }>("POST", "/scans", { asset_id: "ast_1" });
    expect(result).toEqual({ id: "scn_1" });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/scans", expect.objectContaining({ method: "POST", body: JSON.stringify({ asset_id: "ast_1" }) }));
  });

  it("throws a ProxyError carrying the server's detail for error responses", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail: "Policy denied this action; nothing was approved." }), { status: 403 })));
    await expect(proxySend("POST", "/remediation/approvals", {})).rejects.toMatchObject({ status: 403, message: "Policy denied this action; nothing was approved." });
    try {
      await proxySend("POST", "/remediation/approvals", {});
    } catch (err) {
      expect(err).toBeInstanceOf(ProxyError);
      expect(describeError(err)).toBe("Policy denied this action; nothing was approved.");
    }
  });

  it("falls back to a generic message when the error body is not JSON", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("bad gateway", { status: 502 })));
    await expect(proxySend("DELETE", "/scans/1")).rejects.toThrow("Request failed (502)");
  });

  it("returns undefined for 204 responses", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 204 })));
    await expect(proxySend<void>("DELETE", "/scans/1")).resolves.toBeUndefined();
  });

  it("GETs through the proxy without caching", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ status: "running" }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(proxyGet<{ status: string }>("/scans/1")).resolves.toEqual({ status: "running" });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/scans/1", expect.objectContaining({ cache: "no-store" }));
  });

  it("lists the statuses that count as in progress", () => {
    expect(IN_PROGRESS_STATUSES).toEqual(["queued", "running", "waiting_for_agent"]);
    expect(IN_PROGRESS_STATUSES).not.toContain("completed");
  });
});
