import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));

describe("web login helpers", () => {
  beforeEach(async () => {
    process.env.CYBERGUARDIAN_WEB_SECRET = "unit-test-secret";
    process.env.CYBERGUARDIAN_WEB_PASSWORD = "correct horse battery staple";
    vi.resetModules();
  });
  afterEach(() => {
    delete process.env.CYBERGUARDIAN_WEB_SECRET;
    delete process.env.CYBERGUARDIAN_WEB_PASSWORD;
  });

  it("issues sessions that verify until they expire", async () => {
    const auth = await import("@/lib/auth");
    const now = Date.now();
    const cookie = auth.createSession(now);
    expect(auth.verifySession(cookie, now + 1000)).toBe(true);
    expect(auth.verifySession(cookie, now + 12 * 3600 * 1000 - 1)).toBe(true);
    expect(auth.verifySession(cookie, now + 12 * 3600 * 1000 + 1)).toBe(false);
  });

  it("rejects tampered, truncated and foreign sessions", async () => {
    const auth = await import("@/lib/auth");
    const cookie = auth.createSession();
    const [expires, signature] = cookie.split(".");
    expect(auth.verifySession(`${(Number.parseInt(expires, 36) + 1000).toString(36)}.${signature}`)).toBe(false);
    expect(auth.verifySession(`${expires}.${signature.slice(0, -2)}xx`)).toBe(false);
    expect(auth.verifySession(expires)).toBe(false);
    expect(auth.verifySession("")).toBe(false);
    expect(auth.verifySession(undefined)).toBe(false);
    process.env.CYBERGUARDIAN_WEB_SECRET = "another-secret";
    expect(auth.verifySession(cookie)).toBe(false);
  });

  it("checks the password in constant time and needs a secret", async () => {
    const auth = await import("@/lib/auth");
    expect(auth.verifyPassword("correct horse battery staple")).toBe(true);
    expect(auth.verifyPassword("wrong")).toBe(false);
    expect(auth.verifyPassword("")).toBe(false);
    delete process.env.CYBERGUARDIAN_WEB_SECRET;
    process.env.CYBERGUARDIAN_DATA_DIR = "/nonexistent";
    expect(auth.verifyPassword("correct horse battery staple")).toBe(false);
  });

  it("blocks a client after five failed attempts for 15 minutes", async () => {
    const auth = await import("@/lib/auth");
    const now = Date.now();
    for (let i = 0; i < 5; i += 1) auth.recordLoginFailure("1.2.3.4", now);
    expect(auth.loginBlocked("1.2.3.4", now)).toBe(true);
    expect(auth.loginBlocked("1.2.3.4", now + 15 * 60_000 + 1)).toBe(false);
    expect(auth.loginBlocked("5.6.7.8", now)).toBe(false);
    auth.clearLoginFailures("1.2.3.4");
    expect(auth.loginBlocked("1.2.3.4", now)).toBe(false);
  });

  it("marks cookies HttpOnly and only Secure behind TLS", async () => {
    const auth = await import("@/lib/auth");
    expect(auth.sessionCookie("abc", false)).toBe("cg_session=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200");
    expect(auth.sessionCookie("abc", true)).toContain("; Secure");
    expect(auth.clearCookie()).toContain("Max-Age=0");
  });
});
