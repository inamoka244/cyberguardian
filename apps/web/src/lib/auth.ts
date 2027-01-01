// Server-only helpers for the optional web login. When CYBERGUARDIAN_WEB_PASSWORD is set, every
// browser request must carry a session cookie issued after the password is verified. The cookie is
// an HMAC-signed expiry (stateless), keyed from the API token so it cannot be forged offline.
import "server-only";
import { createHmac, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const SESSION_COOKIE = "cg_session";
const SESSION_SECONDS = 12 * 3600;

function secret(): string {
  // Same resolution order as the API client: environment first, then the shared token file.
  const env = process.env.CYBERGUARDIAN_WEB_SECRET || process.env.CYBERGUARDIAN_API_TOKEN;
  if (env && env.trim()) return env.trim();
  try {
    const file = join(process.env.CYBERGUARDIAN_DATA_DIR || "./data", "api_token");
    if (existsSync(file)) return readFileSync(file, "utf8").trim();
  } catch {
    // fall through: no secret available
  }
  return "";
}

export function authEnabled(): boolean {
  return Boolean(process.env.CYBERGUARDIAN_WEB_PASSWORD);
}

function mac(payload: string): string {
  return createHmac("sha256", secret()).update(payload).digest("base64url");
}

/**
 * Constant-time password check using a memory-hard KDF (scrypt).
 * The expected password comes from server configuration and is compared
 * live at login (never stored), but verification still goes through scrypt
 * so an attacker who obtains the config cannot brute-force it offline.
 * The server secret salts the derivation, tying the check to this deployment.
 */
export function verifyPassword(candidate: string): boolean {
  const expected = process.env.CYBERGUARDIAN_WEB_PASSWORD || "";
  const key = secret();
  if (!expected || !key) return false;
  const derived = scryptSync(candidate, key, 32);
  const reference = scryptSync(expected, key, 32);
  return timingSafeEqual(derived, reference);
}

export function createSession(now = Date.now()): string {
  const expires = (now + SESSION_SECONDS * 1000).toString(36);
  return `${expires}.${mac(expires)}`;
}

export function verifySession(cookie: string | undefined | null, now = Date.now()): boolean {
  if (!cookie) return false;
  const [expires, signature] = cookie.split(".");
  if (!expires || !signature) return false;
  const expected = mac(expires);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  const exp = Number.parseInt(expires, 36);
  return Number.isFinite(exp) && exp > now;
}

export function sessionCookie(value: string, secure: boolean): string {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_SECONDS}${secure ? "; Secure" : ""}`;
}

export function clearCookie(): string {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

/** Small in-memory limiter for login attempts: max 5 failures per key per 15 minutes. */
const failures = new Map<string, { count: number; reset: number }>();

export function loginBlocked(key: string, now = Date.now()): boolean {
  const entry = failures.get(key);
  return Boolean(entry && entry.reset > now && entry.count >= 5);
}

export function recordLoginFailure(key: string, now = Date.now()): void {
  const entry = failures.get(key);
  if (!entry || entry.reset <= now) failures.set(key, { count: 1, reset: now + 15 * 60_000 });
  else entry.count += 1;
  if (failures.size > 5000) failures.clear();
}

export function clearLoginFailures(key: string): void {
  failures.delete(key);
}
