import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { NextRequest, NextResponse } from "next/server";
import { API_BASE } from "@/lib/api";

// Browser → Next.js → FastAPI proxy for mutations and downloads. The bearer token is added
// here, on the server, so it is never embedded in client code. Same-origin only: browsers
// attach Origin/cookies and the API additionally checks the Origin header.

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const MAX_BODY = 2 * 1024 * 1024;

export async function GET(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, ctx, undefined);
}
export async function POST(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, ctx, await req.text());
}
export async function PUT(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, ctx, await req.text());
}
export async function PATCH(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, ctx, await req.text());
}
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, ctx, undefined);
}

async function proxy(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }, body?: string) {
  const { path } = await ctx.params;
  if (!ALLOWED_METHODS.has(req.method)) return NextResponse.json({ detail: "Method not allowed" }, { status: 405 });
  // The route is mounted at /api/*; only the versioned API namespace may be proxied.
  if (path[0] !== "v1" || path.some((segment) => !/^[A-Za-z0-9._~-]+$/.test(segment))) {
    return NextResponse.json({ detail: "Not Found" }, { status: 404 });
  }
  if (body && body.length > MAX_BODY) return NextResponse.json({ detail: "Request body too large" }, { status: 413 });
  const target = `${API_BASE}/api/${path.join("/")}${req.nextUrl.search}`;
  const headers: Record<string, string> = { Accept: "application/json" };
  const auth = tokenHeader();
  if (auth) headers.Authorization = auth;
  if (body !== undefined) headers["Content-Type"] = req.headers.get("content-type") || "application/json";
  try {
    const upstream = await fetch(target, { method: req.method, headers, body, cache: "no-store" });
    const outHeaders = new Headers();
    for (const key of ["content-type", "content-disposition", "x-content-type-options", "content-security-policy", "retry-after"]) {
      const value = upstream.headers.get(key);
      if (value) outHeaders.set(key, value);
    }
    outHeaders.set("Cache-Control", "no-store");
    return new NextResponse(upstream.body, { status: upstream.status, headers: outHeaders });
  } catch {
    return NextResponse.json({ detail: "The CyberGuardian API is not reachable. Start it with `cyberguardian-api`." }, { status: 502 });
  }
}

function tokenHeader(): string | null {
  const env = process.env.CYBERGUARDIAN_API_TOKEN;
  if (env && env.trim()) return `Bearer ${env.trim()}`;
  try {
    const file = join(process.env.CYBERGUARDIAN_DATA_DIR || "./data", "api_token");
    if (existsSync(file)) return `Bearer ${readFileSync(file, "utf8").trim()}`;
  } catch {
    return null;
  }
  return null;
}
