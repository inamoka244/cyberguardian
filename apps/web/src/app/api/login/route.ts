import { NextRequest, NextResponse } from "next/server";
import { authEnabled, clearCookie, clearLoginFailures, createSession, loginBlocked, recordLoginFailure, sessionCookie, verifyPassword } from "@/lib/auth";

const MAX_BODY = 4096;

export async function POST(req: NextRequest) {
  if (!authEnabled()) return NextResponse.json({ detail: "Login is not required on this deployment." }, { status: 400 });
  const key = clientKey(req);
  if (loginBlocked(key)) return NextResponse.json({ detail: "Too many attempts. Try again in 15 minutes." }, { status: 429 });
  let body: unknown;
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) return NextResponse.json({ detail: "Request too large" }, { status: 413 });
    body = JSON.parse(text);
  } catch {
    return NextResponse.json({ detail: "Invalid request" }, { status: 400 });
  }
  const password = typeof body === "object" && body && "password" in body ? String((body as { password: unknown }).password ?? "") : "";
  if (!verifyPassword(password)) {
    recordLoginFailure(key);
    return NextResponse.json({ detail: "Incorrect password." }, { status: 401 });
  }
  clearLoginFailures(key);
  const secure = req.headers.get("x-forwarded-proto") === "https";
  const response = NextResponse.json({ ok: true });
  response.headers.set("Cache-Control", "no-store");
  response.headers.set("Set-Cookie", sessionCookie(createSession(), secure));
  return response;
}

export async function DELETE() {
  const response = NextResponse.json({ ok: true });
  response.headers.set("Set-Cookie", clearCookie());
  return response;
}

function clientKey(req: NextRequest): string {
  const forwarded = req.headers.get("x-forwarded-for");
  const ip = forwarded ? forwarded.split(",")[0].trim() : (req.headers.get("x-real-ip") ?? "local");
  return ip.slice(0, 64);
}
