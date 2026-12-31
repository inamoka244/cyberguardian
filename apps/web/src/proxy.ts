import { NextRequest, NextResponse } from "next/server";
import { authEnabled, SESSION_COOKIE, verifySession } from "@/lib/auth";

/**
 * Login gate for hosted deployments. Activated only when CYBERGUARDIAN_WEB_PASSWORD is set;
 * local installs without it stay open (the API token never reaches the browser either way).
 */
export function proxy(req: NextRequest) {
  if (!authEnabled()) return NextResponse.next();
  const { pathname } = req.nextUrl;
  if (pathname === "/login" || pathname === "/api/login") return NextResponse.next();
  if (verifySession(req.cookies.get(SESSION_COOKIE)?.value)) return NextResponse.next();
  if (pathname.startsWith("/api/")) {
    return NextResponse.json({ detail: "Sign in to use CyberGuardian." }, { status: 401 });
  }
  const target = req.nextUrl.clone();
  target.pathname = "/login";
  target.search = "";
  target.searchParams.set("next", pathname);
  return NextResponse.redirect(target);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
