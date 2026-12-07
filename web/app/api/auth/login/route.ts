import { NextRequest, NextResponse } from "next/server";
import { adminUsername, createSession, secureCookie, sessionMaxAge, SESSION_COOKIE, verifyPassword } from "../../../../lib/auth";
import { clearLoginFailures, loginAllowed, recordLoginFailure } from "../../../../lib/login-rate-limit";

export const runtime = "nodejs";

function clientIP(request: NextRequest) {
  return request.headers.get("x-real-ip") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

export async function POST(request: NextRequest) {
  const ip = clientIP(request);
  const rate = loginAllowed(ip);
  if (!rate.allowed) {
    console.warn("admin sign-in rate limited", { ip });
    return NextResponse.json({ error: "Too many sign-in attempts. Try again later." }, { status: 429, headers: { "Retry-After": String(rate.retryAfter) } });
  }

  let input: { username?: unknown; password?: unknown };
  try { input = await request.json(); } catch { return NextResponse.json({ error: "Invalid request" }, { status: 400 }); }
  const username = typeof input.username === "string" ? input.username.trim() : "";
  const password = typeof input.password === "string" ? input.password : "";
  if (username.length > 80 || password.length > 256 || username !== adminUsername() || !verifyPassword(password)) {
    recordLoginFailure(ip);
    console.warn("admin sign-in failed", { ip });
    return NextResponse.json({ error: "Incorrect username or password" }, { status: 401 });
  }

  clearLoginFailures(ip);
  console.info("admin signed in", { ip, username });
  const response = NextResponse.json({ authenticated: true });
  response.cookies.set(SESSION_COOKIE, createSession(username), { httpOnly: true, secure: secureCookie(), sameSite: "strict", path: "/", maxAge: sessionMaxAge });
  return response;
}
