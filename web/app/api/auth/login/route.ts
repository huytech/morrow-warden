import { NextRequest, NextResponse } from "next/server";
import { adminUsername, createSession, secureCookie, sessionMaxAge, SESSION_COOKIE, verifyPassword } from "../../../../lib/auth";
import { clearLoginFailures, loginAllowed, recordLoginFailure } from "../../../../lib/login-rate-limit";

export const runtime = "nodejs";

async function auditLogin(success: boolean, ip: string, username: string) {
  const base = (process.env.WARDEN_API_URL || "http://127.0.0.1:9080").replace(/\/$/, "");
  const token = process.env.WARDEN_ADMIN_TOKEN;
  if (!token) return;
  try {
    await fetch(`${base}/api/v1/auth-events`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": token },
      body: JSON.stringify({ success, ip, username }),
      signal: AbortSignal.timeout(3000),
    });
  } catch { /* Login must remain available if audit persistence is temporarily unavailable. */ }
}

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
    await auditLogin(false, ip, username);
    return NextResponse.json({ error: "Incorrect username or password" }, { status: 401 });
  }

  clearLoginFailures(ip);
  console.info("admin signed in", { ip, username });
  await auditLogin(true, ip, username);
  const response = NextResponse.json({ authenticated: true });
  response.cookies.set(SESSION_COOKIE, createSession(username), { httpOnly: true, secure: secureCookie(), sameSite: "strict", path: "/", maxAge: sessionMaxAge });
  return response;
}
