import { NextRequest, NextResponse } from "next/server";
import { currentSession } from "../../../../lib/auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  if (!await currentSession()) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  const { path } = await context.params;
  const base = (process.env.WARDEN_API_URL || "http://127.0.0.1:9080").replace(/\/$/, "");
  const token = process.env.WARDEN_ADMIN_TOKEN;
  if (!token) return NextResponse.json({ error: "Dashboard is not configured" }, { status: 503 });
  const url = new URL(`${base}/api/v1/${path.join("/")}`);
  request.nextUrl.searchParams.forEach((value, key) => url.searchParams.append(key, value));
  const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
  try {
    const response = await fetch(url, {
      method: request.method,
      headers: { "Content-Type": request.headers.get("content-type") || "application/json", "X-Admin-Token": token, "X-Operator-IP": request.headers.get("x-real-ip") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "" },
      body,
      cache: "no-store",
      signal: AbortSignal.timeout(12000),
    });
    return new NextResponse(response.body, {
      status: response.status,
      headers: { "Content-Type": response.headers.get("content-type") || "application/json", "Cache-Control": "no-store" },
    });
  } catch {
    return NextResponse.json({ error: "Morrow Warden API is unavailable" }, { status: 502 });
  }
}

export const GET = proxy;
export const POST = proxy;
