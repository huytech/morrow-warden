import { NextResponse } from "next/server";
import { secureCookie, SESSION_COOKIE } from "../../../../lib/auth";

export async function POST() {
  const response = NextResponse.json({ authenticated: false });
  response.cookies.set(SESSION_COOKIE, "", { httpOnly: true, secure: secureCookie(), sameSite: "strict", path: "/", maxAge: 0 });
  return response;
}
