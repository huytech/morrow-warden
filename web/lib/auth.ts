import { createHmac, scryptSync, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";

export const SESSION_COOKIE = "morrow_warden_session";
const SESSION_SECONDS = 12 * 60 * 60;

type SessionPayload = { sub: string; exp: number };

function secret() {
  const value = process.env.WARDEN_SESSION_SECRET || "";
  if (value.length < 32) throw new Error("WARDEN_SESSION_SECRET must contain at least 32 characters");
  return value;
}

function encode(value: string | Buffer) {
  return Buffer.from(value).toString("base64url");
}

function signature(payload: string) {
  return createHmac("sha256", secret()).update(payload).digest("base64url");
}

export function createSession(username: string) {
  const payload = encode(JSON.stringify({ sub: username, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS } satisfies SessionPayload));
  return `${payload}.${signature(payload)}`;
}

export function verifySession(value: string | undefined): SessionPayload | null {
  if (!value) return null;
  const [payload, supplied] = value.split(".");
  if (!payload || !supplied) return null;
  const expected = signature(payload);
  const suppliedBuffer = Buffer.from(supplied);
  const expectedBuffer = Buffer.from(expected);
  if (suppliedBuffer.length !== expectedBuffer.length || !timingSafeEqual(suppliedBuffer, expectedBuffer)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as SessionPayload;
    if (!parsed.sub || !Number.isFinite(parsed.exp) || parsed.exp <= Math.floor(Date.now() / 1000)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function currentSession() {
  return verifySession((await cookies()).get(SESSION_COOKIE)?.value);
}

export function verifyPassword(password: string) {
  const configured = process.env.WARDEN_ADMIN_PASSWORD_HASH || "";
  const parts = configured.split("$");
  if (parts.length !== 7 || parts[0] !== "scrypt") return false;
  const [, nText, rText, pText, saltText, keyLengthText, expectedText] = parts;
  const n = Number(nText), r = Number(rText), p = Number(pText), keyLength = Number(keyLengthText);
  if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p) || !Number.isInteger(keyLength) || n < 16384 || n > 131072 || r < 8 || r > 16 || p < 1 || p > 4 || keyLength < 32 || keyLength > 64) return false;
  try {
    const salt = Buffer.from(saltText, "base64url");
    const expected = Buffer.from(expectedText, "base64url");
    if (salt.length < 16 || expected.length !== keyLength) return false;
    const actual = scryptSync(password, salt, keyLength, { N: n, r, p, maxmem: 128 * 1024 * 1024 });
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function adminUsername() {
  return process.env.WARDEN_ADMIN_USERNAME || "admin";
}

export function secureCookie() {
  return process.env.WARDEN_SECURE_COOKIE !== "false";
}

export const sessionMaxAge = SESSION_SECONDS;
