type Attempt = { failures: number; blockedUntil: number; updatedAt: number };

const attempts = new Map<string, Attempt>();
const WINDOW_MS = 15 * 60 * 1000;
const BLOCK_MS = 15 * 60 * 1000;
const MAX_FAILURES = 5;

function prune(now: number) {
  if (attempts.size < 1000) return;
  for (const [key, value] of attempts) {
    if (now - value.updatedAt > WINDOW_MS + BLOCK_MS) attempts.delete(key);
  }
}

export function loginAllowed(ip: string) {
  const now = Date.now();
  prune(now);
  const current = attempts.get(ip);
  if (!current) return { allowed: true, retryAfter: 0 };
  if (current.blockedUntil > now) return { allowed: false, retryAfter: Math.ceil((current.blockedUntil - now) / 1000) };
  if (now - current.updatedAt > WINDOW_MS) attempts.delete(ip);
  return { allowed: true, retryAfter: 0 };
}

export function recordLoginFailure(ip: string) {
  const now = Date.now();
  const current = attempts.get(ip);
  const failures = !current || now - current.updatedAt > WINDOW_MS ? 1 : current.failures + 1;
  attempts.set(ip, { failures, updatedAt: now, blockedUntil: failures >= MAX_FAILURES ? now + BLOCK_MS : 0 });
}

export function clearLoginFailures(ip: string) {
  attempts.delete(ip);
}
