"use client";

import { LockKeyhole, Shield, UserRound } from "lucide-react";
import { FormEvent, useState } from "react";

export function LoginForm() {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true); setError("");
    try {
      const response = await fetch("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.error || "Could not sign in");
      window.location.assign("/");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign in");
    } finally { setBusy(false); }
  }

  return <main className="login-page">
    <section className="login-card">
      <div className="login-brand"><span className="brand-mark"><Shield /></span><span><b>Morrow</b> Warden</span></div>
      <div className="login-heading"><p>Standalone server security</p><h1>Sign in to this server</h1><span>Monitor system health, review security activity and manage temporary firewall rules.</span></div>
      <form onSubmit={submit}>
        <label htmlFor="username">Username</label>
        <div className="login-field"><UserRound /><input id="username" name="username" autoComplete="username" value={username} onChange={event => setUsername(event.target.value)} required /></div>
        <label htmlFor="password">Password</label>
        <div className="login-field"><LockKeyhole /><input id="password" name="password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} autoFocus required /></div>
        {error ? <p className="login-error" role="alert">{error}</p> : null}
        <button className="login-submit" disabled={busy}>{busy ? "Signing in..." : "Sign in"}</button>
      </form>
      <p className="login-footnote">Protected by a secure, server-local admin session.</p>
    </section>
  </main>;
}
