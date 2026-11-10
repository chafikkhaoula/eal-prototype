"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { apiPostPublic } from "../../lib/api";
import { clearSigningKey } from "../../lib/signing";
import { getDefaultPath, saveStoredSession, type SessionUser } from "../../lib/session";
export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState(""), [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setError("");
    try { const session = await apiPostPublic<{ token: string; user: SessionUser }>("/auth/login", { username, password });
      clearSigningKey(); saveStoredSession(session); router.replace(getDefaultPath(session)); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to sign in."); }
    finally { setPassword(""); setBusy(false); }
  }
  return <section className="loginGrid" data-testid="login-page"><div className="loginIntro">
    <span className="loginEyebrow">E-Health Accountability Layer</span><h1>Explainable decisions. Verifiable evidence.</h1>
    <p>Publish clinical resources, manage sharing policies and review the evidence behind access decisions.</p></div>
    <div className="loginPanel"><h2>Sign in to EAL</h2><p>Use the account issued by your operator.</p>
      <form className="loginForm" data-testid="login-form" onSubmit={submit}>
        <label>Username<input data-testid="login-username" value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" required /></label>
        <label>Password<input data-testid="login-password" type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></label>
        {error && <p role="alert">{error}</p>}<button data-testid="login-submit" className="primaryButton" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form></div></section>;
}
