"use client";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { apiPostPublic } from "../../lib/api";
import { clearSigningKey, rememberedSigningPackage, takeActivationPackage, unlockSigningKey } from "../../lib/signing";
import { getDefaultPath, saveStoredSession, type SessionUser } from "../../lib/session";
import { returnWorkspace } from "../../lib/presentation";
export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState(""), [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [activation, setActivation] = useState<string | null>(null);
  const [rememberDevice, setRememberDevice] = useState(false);
  const [keyPassword, setKeyPassword] = useState("");
  useEffect(() => {
    try { setActivation(takeActivationPackage()); }
    catch { setError("This device activation link is invalid. Ask your operator for a new link."); }
  }, []);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setError("");
    try {
      const session = await apiPostPublic<{ token: string; user: SessionUser }>("/auth/login", { username, password });
      clearSigningKey();
      if (activation) {
        try { await unlockSigningKey(activation, keyPassword || password, session.user, rememberDevice ? password : undefined); }
        catch { setError("Could not activate this device. Use the account and key password issued with this link."); return; }
      } else {
        const remembered = rememberedSigningPackage(session.user);
        if (remembered) {
          try { await unlockSigningKey(remembered, password, session.user); }
          catch { /* A password change may require pairing again. Valid credentials still log in. */ }
        }
      }
      saveStoredSession(session);
      const resume = returnWorkspace(new URLSearchParams(window.location.search).get("resume"));
      router.replace(resume && session.user.allowedPages.includes(resume) ? resume : getDefaultPath(session));
    }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to sign in."); }
    finally { setPassword(""); setKeyPassword(""); setBusy(false); }
  }
  return <section className="loginGrid" data-testid="login-page"><div className="loginIntro">
    <span className="loginEyebrow">Clinical records workspace</span><h1>Patient records, shared with the right people.</h1>
    <p>Publish records, manage patient sharing preferences and follow access activity from your team's workspace.</p></div>
    <div className="loginPanel"><h2>{activation ? "Set up this device" : "Sign in to EAL"}</h2><p>Use your organization's EAL account.</p>
      <form className="loginForm" data-testid="login-form" onSubmit={submit}>
        <label>Username<input data-testid="login-username" value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" required /></label>
        <label>Password<input data-testid="login-password" type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></label>
        {activation && <>
          <label className="activationCheck"><input type="checkbox" checked={rememberDevice} onChange={e => setRememberDevice(e.target.checked)} /> Remember this device for future sign-ins</label>
          <details><summary>My access password was changed</summary>
            <label>Original signing key password<input type="password" autoComplete="off" value={keyPassword} onChange={e => setKeyPassword(e.target.value)} /></label>
          </details>
        </>}
        {error && <p role="alert">{error}</p>}<button data-testid="login-submit" className="primaryButton" disabled={busy}>{busy ? "Signing in…" : activation ? "Continue to workspace" : "Sign in"}</button>
      </form></div></section>;
}
