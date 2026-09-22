"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { apiPostPublic } from "../../lib/api";
import { getDefaultPath, saveStoredSession, type SessionData, type SessionUser } from "../../lib/session";

const DEMO_USERS = [
  { username: "clinician1", role: "Clinician" },
  { username: "consent1", role: "Consent Manager" },
  { username: "requester1", role: "Requester" },
  { username: "auditor1", role: "Auditor" },
  { username: "research1", role: "Researcher" },
  { username: "admin1", role: "Administrator" },
];

type LoginResponse = {
  token: string;
  user: SessionUser;
};

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("clinician1");
  const [password, setPassword] = useState("demo123");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");

    try {
      const data = await apiPostPublic<LoginResponse>("/auth/login", { username, password });
      const session: SessionData = { token: data.token, user: data.user };
      saveStoredSession(session);
      router.replace(getDefaultPath(session));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to sign in. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  function useDemoUser(name: string) {
    setUsername(name);
    setPassword("demo123");
    setError("");
  }

  return (
    <section className="loginGrid" aria-labelledby="login-title" data-testid="login-page">
      <div className="loginIntro">
        <div>
          <span className="loginEyebrow">E-Health Accountability Layer</span>
          <h1>Trusted clinical exchange, accountable by design.</h1>
          <p>
            Publish standards-based health data, enforce patient consent, and follow every decision through verifiable evidence.
          </p>
        </div>

        <div className="loginFeatures" aria-label="Platform capabilities">
          <div className="loginFeature"><span className="featureCheck">✓</span><span>FHIR validation before publication</span></div>
          <div className="loginFeature"><span className="featureCheck">✓</span><span>Policy-based access decisions</span></div>
          <div className="loginFeature"><span className="featureCheck">✓</span><span>Ledger-backed audit evidence</span></div>
        </div>
      </div>

      <div className="loginPanel">
        <div className="loginPanelHeader">
          <h2 id="login-title">Welcome back</h2>
          <p>Sign in to open the workspace assigned to your role.</p>
        </div>

        <form className="loginForm" onSubmit={handleSubmit} data-testid="login-form">
          <label htmlFor="username">
            Username
            <input
              id="username"
              name="username"
              data-testid="login-username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
              required
            />
          </label>

          <label htmlFor="password">
            Password
            <input
              id="password"
              name="password"
              type="password"
              data-testid="login-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
              required
            />
          </label>

          {error ? <div className="inlineError" role="alert" data-testid="login-error">{error}</div> : null}

          <button type="submit" className="primaryButton loginSubmit" disabled={busy} data-testid="login-submit">
            {busy ? "Signing in…" : "Sign in to EAL"}
          </button>
        </form>

        <div className="demoDivider"><span>Demo access</span></div>
        <div className="demoGrid">
          {DEMO_USERS.map((item) => (
            <button key={item.username} type="button" className="demoAccount" onClick={() => useDemoUser(item.username)} disabled={busy}>
              <strong>{item.role}</strong>
              <small>{item.username}</small>
            </button>
          ))}
        </div>
        <p className="demoHint">Demo password: <strong>demo123</strong></p>
      </div>
    </section>
  );
}
