"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { apiPostPublic } from "../../lib/api";
import { getDefaultPath, saveStoredSession, type SessionData } from "../../lib/session";

const DEMO_USERS = [
  { username: "clinician1", role: "Clinician" },
  { username: "consent1", role: "ConsentManager" },
  { username: "requester1", role: "Requester" },
  { username: "auditor1", role: "Auditor" },
  { username: "research1", role: "Researcher" },
  { username: "admin1", role: "Admin" },
];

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
      const data = await apiPostPublic<{ token: string; user: any }>("/auth/login", {
        username,
        password,
      });

      const session = {
        token: data.token,
        user: data.user,
      } as SessionData;

      saveStoredSession(session);
      router.replace(getDefaultPath(session));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  function useDemoUser(name: string) {
    setUsername(name);
    setPassword("demo123");
  }

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Login</span>
            <h2>Role-based access to platform pages</h2>
            <p className="muted">
              Log in with a demo account to access only the pages allowed for that role.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <form className="grid" onSubmit={handleSubmit}>
          <div className="grid two">
            <label>
              Username
              <input
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                required
              />
            </label>

            <label>
              Password
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
            </label>
          </div>

          <div className="row">
            <button type="submit" className="primaryButton" disabled={busy}>
              {busy ? "Signing in..." : "Login"}
            </button>
          </div>
        </form>
      </section>

      <section className="card">
        <div className="sectionHeader">
          <div>
            <h3>Demo accounts</h3>
            <p className="muted">All demo accounts use the same password: demo123</p>
          </div>
        </div>

        <div className="presetRow">
          {DEMO_USERS.map((item) => (
            <button
              key={item.username}
              type="button"
              className="chipButton"
              onClick={() => useDemoUser(item.username)}
            >
              {item.username} ({item.role})
            </button>
          ))}
        </div>
      </section>

      {error ? (
        <section className="card errorCard">
          <div className="error">{error}</div>
        </section>
      ) : null}
    </>
  );
}
