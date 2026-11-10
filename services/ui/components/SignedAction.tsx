"use client";
import { useEffect, useState } from "react";
import { getStoredSession } from "../lib/session";
import { getPendingReceipt, reconcilePending, submitSignedAction, unlockSigningKey } from "../lib/signing";
export function SigningKeyControl() {
  const [file, setFile] = useState<File | null>(null), [password, setPassword] = useState("");
  const [message, setMessage] = useState(""), [busy, setBusy] = useState(false);
  async function unlock() {
    const user = getStoredSession()?.user;
    if (!file || file.size > 65536 || !user) { setMessage("Select your account's signing key file (up to 64 KB)."); return; }
    setBusy(true);
    try { await unlockSigningKey(await file.text(), password, user); setMessage("Signing key unlocked for this browser tab."); }
    catch { setMessage("Unable to unlock this account's signing key. Check the file and password."); }
    finally { setPassword(""); setBusy(false); }
  }
  return <section className="card"><h3>Authorize your requests</h3>
    <p className="muted">Unlock the signing key issued to your account. The key stays in this browser tab.</p>
    <label>Signing key file<input type="file" accept=".json" onChange={e => setFile(e.target.files?.[0] ?? null)} /></label>
    <label>Key password<input type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} /></label>
    <button type="button" disabled={busy} onClick={unlock}>{busy ? "Unlocking…" : "Unlock signing key"}</button>
    {message && <p role="status">{message}</p>}</section>;
}
export function useSignedAction() {
  const [result, setResult] = useState<Record<string, unknown> | null>(null), [error, setError] = useState("");
  const [pending, setPending] = useState<string | null>(null), [busy, setBusy] = useState(false);
  useEffect(() => setPending(getPendingReceipt()), []);
  async function send(route: string, operation: string, patient: string, parameters: Record<string, unknown>) {
    setBusy(true); setResult(null); setError("");
    try { setResult(await submitSignedAction(route, operation, patient, parameters)); }
    catch (e) { setError(e instanceof Error ? e.message : "Request unavailable."); }
    finally { setPending(getPendingReceipt()); setBusy(false); }
  }
  async function reconcile() {
    setBusy(true); setError("");
    try { setResult(await reconcilePending()); }
    catch { setError("Commit is not established yet. Keep the existing reference and check again."); }
    finally { setPending(getPendingReceipt()); setBusy(false); }
  }
  return { result, error, pending, busy, send, reconcile };
}
export function SignedOutcome({ action }: { action: ReturnType<typeof useSignedAction> }) {
  return <section className="card" aria-live="polite">
    {action.pending && <div role="status"><p>Outcome unknown. Existing receipt: <code>{action.pending}</code></p>
      <button type="button" disabled={action.busy} onClick={action.reconcile}>Check existing request</button></div>}
    {action.error && <p role="alert">{action.error}</p>}
    {action.result && <div><h3>{action.result.status === "committed" ? "Committed evidence" : "Request status"}</h3>
      <p>{String(action.result.decision ?? "Recorded")}</p><pre data-testid="signed-result">{JSON.stringify(action.result, null, 2)}</pre></div>}
  </section>;
}
