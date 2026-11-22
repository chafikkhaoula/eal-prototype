"use client";
import { useEffect, useState } from "react";
import { getStoredSession } from "../lib/session";
import { forgetSigningDevice, getPendingReceipt, reconcilePending, rememberedSigningPackage, SIGNING_CHANGED, signingStatus, submitSignedAction, unlockSigningKey } from "../lib/signing";
export function SigningKeyControl() {
  const [file, setFile] = useState<File | null>(null), [password, setPassword] = useState("");
  const [message, setMessage] = useState(""), [busy, setBusy] = useState(false);
  const [active, setActive] = useState(false), [saved, setSaved] = useState(false);
  useEffect(() => {
    const update = () => {
      const user = getStoredSession()?.user;
      setActive(signingStatus(user));
      setSaved(!!user && !!rememberedSigningPackage(user));
    };
    update();
    window.addEventListener(SIGNING_CHANGED, update);
    return () => window.removeEventListener(SIGNING_CHANGED, update);
  }, []);
  async function unlock() {
    const user = getStoredSession()?.user;
    if (!user || (file && file.size > 65536) || (!file && !rememberedSigningPackage(user))) {
      setMessage("Use your activation link or select your account's signing key file."); return;
    }
    setBusy(true);
    try { await unlockSigningKey(file ? await file.text() : rememberedSigningPackage(user)!, password, user); setMessage(""); }
    catch { setMessage("Unable to unlock this account's signing key. Check the file and password."); }
    finally { setPassword(""); setBusy(false); }
  }
  return <section className="card" aria-label="Signing status">
    <h3>{active ? "Signing ready" : "Enable signing on this device"}</h3>
    {active
      ? <p role="status">You can sign consent changes and requests in this tab.</p>
      : <>
        <p className="muted">{saved ? "Enter your sign-in password to unlock this device." : "Use the activation link issued by your operator. You can also use the original key file."}</p>
        {!saved && <label>Signing key file<input type="file" accept=".json" onChange={e => setFile(e.target.files?.[0] ?? null)} /></label>}
        <label>Key password<input type="password" autoComplete="off" value={password} onChange={e => setPassword(e.target.value)} /></label>
        <button type="button" className="secondaryButton" disabled={busy || !password} onClick={unlock}>{busy ? "Unlocking…" : "Unlock signing key"}</button>
      </>}
    {saved && <button type="button" className="secondaryButton" disabled={busy} onClick={() => { const user = getStoredSession()?.user; if (user) forgetSigningDevice(user); }}>Forget this device</button>}
    {message && <p role="status">{message}</p>}
  </section>;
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
  function resetResult() { setResult(null); setError(""); }
  return { result, error, pending, busy, send, reconcile, resetResult };
}
export function SignedOutcome({ action, children }: { action: ReturnType<typeof useSignedAction>; children?: React.ReactNode }) {
  const decision = action.result?.decision;
  const receipt = action.result?.receipt as Record<string, unknown> | undefined;
  const reason = action.result?.reason ?? receipt?.reason;
  const label = decision === "GRANTED" ? "Access granted" : decision === "DENIED" ? "Access denied"
    : decision === "REVOKED" ? "Sharing revoked" : decision === "CREATED" || decision === "UPDATED" ? "Sharing rule saved" : "Request recorded";
  if (!action.pending && !action.error && !action.result) return null;
  return <section className="card" aria-live="polite">
    {action.pending && <div role="status"><p>Outcome unknown. Existing receipt: <code>{action.pending}</code></p>
      <button type="button" disabled={action.busy} onClick={action.reconcile}>Check existing request</button></div>}
    {action.error && <p role="alert">{action.error}</p>}
    {action.result && <div><h3>{label}</h3>
      {typeof reason === "string" && <p>{reason}</p>}
      {children}
      <details><summary>Evidence details</summary><pre data-testid="signed-result">{JSON.stringify(action.result, null, 2)}</pre></details>
    </div>}
  </section>;
}
