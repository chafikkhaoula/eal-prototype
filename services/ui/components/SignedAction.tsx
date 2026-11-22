"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError, AuthenticationError } from "../lib/api";
import { getStoredSession } from "../lib/session";
import { getPendingReceipt, reconcilePending, rememberedSigningPackage, SIGNING_CHANGED, signingStatus, submitSignedAction } from "../lib/signing";

export function useDeviceAccess() {
  const [status, setStatus] = useState<"loading" | "ready" | "confirm" | "setup">("loading");
  useEffect(() => {
    function update() {
      const user = getStoredSession()?.user;
      setStatus(signingStatus(user) ? "ready" : user && rememberedSigningPackage(user) ? "confirm" : "setup");
    }
    update();
    window.addEventListener(SIGNING_CHANGED, update);
    return () => window.removeEventListener(SIGNING_CHANGED, update);
  }, []);
  return status;
}

export function DeviceAccessNotice({ status, page }: {
  status: ReturnType<typeof useDeviceAccess>;
  page: "/consent" | "/access";
}) {
  if (status === "ready" || status === "loading") return null;
  return <aside className="deviceNotice" aria-label="Device confirmation">
    <div>
      <strong>{status === "confirm" ? "Confirm your sign-in" : "Set up this browser"}</strong>
      <p>{status === "confirm" ? "Confirm your account to continue from this device." : "Open the setup link from your team before saving a rule or requesting a record."}</p>
    </div>
    {status === "confirm" && <Link className="secondaryButton" href={"/login?resume=" + encodeURIComponent(page)}>Confirm and continue</Link>}
  </aside>;
}

function requestError(error: unknown) {
  if (error instanceof AuthenticationError) return "Your session has ended. Sign in to continue.";
  if (error instanceof ApiError) {
    const detail = (error.data as { detail?: { code?: string } } | null)?.detail;
    if (detail?.code === "consent_required") return "Set a sharing rule for this patient before requesting access.";
    if (error.status === 409) return "The sharing rule changed. Reload the current rule and try again.";
    if (error.status === 403) return "Your account cannot perform this action for the selected patient.";
  }
  return "We couldn't complete this action. Check the current status before trying again.";
}

export function useSignedAction() {
  const [result, setResult] = useState<Record<string, unknown> | null>(null), [error, setError] = useState("");
  const [pending, setPending] = useState<string | null>(null), [busy, setBusy] = useState(false);
  useEffect(() => setPending(getPendingReceipt()), []);
  async function send(route: string, operation: string, patient: string, parameters: Record<string, unknown>) {
    setBusy(true); setResult(null); setError("");
    try { setResult(await submitSignedAction(route, operation, patient, parameters)); }
    catch (e) { if (!getPendingReceipt()) setError(requestError(e)); }
    finally { setPending(getPendingReceipt()); setBusy(false); }
  }
  async function reconcile() {
    setBusy(true); setError("");
    try { setResult(await reconcilePending()); }
    catch { setError("This request hasn't been confirmed yet. Check again shortly."); }
    finally { setPending(getPendingReceipt()); setBusy(false); }
  }
  function resetResult() { setResult(null); setError(""); }
  return { result, error, pending, busy, send, reconcile, resetResult };
}

const decisionReasons: Record<string, string> = {
  "Allowed by policy": "The sharing rule allows your institution to use this record for the selected purpose.",
  "Policy disabled": "Sharing has been revoked for this patient.",
  "Policy not yet active": "The sharing rule is not active yet.",
  "Policy expired": "The sharing rule has expired.",
  "Requesting organization not allowed": "The sharing rule does not include your institution.",
  "Resource type not allowed": "The sharing rule does not include this type of record.",
  "Purpose not allowed": "The sharing rule does not cover the selected purpose.",
};

export function SignedOutcome({ action, children }: { action: ReturnType<typeof useSignedAction>; children?: React.ReactNode }) {
  const decision = action.result?.decision;
  const receipt = action.result?.receipt as Record<string, unknown> | undefined;
  const reason = action.result?.reason ?? receipt?.reason;
  const label = decision === "GRANTED" ? "Access granted" : decision === "DENIED" ? "Access denied"
    : decision === "REVOKED" ? "Sharing revoked" : decision === "CREATED" || decision === "UPDATED" ? "Sharing rule saved" : "Request recorded";
  if (!action.pending && !action.error && !action.result) return null;
  const state = decision === "DENIED" || decision === "REVOKED" ? "denied" : "confirmed";
  return <section className={"card resultPanel " + (action.result ? state : "")} aria-live="polite">
    {action.pending && <div role="status"><h3>Confirming your request</h3>
      <p>Check the status before making another request.</p>
      <button type="button" className="secondaryButton" disabled={action.busy} onClick={action.reconcile}>Check status</button></div>}
    {action.error && <p role="alert">{action.error}</p>}
    {action.result && <div><h3>{label}</h3>
      {typeof reason === "string" && decisionReasons[reason] && <p>{decisionReasons[reason]}</p>}
      {children}
    </div>}
  </section>;
}
