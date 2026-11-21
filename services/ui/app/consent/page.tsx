"use client";
import { useEffect, useState } from "react";
import { apiGet } from "../../lib/api";
import { loadPatientScope, preferredPatient } from "../../lib/patientScope";
import type { SessionUser } from "../../lib/session";
import { SigningKeyControl, SignedOutcome, useSignedAction } from "../../components/SignedAction";
type PolicyResult = { version: number; policy?: { allowedOrgs: string[]; resourceTypes: string[]; purpose: string; validFrom: string; validUntil: string } | null };
function localTime(value: string) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
export default function ConsentPage() {
  const [user, setUser] = useState<SessionUser | null>(null), [patient, setPatient] = useState("");
  const [orgs, setOrgs] = useState("org-A"), [resources, setResources] = useState("Observation,DocumentReference"), [purpose, setPurpose] = useState("treatment");
  const [from, setFrom] = useState(""), [until, setUntil] = useState(""), [version, setVersion] = useState<number | null>(null), [policyError, setPolicyError] = useState("");
  const action = useSignedAction();
  useEffect(() => {
    let active = true;
    void loadPatientScope().then(u => {
      if (active) { setUser(u); setPatient(preferredPatient(u?.patients ?? [])); }
    });
    return () => { active = false; };
  }, []);
  function loadPolicy(data: PolicyResult) {
    setVersion(data.version); setPolicyError("");
    if (data.policy) { setOrgs(data.policy.allowedOrgs.join(",")); setResources(data.policy.resourceTypes.join(",")); setPurpose(data.policy.purpose); setFrom(localTime(data.policy.validFrom)); setUntil(localTime(data.policy.validUntil)); }
  }
  useEffect(() => {
    const receipt = action.result?.receipt as Record<string, unknown> | undefined;
    if (receipt?.patientPseudoId === patient && receipt.policyVersion !== undefined) setVersion(Number(receipt.policyVersion));
  }, [action.result, patient]);
  useEffect(() => {
    let cancelled = false; setVersion(null); setPolicyError("");
    if (patient) apiGet<PolicyResult>("/consent/active/" + encodeURIComponent(patient))
      .then(data => { if (!cancelled) loadPolicy(data); }).catch(() => { if (!cancelled) setPolicyError("Unable to establish the current policy version."); });
    return () => { cancelled = true; };
  }, [patient]);
  async function refresh() {
    setVersion(null); setPolicyError("");
    try { loadPolicy(await apiGet<PolicyResult>("/consent/active/" + encodeURIComponent(patient))); }
    catch { setPolicyError("Unable to establish the current policy version."); }
  }
  const list = (value: string) => value.split(",").map(v => v.trim()).filter(Boolean);
  return <><section className="heroCard"><h2>Manage a versioned sharing policy</h2><p>Your enrolled authority scope determines which patients you can manage.</p></section>
    <SigningKeyControl /><section className="card"><form data-testid="consent-form" onSubmit={e => {
      e.preventDefault(); if (version === null) return;
      void action.send("/consent", "CONSENT_UPSERT", patient, { allowedOrgs: list(orgs), resourceTypes: list(resources), purpose, enabled: true, validFrom: from ? new Date(from).toISOString() : "", validUntil: until ? new Date(until).toISOString() : "", expectedVersion: version });
    }}>
      <label>Patient<select value={patient} required onChange={e => setPatient(e.target.value)}>{user?.patients.map(p => <option key={p}>{p}</option>)}</select></label>
      <p>Current policy version: {version ?? "Unavailable"}</p><button type="button" onClick={refresh} disabled={action.busy}>Refresh policy version</button>
      {policyError && <p role="alert">{policyError}</p>}
      <label>Allowed institutions, separated by commas<input value={orgs} onChange={e => setOrgs(e.target.value)} required /></label>
      <label>Allowed resource types, separated by commas<input value={resources} onChange={e => setResources(e.target.value)} required /></label>
      <label>Declared purpose<input value={purpose} onChange={e => setPurpose(e.target.value)} required /></label>
      <label>Valid from<input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} /></label>
      <label>Valid until<input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></label>
      <div className="actionBar"><button type="submit" className="primaryButton" disabled={action.busy || !!action.pending || version === null}>Sign and save policy</button>
        <button type="button" disabled={action.busy || !!action.pending || version === null || version === 0}
          onClick={() => { if (version !== null) void action.send("/consent/revoke", "CONSENT_REVOKE", patient, { expectedVersion: version }); }}>Sign and revoke</button></div>
    </form></section><SignedOutcome action={action} /></>;
}
