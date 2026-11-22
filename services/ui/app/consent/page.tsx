"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { apiGet } from "../../lib/api";
import { loadPatientScope, preferredPatient, rememberPatient } from "../../lib/patientScope";
import { PURPOSES, resourceLabel } from "../../lib/sharingLabels";
import { patientLabel } from "../../lib/presentation";
import type { SessionUser } from "../../lib/session";
import { DeviceAccessNotice, SignedOutcome, useDeviceAccess, useSignedAction } from "../../components/SignedAction";

type Policy = { allowedOrgs: string[]; resourceTypes: string[]; purpose: string; validFrom: string; validUntil: string; enabled: boolean };
type PolicyResult = { version: number; policy?: Policy | null; requestingOrganizations?: string[] };
const STANDARD_RESOURCES = ["Observation", "DocumentReference"];

function localTime(value: string) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

export default function ConsentPage() {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [patient, setPatient] = useState("");
  const [loaded, setLoaded] = useState<{ patient: string; result: PolicyResult } | null>(null);
  const [orgs, setOrgs] = useState<string[]>([]);
  const [resources, setResources] = useState<string[]>(["Observation"]);
  const [purpose, setPurpose] = useState("treatment");
  const [from, setFrom] = useState(""), [until, setUntil] = useState("");
  const [policyError, setPolicyError] = useState("");
  const fetchSequence = useRef(0);
  const action = useSignedAction();
  const device = useDeviceAccess();
  useEffect(() => {
    let current = true;
    void loadPatientScope().then(u => {
      if (current) { setUser(u); setPatient(preferredPatient(u?.patients ?? [])); }
    });
    return () => { current = false; };
  }, []);

  const refresh = useCallback(async (id: string) => {
    const turn = ++fetchSequence.current;
    setLoaded(null); setPolicyError("");
    if (!id) return;
    try {
      const result = await apiGet<PolicyResult>("/consent/active/" + encodeURIComponent(id));
      if (turn !== fetchSequence.current) return;
      const policy = result.policy;
      setLoaded({ patient: id, result });
      setOrgs(policy?.allowedOrgs ?? []);
      setResources(policy?.resourceTypes ?? ["Observation"]);
      setPurpose(policy?.purpose || "treatment");
      setFrom(localTime(policy?.validFrom ?? ""));
      setUntil(localTime(policy?.validUntil ?? ""));
    } catch {
      if (turn === fetchSequence.current) setPolicyError("Could not load the sharing rule. Reload it to continue.");
    }
  }, []);

  useEffect(() => {
    void refresh(patient);
    return () => { ++fetchSequence.current; };
  }, [patient, refresh]);

  useEffect(() => {
    const receipt = action.result?.receipt as Record<string, unknown> | undefined;
    if (receipt?.patientPseudoId === patient && receipt.policyVersion !== undefined) void refresh(patient);
  }, [action.result, patient, refresh]);

  const context = loaded?.patient === patient ? loaded.result : null;
  const organizationOptions = Array.from(new Set([...(context?.requestingOrganizations ?? []), ...(context?.policy?.allowedOrgs ?? [])]));
  const resourceOptions = Array.from(new Set([...STANDARD_RESOURCES, ...(context?.policy?.resourceTypes ?? [])]));
  const purposeOptions = PURPOSES.some(([value]) => value === purpose) ? PURPOSES : [...PURPOSES, [purpose, purpose]];
  const datesValid = !from || !until || from <= until;
  const busy = action.busy || !!action.pending;
  const canSave = device === "ready" && !busy && orgs.length > 0 && resources.length > 0 && datesValid;
  function toggle(values: string[], value: string) {
    return values.includes(value) ? values.filter(item => item !== value) : [...values, value];
  }
  const saved = action.result?.status === "committed" && action.result?.decision !== "REVOKED";

  return <>
    <DeviceAccessNotice status={device} page="/consent" />
    <section className="card productForm">
      <h2>Set this patient's sharing rule</h2>
      <p>Choose which institutions can request which kind of record, and for what purpose.</p>
      <form className="workspaceFields" data-testid="consent-form" onSubmit={e => {
        e.preventDefault();
        if (!context || !canSave) return;
        void action.send("/consent", "CONSENT_UPSERT", patient, {
          allowedOrgs: orgs, resourceTypes: resources, purpose, enabled: true,
          validFrom: from ? new Date(from).toISOString() : "",
          validUntil: until ? new Date(until).toISOString() : "",
          expectedVersion: context.version,
        });
      }}>
        <label>Patient<select value={patient} required disabled={action.busy} onChange={e => {
          const next = e.target.value;
          ++fetchSequence.current; setLoaded(null); setPolicyError(""); action.resetResult();
          rememberPatient(next); setPatient(next);
        }}>{user?.patients.map(p => <option key={p} value={p}>{patientLabel(p)}</option>)}</select></label>
        {policyError && <p role="alert">{policyError}</p>}
        {!context && patient && !policyError && <p role="status">Loading this patient's rule…</p>}
        {context && <p className="workflowStatus" role="status">{context.version === 0 ? "No sharing rule yet" : context.policy?.enabled ? "Sharing rule on file" : "Sharing revoked"}</p>}
        <button type="button" className="secondaryButton" onClick={() => void refresh(patient)} disabled={!patient || action.busy}>Reload rule</button>
        {context && <>
          <fieldset className="sharingOptions" disabled={busy}>
            <legend>Which institutions may request access?</legend>
            {organizationOptions.length ? organizationOptions.map(org =>
              <label key={org}><input type="checkbox" checked={orgs.includes(org)} onChange={() => setOrgs(toggle(orgs, org))} /> {org}</label>
            ) : <p className="muted">No requesting institution is enrolled for this patient yet.</p>}
          </fieldset>
          <fieldset className="sharingOptions" disabled={busy}>
            <legend>Which records may be shared?</legend>
            {resourceOptions.map(resource =>
              <label key={resource}><input type="checkbox" checked={resources.includes(resource)} onChange={() => setResources(toggle(resources, resource))} /> {resourceLabel(resource)}</label>
            )}
          </fieldset>
          <label>For what purpose?<select value={purpose} onChange={e => setPurpose(e.target.value)} disabled={busy}>
            {purposeOptions.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <details className="quietDetails"><summary>Optional dates</summary>
            <label>Valid from<input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} disabled={busy} /></label>
            <label>Valid until<input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} disabled={busy} /></label>
          </details>
          {!datesValid && <p role="alert">The end date must be after the start date.</p>}
          <div className="actionBar">
            <button type="submit" className="primaryButton" disabled={!canSave}>Save sharing rule</button>
            {context.policy?.enabled && <button type="button" className="secondaryButton" disabled={busy || device !== "ready"}
              onClick={() => void action.send("/consent/revoke", "CONSENT_REVOKE", patient, { expectedVersion: context.version })}>Revoke sharing</button>}
          </div>
        </>}
      </form>
    </section>
    <SignedOutcome action={action}>
      {saved && user?.allowedPages.includes("/access") && <Link href="/access" onClick={() => rememberPatient(patient)}>Request access for this patient</Link>}
    </SignedOutcome>
  </>;
}
