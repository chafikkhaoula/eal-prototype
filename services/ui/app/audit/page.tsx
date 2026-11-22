"use client";

import { FormEvent, useEffect, useRef, useState } from "react";
import { apiGet } from "../../lib/api";
import { loadPatientScope, preferredPatient, rememberPatient } from "../../lib/patientScope";
import { dateLabel, patientLabel } from "../../lib/presentation";
import { PURPOSES, resourceLabel } from "../../lib/sharingLabels";

type Activity = {
  id: string;
  timestamp: string;
  kind: string;
  eventType: string;
  decision: string;
  resourceType: string;
  purpose: string;
  actorOrg: string;
  validationPassed: boolean;
  traceability?: { fileCID?: string; bundleCID?: string };
};

type AuditResponse = { patientPseudoId: string; count: number; timeline: Activity[] };

const labels: Record<string, string> = {
  PUBLISH: "Record published",
  CONSENT_CREATE: "Sharing rule created",
  CONSENT_UPDATE: "Sharing rule updated",
  CONSENT_REVOKE: "Sharing revoked",
  ACCESS_GRANTED: "Access granted",
  ACCESS_DENIED: "Access denied",
  CID_ANCHOR: "Record stored",
  FILE_CID_ANCHOR: "File stored",
};

export default function AuditPage() {
  const [patients, setPatients] = useState<string[]>([]);
  const [patient, setPatient] = useState("");
  const [data, setData] = useState<AuditResponse | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("all");
  const [loadSequence, setLoadSequence] = useState(0);
  const [checks, setChecks] = useState<Record<string, string>>({});
  const loadRequest = useRef(0);

  useEffect(() => {
    let current = true;
    loadPatientScope().then(user => {
      if (!current) return;
      const scope = user?.patients ?? [];
      setPatients(scope);
      const requested = new URLSearchParams(window.location.search).get("patient");
      setPatient(requested && scope.includes(requested) ? requested : preferredPatient(scope));
    }).catch(() => { if (current) setError("Could not load your patient list. Refresh and try again."); });
    return () => { current = false; loadRequest.current++; };
  }, []);

  async function load(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!patient || busy) return;
    const request = ++loadRequest.current;
    setBusy(true);
    setData(null);
    setChecks({});
    setError("");
    setFilter("all");
    rememberPatient(patient);
    try {
      const response = await apiGet<AuditResponse>("/audit/" + encodeURIComponent(patient));
      if (request !== loadRequest.current) return;
      setData(response);
      setLoadSequence(value => value + 1);
    } catch {
      if (request === loadRequest.current) setError("Patient activity is unavailable. Please try again.");
    } finally {
      if (request === loadRequest.current) setBusy(false);
    }
  }

  async function checkRecord(item: Activity, part: "file" | "bundle") {
    const request = loadRequest.current;
    const record = (status: string) => {
      if (request === loadRequest.current) setChecks(previous => ({ ...previous, [item.id]: status }));
    };
    record("Checking…");
    try {
      const result = await apiGet<{ verificationStatus?: string }>("/verify-receipt/" +
        encodeURIComponent(item.id) + "?targetPart=" + part);
      if (result.verificationStatus === "MATCH") record("Integrity confirmed");
      else if (result.verificationStatus === "MISMATCH") record("Record does not match");
      else record("Could not verify record");
    } catch { record("Could not verify record"); }
  }

  const rows = data?.timeline.filter(item => filter === "all" || filter === item.kind).slice().reverse() ?? [];

  return <div className="productWorkflow">
    <section className="card productForm">
      <h2>Patient activity</h2>
      <p className="muted">Review shared records, changes to sharing permissions and access decisions.</p>
      <form onSubmit={load} className="activityQuery" data-testid="audit-form">
        <label>Patient
          <select data-testid="audit-patient" value={patient} onChange={event => {
            loadRequest.current++;
            setPatient(event.target.value); setData(null); setBusy(false); setError("");
            rememberPatient(event.target.value);
          }}>
            {!patients.length && <option value="">No patients assigned</option>}
            {patients.map(id => <option key={id} value={id}>{patientLabel(id)}</option>)}
          </select>
        </label>
        <button className="primaryButton" type="submit" disabled={!patient || busy} data-testid="audit-submit">
          {busy ? "Loading…" : "View activity"}
        </button>
      </form>
      {error && <p className="error" role="alert" data-testid="audit-error">{error}</p>}
    </section>
    {data && <section className="card productForm" aria-label="Activity results" data-testid="audit-result" data-load-sequence={loadSequence}>
      <div className="activityHead">
        <div><h2>{patientLabel(data.patientPseudoId)}</h2>
          <p className="muted"><strong data-testid="audit-event-count">{data.count}</strong> {data.count === 1 ? "event" : "events"}</p>
        </div>
        <label>Show <select value={filter} onChange={event => setFilter(event.target.value)}>
          <option value="all">All activity</option><option value="publish">Published records</option>
          <option value="consent">Sharing rules</option><option value="access">Access decisions</option>
        </select></label>
      </div>
      {rows.length === 0 ? <p className="workflowStatus">{data.count ? "No activity in this category." : "No activity has been recorded for this patient."}</p> :
        <div className="activityTable">
          <table>
            <thead><tr><th scope="col">Activity</th><th scope="col">When</th><th scope="col">Institution</th><th scope="col">Details</th></tr></thead>
            <tbody>{rows.map(item => {
              const purpose = PURPOSES.find(([value]) => value === item.purpose)?.[1];
              const part = item.traceability?.fileCID && item.traceability.fileCID !== "[REDACTED]" ? "file"
                : item.traceability?.bundleCID && item.traceability.bundleCID !== "[REDACTED]" ? "bundle" : null;
              const check = checks[item.id];
              return <tr key={item.id}>
                <th scope="row">{labels[item.eventType] || "Activity recorded"}</th>
                <td>{dateLabel(item.timestamp)}</td>
                <td>{item.actorOrg && item.actorOrg !== "[REDACTED]" ? item.actorOrg : "—"}</td>
                <td>
                  {[item.resourceType && resourceLabel(item.resourceType), purpose].filter(Boolean).join(" · ") ||
                    (item.eventType === "PUBLISH" ? "Patient record" : "—")}
                  {item.eventType === "PUBLISH" && item.validationPassed && part && <div className="activityCheck">
                    <button className="chipButton" type="button" disabled={check === "Checking…"}
                      onClick={() => void checkRecord(item, part)}>{check ? "Check again" : "Check integrity"}</button>
                    {check && <small role="status">{check}</small>}
                  </div>}
                </td>
              </tr>;
            })}</tbody>
          </table>
        </div>}
    </section>}
  </div>;
}
