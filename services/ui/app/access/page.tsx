"use client";
import { useEffect, useState } from "react";
import { apiGet } from "../../lib/api";
import { loadPatientScope, preferredPatient } from "../../lib/patientScope";
import type { SessionUser } from "../../lib/session";
import { SigningKeyControl, SignedOutcome, useSignedAction } from "../../components/SignedAction";
type Publication = { id: string; resourceType: string; bundleCID?: string; fileCID?: string };
export default function AccessPage() {
  const [user, setUser] = useState<SessionUser | null>(null), [patient, setPatient] = useState("");
  const [publications, setPublications] = useState<Publication[]>([]), [publicationId, setPublicationId] = useState("");
  const [part, setPart] = useState("bundle"), [purpose, setPurpose] = useState("treatment"), [loadError, setLoadError] = useState("");
  const action = useSignedAction();
  useEffect(() => {
    let active = true;
    void loadPatientScope().then(u => {
      if (active) { setUser(u); setPatient(preferredPatient(u?.patients ?? [])); }
    });
    return () => { active = false; };
  }, []);
  useEffect(() => {
    let cancelled = false; setPublications([]); setPublicationId(""); setLoadError("");
    if (patient) apiGet<{ publications: Publication[] }>("/publications/" + encodeURIComponent(patient))
      .then(data => { if (!cancelled) { setPublications(data.publications); setPublicationId(data.publications[0]?.id ?? ""); } })
      .catch(() => { if (!cancelled) setLoadError("Unable to load committed publications."); });
    return () => { cancelled = true; };
  }, [patient]);
  const selected = publications.find(p => p.id === publicationId);
  useEffect(() => { if (selected) setPart(selected.bundleCID ? "bundle" : "file"); }, [selected]);
  return <><section className="heroCard"><h2>Evaluate a request for published content</h2>
    <p>The decision records this account, the selected publication and the applicable consent version.</p></section>
    <SigningKeyControl /><section className="card"><form data-testid="access-form" onSubmit={e => {
      e.preventDefault(); void action.send("/access-request", "ACCESS_EVALUATE", patient, { publishReceiptId: publicationId, targetPart: part, purpose });
    }}>
      <label>Requesting institution<input value={user?.organization ?? ""} readOnly /></label>
      <label>Patient<select value={patient} onChange={e => setPatient(e.target.value)} required>{user?.patients.map(p => <option key={p}>{p}</option>)}</select></label>
      <label>Committed publication<select value={publicationId} onChange={e => setPublicationId(e.target.value)} required>
        <option value="">Select a publication</option>{publications.map(p => <option key={p.id} value={p.id}>{p.resourceType} — {p.id}</option>)}</select></label>
      <label>Content part<select value={part} onChange={e => setPart(e.target.value)}>
        <option value="bundle" disabled={!selected?.bundleCID}>FHIR Bundle</option><option value="file" disabled={!selected?.fileCID}>Original file</option></select></label>
      <label>Declared purpose<input value={purpose} onChange={e => setPurpose(e.target.value)} required /></label>
      {loadError && <p role="alert">{loadError}</p>}
      <button className="primaryButton" type="submit" disabled={action.busy || !!action.pending || !selected || !(part === "file" ? selected.fileCID : selected.bundleCID)}>
        {action.busy ? "Evaluating…" : "Sign and evaluate request"}</button>
    </form></section><SignedOutcome action={action} /></>;
}
