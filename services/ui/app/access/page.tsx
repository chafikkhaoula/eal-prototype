"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { apiGet, authenticatedFetch } from "../../lib/api";
import { loadPatientScope, preferredPatient, rememberPatient } from "../../lib/patientScope";
import { dateLabel, patientLabel } from "../../lib/presentation";
import type { SessionUser } from "../../lib/session";
import { DeviceAccessNotice, SignedOutcome, useDeviceAccess, useSignedAction } from "../../components/SignedAction";
import { PURPOSES, resourceLabel } from "../../lib/sharingLabels";

type ContentPart = "file" | "bundle";
type Publication = { id: string; resourceType: string; parts: ContentPart[]; publishedAt: string };
type AccessWorkspace = {
  policyStatus: "missing" | "saved" | "revoked";
  contentDeliveryEnabled: boolean;
  publications: Publication[];
};

function publicationLabel(row: Publication) {
  return resourceLabel(row.resourceType) + " · " + dateLabel(row.publishedAt);
}

export default function AccessPage() {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [patient, setPatient] = useState("");
  const [workspace, setWorkspace] = useState<{ patient: string; value: AccessWorkspace } | null>(null);
  const [publicationId, setPublicationId] = useState("");
  const [part, setPart] = useState<ContentPart>("bundle");
  const [purpose, setPurpose] = useState("treatment");
  const [loadError, setLoadError] = useState("");
  const [downloadError, setDownloadError] = useState("");
  const [downloading, setDownloading] = useState(false);
  const [reload, setReload] = useState(0);
  const action = useSignedAction();
  const device = useDeviceAccess();

  useEffect(() => {
    let current = true;
    void loadPatientScope().then(u => {
      if (current) { setUser(u); setPatient(preferredPatient(u?.patients ?? [])); }
    });
    return () => { current = false; };
  }, []);

  useEffect(() => {
    if (!patient) return;
    let current = true;
    apiGet<AccessWorkspace>("/access/workspace/" + encodeURIComponent(patient)).then(value => {
      if (!current) return;
      setWorkspace({ patient, value });
      const first = value.publications.find(row => row.parts.length);
      setPublicationId(first?.id ?? "");
      setPart(first?.parts[0] ?? "bundle");
    }).catch(() => { if (current) setLoadError("Could not load published records. Check the connection and try again."); });
    return () => { current = false; };
  }, [patient, reload]);

  const context = workspace?.patient === patient ? workspace.value : null;
  const selected = context?.publications.find(row => row.id === publicationId);
  const canRequest = device === "ready" && !!context && context.policyStatus !== "missing" && !!selected?.parts.includes(part);
  const isGranted = action.result?.status === "committed" && action.result.decision === "GRANTED";
  const receiptId = typeof action.result?.receiptId === "string" ? action.result.receiptId : null;
  const canDownload = context?.contentDeliveryEnabled && isGranted && receiptId;

  function clearView() {
    setWorkspace(null); setLoadError(""); setPublicationId(""); setDownloadError(""); action.resetResult();
  }

  async function download() {
    if (!canDownload) return;
    setDownloading(true); setDownloadError("");
    try {
      const response = await authenticatedFetch("/access/receipts/" + encodeURIComponent(receiptId) + "/content");
      if (!response.ok) {
        throw new Error(response.status === 403 ? "This approval is no longer valid. Request access again."
          : "The approved record is unavailable. Please try again.");
      }
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      const name = /filename="(eal-publication\.[a-z]+)"/i.exec(response.headers.get("Content-Disposition") ?? "");
      link.download = name?.[1] ?? "eal-publication";
      document.body.append(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) { setDownloadError(err instanceof Error ? err.message : "Could not download the approved record."); }
    finally { setDownloading(false); }
  }

  return <>
    <DeviceAccessNotice status={device} page="/access" />
    <section className="card productForm">
      <h2>Request access to a published record</h2>
      <p>Pick the patient, choose the record and say why you need it. EAL checks the sharing rule using your enrolled account.</p>
      <form className="workspaceFields" data-testid="access-form" onSubmit={e => {
        e.preventDefault();
        if (canRequest) void action.send("/access-request", "ACCESS_EVALUATE", patient, { publishReceiptId: publicationId, targetPart: part, purpose });
      }}>
        <p>Requesting as <strong>{user?.organization ?? "…"}</strong></p>
        <label>Patient<select value={patient} onChange={e => {
          clearView(); setPatient(e.target.value); rememberPatient(e.target.value);
        }} disabled={action.busy || downloading} required>{user?.patients.map(p => <option key={p} value={p}>{patientLabel(p)}</option>)}</select></label>
        {!context && patient && !loadError && <p role="status">Loading this patient's published records…</p>}
        {context?.policyStatus === "missing" && <div className="infoBanner" role="status">
          <p>No sharing rule has been saved for this patient.</p>
          {user?.allowedPages.includes("/consent")
            ? <Link href="/consent" onClick={() => rememberPatient(patient)}>Set the sharing rule</Link>
            : <p>Ask your consent manager to set a sharing rule, then reload this list.</p>}
        </div>}
        {context?.policyStatus === "revoked" && <p className="infoBanner">The sharing rule was revoked. New requests will be denied.</p>}
        {context && context.publications.length === 0 && <p className="infoBanner" role="status">No published records are ready yet. Publish a record for this patient and wait for publication to finish.</p>}
        {loadError && <p role="alert">{loadError}</p>}
        <button type="button" className="secondaryButton" disabled={!patient || action.busy || downloading} onClick={() => {
          clearView(); setReload(n => n + 1);
        }}>Reload records</button>
        {context && context.publications.length > 0 && <>
          <label>Published record<select value={publicationId} onChange={e => {
            const next = e.target.value;
            setPublicationId(next);
            setPart(context.publications.find(row => row.id === next)?.parts[0] ?? "bundle");
            action.resetResult(); setDownloadError("");
          }} required disabled={action.busy || downloading}>
            <option value="">Choose a record</option>{context.publications.map((row, index) => <option key={row.id} value={row.id}>{publicationLabel(row)} · Record {index + 1}</option>)}
          </select></label>
          {selected && selected.parts.length > 1 && <label>Content to request<select value={part} onChange={e => {
            setPart(e.target.value as ContentPart); action.resetResult(); setDownloadError("");
          }} disabled={action.busy || downloading}>
            {selected.parts.map(p => <option key={p} value={p}>{p === "file" ? "Original document" : "Clinical record data"}</option>)}
          </select></label>}
          <label>Why do you need access?<select value={purpose} onChange={e => {
            setPurpose(e.target.value); action.resetResult(); setDownloadError("");
          }} required disabled={action.busy || downloading}>
            {PURPOSES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
        </>}
        <button className="primaryButton" type="submit" disabled={action.busy || downloading || !!action.pending || !canRequest}>
          {action.busy ? "Checking the sharing rule…" : "Request access"}
        </button>
      </form>
    </section>
    <SignedOutcome action={action}>
      {canDownload
        ? <button type="button" className="primaryButton" disabled={downloading} onClick={download}>{downloading ? "Checking and downloading…" : "Download approved record"}</button>
        : isGranted && <p className="muted">Downloads are unavailable in this workspace.</p>}
      {downloadError && <p role="alert">{downloadError}</p>}
    </SignedOutcome>
  </>;
}
