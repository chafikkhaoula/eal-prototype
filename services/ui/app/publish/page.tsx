"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ApiError, AuthenticationError, apiGet, apiPost, apiPostForm } from "../../lib/api";
import { loadPatientScope, preferredPatient, rememberPatient } from "../../lib/patientScope";
import { getStoredSession, type SessionUser } from "../../lib/session";
import { patientLabel } from "../../lib/presentation";
import { PURPOSES } from "../../lib/sharingLabels";

const clinicalPresets = [
  {
    label: "Oxygen saturation",
    code: "59408-5",
    system: "http://loinc.org",
    display: "Oxygen saturation in Arterial blood by Pulse oximetry",
    unit: "%",
    unitCode: "%",
    value: "98",
    min: 0,
    max: 100
  },
  {
    label: "Respiratory rate",
    code: "9279-1",
    system: "http://loinc.org",
    display: "Respiratory rate",
    unit: "breaths/minute",
    unitCode: "/min",
    value: "16",
    min: 0,
    max: 80
  },
  {
    label: "Body temperature",
    code: "8310-5",
    system: "http://loinc.org",
    display: "Body temperature",
    unit: "°C",
    unitCode: "Cel",
    value: "37",
    min: 30,
    max: 45
  },
  {
    label: "Heart rate",
    code: "8867-4",
    system: "http://loinc.org",
    display: "Heart rate",
    unit: "beats/minute",
    unitCode: "/min",
    value: "75",
    min: 0,
    max: 250
  },
  {
    label: "Body weight",
    code: "29463-7",
    system: "http://loinc.org",
    display: "Body weight",
    unit: "kg",
    unitCode: "kg",
    value: "70",
    min: 0,
    max: 500
  },
  {
    label: "Blood glucose",
    code: "2339-0",
    system: "http://loinc.org",
    display: "Glucose [Mass/volume] in Blood",
    unit: "mg/dL",
    unitCode: "mg/dL",
    value: "95",
    min: 0,
    max: 1000
  }
];

const genderOptions = ["female", "male", "other", "unknown"];

const documentTypePresets = [
  { code: "34108-1", system: "http://loinc.org", display: "Outpatient Note" },
  { code: "18842-5", system: "http://loinc.org", display: "Discharge summary" },
  { code: "11502-2", system: "http://loinc.org", display: "Laboratory report" },
  { code: "18748-4", system: "http://loinc.org", display: "Diagnostic imaging report" }
];

const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;

function nowInBrowser() {
  const now = new Date();
  return new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

type RecordResult = { status?: string; queuedReceipt?: { id: string } };

export default function PublishPage() {
  const [kind, setKind] = useState<"observation" | "document">("observation");
  const [user, setUser] = useState<SessionUser | null>(null);
  const [patients, setPatients] = useState<string[]>([]);
  const [patient, setPatient] = useState("");
  const [measurement, setMeasurement] = useState(clinicalPresets[0].code);
  const [value, setValue] = useState(""), [when, setWhen] = useState("");
  const [documentType, setDocumentType] = useState(documentTypePresets[0].code);
  const [description, setDescription] = useState("");
  const [purpose, setPurpose] = useState("treatment");
  const [gender, setGender] = useState("unknown"), [birthDate, setBirthDate] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [sendCopy, setSendCopy] = useState(false), [delivery, setDelivery] = useState("sync");
  const [busy, setBusy] = useState(false), [adding, setAdding] = useState(false);
  const [error, setError] = useState(""), [notice, setNotice] = useState("");
  const [result, setResult] = useState<{ patient: string; label: string; data: RecordResult } | null>(null);
  const pendingAdd = useRef<{ token: string; requestId: string } | null>(null);

  useEffect(() => {
    let current = true;
    setWhen(nowInBrowser());
    void loadPatientScope().then(info => {
      if (!current || !info) return;
      setUser(info);
      setPatients(info.patients);
      setPatient(preferredPatient(info.patients));
    });
    return () => { current = false; };
  }, []);

  const preset = clinicalPresets.find(item => item.code === measurement) ?? clinicalPresets[0];
  const doc = documentTypePresets.find(item => item.code === documentType) ?? documentTypePresets[0];

  async function addPatient() {
    const session = getStoredSession();
    if (!session || busy || adding) return;
    setAdding(true); setError(""); setNotice(""); setResult(null);
    try {
      if (pendingAdd.current?.token !== session.token) {
        pendingAdd.current = { token: session.token, requestId: crypto.randomUUID() };
      }
      const created = await apiPost<{ patientPseudoId: string }>("/demo-patients/generate", {
        requestId: pendingAdd.current.requestId,
      });
      if (getStoredSession()?.token !== session.token) return;
      setPatients(items => [...new Set([...items, created.patientPseudoId])]);
      setPatient(created.patientPseudoId);
      rememberPatient(created.patientPseudoId);
      setNotice("Patient added. You can now attach a record.");
      pendingAdd.current = null;
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setError("All prepared patient slots are in use. Select an existing patient.");
      else setError("Could not add a patient. Please try again.");
    } finally { setAdding(false); }
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user || !patients.includes(patient) || busy || adding) return;
    setError(""); setNotice(""); setResult(null);
    const time = new Date(when);
    if (Number.isNaN(time.getTime())) { setError("Choose a valid record date and time."); return; }
    if (kind === "document" && (!file || !/\.(pdf|jpe?g|png)$/i.test(file.name) || file.size > MAX_DOCUMENT_BYTES)) {
      setError("Choose a PDF, JPEG or PNG document up to 10 MB."); return;
    }
    const numeric = Number(value);
    if (kind === "observation" && (!value.trim() || !Number.isFinite(numeric) || numeric < preset.min || numeric > preset.max)) {
      setError("Enter a measurement within the displayed range."); return;
    }
    setBusy(true);
    try {
      const subject = { patientPseudoId: patient, patientGender: gender, patientBirthDate: birthDate,
                        organizationId: user.organization, purpose };
      let data: RecordResult;
      let label: string;
      if (kind === "observation") {
        data = await apiPost<RecordResult>(delivery === "async" ? "/publish-event-async" : "/publish-event", {
          ...subject, observationCode: preset.code, observationSystem: preset.system, observationDisplay: preset.display,
          effectiveDateTime: time.toISOString(), valueQuantity: { value: numeric, code: preset.unitCode, unit: preset.unit },
          submitToFhir: sendCopy,
        });
        label = preset.label;
      } else {
        const form = new FormData();
        Object.entries({
          ...subject, documentTypeCode: doc.code, documentTypeSystem: doc.system, documentTypeDisplay: doc.display,
          documentDate: time.toISOString(), description, submitToFhir: String(sendCopy),
        }).forEach(([key, field]) => form.append(key, field));
        form.append("file", file!);
        data = await apiPostForm<RecordResult>("/publish-document", form);
        label = doc.display;
      }
      rememberPatient(patient);
      setResult({ patient, label, data });
    } catch (e) {
      if (e instanceof AuthenticationError) setError("Your session has ended. Sign in to continue.");
      else if (e instanceof ApiError && e.status === 403) setError("Your account cannot publish records for this patient.");
      else if (e instanceof ApiError && [400, 415, 422].includes(e.status)) setError("Check the record's date, value or file and try again.");
      else setError("The publication could not be confirmed. Check the patient's activity before sending it again.");
    } finally { setBusy(false); }
  }

  async function checkPublicationStatus() {
    const id = result?.data.queuedReceipt?.id;
    if (!id || busy) return;
    setBusy(true); setError("");
    try {
      const response = await apiGet<{ status?: string }>("/queue/receipts/" + encodeURIComponent(id));
      if (response.status === "committed") setResult(current => current
        ? { ...current, data: { ...current.data, status: "committed" } } : null);
      else setNotice("This record is still being processed.");
    } catch { setError("The status isn't available yet. Try again shortly."); }
    finally { setBusy(false); }
  }

  return <>
    <section className="card productForm">
      <h2>Add a patient record</h2>
      <p className="muted">Record a measurement or add an existing clinical document.</p>
      <div className="tabRow" aria-label="Record type">
        <button type="button" data-testid="publish-tab-observation" className={kind === "observation" ? "tabButton activeTab" : "tabButton"}
          aria-pressed={kind === "observation"} disabled={busy || adding} onClick={() => { setKind("observation"); setError(""); }}>Measurement</button>
        <button type="button" data-testid="publish-tab-document" className={kind === "document" ? "tabButton activeTab" : "tabButton"}
          aria-pressed={kind === "document"} disabled={busy || adding} onClick={() => { setKind("document"); setError(""); }}>Document</button>
      </div>
      <form className="formWorkspace workspaceFields" onSubmit={submit}
        data-testid={kind === "observation" ? "publish-observation-form" : "publish-document-form"}>
        <div className="patientIdRow">
          <label>Patient
            <select required value={patient} disabled={busy || adding || !patients.length}
              onChange={event => { setPatient(event.target.value); rememberPatient(event.target.value); }}
              data-testid={kind === "observation" ? "publish-observation-patient" : "publish-document-patient"}>
              <option value="">Choose a patient</option>
              {patients.map(id => <option key={id} value={id}>{patientLabel(id)}</option>)}
            </select>
          </label>
          <button type="button" className="secondaryButton" disabled={!user || busy || adding} onClick={addPatient}>
            {adding ? "Adding…" : "New patient ID"}
          </button>
        </div>
        {notice && <p role="status">{notice}</p>}

        {kind === "observation" ? <div className="grid two">
          <label>Measurement<select value={measurement} onChange={event => { setMeasurement(event.target.value); setValue(""); }} required>
            {clinicalPresets.map(item => <option key={item.code} value={item.code}>{item.label}</option>)}
          </select></label>
          <label>Measured value ({preset.unit})<input type="number" min={preset.min} max={preset.max} step="any"
            value={value} onChange={event => setValue(event.target.value)} placeholder={"e.g. " + preset.value} required /></label>
        </div> : <>
          <label>Document type<select value={documentType} onChange={event => setDocumentType(event.target.value)} required>
            {documentTypePresets.map(item => <option key={item.code} value={item.code}>{item.display}</option>)}
          </select></label>
          <label className="fileDropField">Clinical document
            <input type="file" accept=".pdf,.jpg,.jpeg,.png" data-testid="publish-document-file"
              onChange={event => setFile(event.target.files?.[0] ?? null)} required />
            <small>PDF, JPEG or PNG · Up to 10 MB</small>
          </label>
          <label>Note (optional)<textarea rows={2} value={description} onChange={event => setDescription(event.target.value)} /></label>
        </>}

        <div className="grid two">
          <label>Record date and time<input type="datetime-local" value={when} required onChange={event => setWhen(event.target.value)} /></label>
          <label>Purpose<select value={purpose} onChange={event => setPurpose(event.target.value)} required>
            {PURPOSES.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select></label>
        </div>

        <details className="quietDetails"><summary>Optional patient and delivery details</summary>
          <div className="grid two">
            <label>Gender<select value={gender} onChange={event => setGender(event.target.value)}>
              {genderOptions.map(item => <option key={item} value={item}>{item}</option>)}
            </select></label>
            <label>Birth date<input type="date" value={birthDate} onChange={event => setBirthDate(event.target.value)} /></label>
            <label className="activationCheck"><input type="checkbox" checked={sendCopy} onChange={event => setSendCopy(event.target.checked)} /> Send a copy to the clinical system</label>
            {kind === "observation" && <label>Publication timing<select data-testid="publish-observation-mode" value={delivery} onChange={event => setDelivery(event.target.value)}>
              <option value="sync">Wait until published</option><option value="async">Process in background</option>
            </select></label>}
          </div>
        </details>

        {error && <p className="error" role="alert" data-testid="publish-error">{error}</p>}
        <button className="primaryButton" type="submit" data-testid={kind === "observation" ? "publish-observation-submit" : "publish-document-submit"}
          disabled={!user || !patient || busy || adding}>{busy ? "Publishing…" : kind === "observation" ? "Publish measurement" : "Publish document"}</button>
      </form>
    </section>

    {result && <section className={"card resultPanel " + (result.data.status === "committed" ? "confirmed" : "")} aria-live="polite" data-testid="publish-result">
      <h3>{result.data.status === "committed" ? "Record published" : "Publication pending"}</h3>
      <p>{result.label} · {patientLabel(result.patient)}</p>
      <div className="actionRow">
        {result.data.status === "committed" ? <>
          {user?.allowedPages.includes("/consent") && <Link className="actionLink" href="/consent" onClick={() => rememberPatient(result.patient)}>Set sharing for this patient</Link>}
          {user?.allowedPages.includes("/audit") && <Link className="actionLink" href="/audit" onClick={() => rememberPatient(result.patient)}>View patient activity</Link>}
        </> : result.data.queuedReceipt && <button className="secondaryButton" type="button" onClick={checkPublicationStatus} disabled={busy}>Check status</button>}
      </div>
      {notice && <p role="status">{notice}</p>}
    </section>}
  </>;
}
