"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { apiGet, apiPost, apiPostForm } from "../../lib/api";
import { loadPatientScope, preferredPatient, rememberPatient } from "../../lib/patientScope";
import { getStoredSession } from "../../lib/session";
import { FormSection } from "../../components/WorkspaceForm";

type PublishResult = Record<string, unknown>;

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
const purposeOptions = ["treatment", "emergency", "care-coordination", "follow-up", "second-opinion"];

const documentTypePresets = [
  { code: "34108-1", system: "http://loinc.org", display: "Outpatient Note" },
  { code: "18842-5", system: "http://loinc.org", display: "Discharge summary" },
  { code: "11502-2", system: "http://loinc.org", display: "Laboratory report" },
  { code: "18748-4", system: "http://loinc.org", display: "Diagnostic imaging report" }
];

const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;
const ALLOWED_DOCUMENT_EXTENSIONS = new Set(["pdf", "jpg", "jpeg", "png"]);

function getFileExtension(filename: string) {
  const normalized = filename.replaceAll("\\", "/");
  const basename = normalized.split("/").pop() ?? "";
  return basename.includes(".") ? basename.split(".").pop()?.toLowerCase() ?? "" : "";
}

function prettyJson(data: unknown) {
  return JSON.stringify(data, null, 2);
}

function getErrorMessage(err: unknown) {
  if (err instanceof Error) {
    try {
      const parsed = JSON.parse(err.message);
      if (typeof parsed?.detail === "string") return parsed.detail;
      if (typeof parsed?.message === "string") return parsed.message;
      if (typeof parsed?.raw === "string") return parsed.raw;
      return err.message;
    } catch {
      return err.message;
    }
  }
  return "Unknown error";
}

function renderFormErrors(formErrors: Record<string, string>) {
  const items = Object.entries(formErrors);
  if (items.length === 0) return null;

  return (
    <section className="card errorCard">
      <div className="error">
        <strong>Please correct the form:</strong>
        <ul style={{ margin: "8px 0 0 18px" }}>
          {items.map(([field, message]) => (
            <li key={field}>{message}</li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function SummaryRow({
  label,
  value
}: {
  label: string;
  value: string | number | boolean | null | undefined;
}) {
  return (
    <div className="summaryItem">
      <span className="summaryLabel">{label}</span>
      <strong className="summaryValue">
        {value === undefined || value === null || value === "" ? "-" : String(value)}
      </strong>
    </div>
  );
}

export default function PublishPage() {
  const [tab, setTab] = useState<"observation" | "document">("observation");

  const [obsPatientPseudoId, setObsPatientPseudoId] = useState("");
  const [obsPatientGender, setObsPatientGender] = useState("female");
  const [obsPatientBirthDate, setObsPatientBirthDate] = useState("1999-05-10");
  const [obsOrganizationId, setObsOrganizationId] = useState("");
  const [obsPurpose, setObsPurpose] = useState("treatment");
  const [obsCode, setObsCode] = useState("59408-5");
  const [obsSystem, setObsSystem] = useState("http://loinc.org");
  const [obsDisplay, setObsDisplay] = useState("Oxygen saturation in Arterial blood by Pulse oximetry");
  const [obsDateTime, setObsDateTime] = useState("2026-03-10T10:00:00Z");
  const [obsValue, setObsValue] = useState("98");
  const [obsUnit, setObsUnit] = useState("%");
  const [obsUnitCode, setObsUnitCode] = useState("%");
  const [obsMin, setObsMin] = useState(0);
  const [obsMax, setObsMax] = useState(100);
  const [obsSubmitToFhir, setObsSubmitToFhir] = useState("false");
  const [obsEvidenceMode, setObsEvidenceMode] = useState<"sync" | "async">("sync");

  const [docPatientPseudoId, setDocPatientPseudoId] = useState("");
  const [docPatientGender, setDocPatientGender] = useState("female");
  const [docPatientBirthDate, setDocPatientBirthDate] = useState("1999-05-10");
  const [docOrganizationId, setDocOrganizationId] = useState("");
  const [docPurpose, setDocPurpose] = useState("treatment");
  const [docTypeCode, setDocTypeCode] = useState("34108-1");
  const [docTypeSystem, setDocTypeSystem] = useState("http://loinc.org");
  const [docTypeDisplay, setDocTypeDisplay] = useState("Outpatient Note");
  const [docDate, setDocDate] = useState("2026-03-10T10:05:00Z");
  const [docDescription, setDocDescription] = useState("UI document upload");
  const [docSubmitToFhir, setDocSubmitToFhir] = useState("false");
  const [docFile, setDocFile] = useState<File | null>(null);

  const [patients, setPatients] = useState<string[]>([]);
  const [generating, setGenerating] = useState(false);
  const [generationNotice, setGenerationNotice] = useState("");
  const generationInProgress = useRef(false);
  const generationRequest = useRef<{ token: string; id: string } | null>(null);
  useEffect(() => {
    let active = true;
    void loadPatientScope().then(user => {
      if (!active || !user) return;
      const patient = preferredPatient(user.patients);
      setPatients(current => [...new Set([...user.patients, ...current])]);
      setObsOrganizationId(current => current || user.organization);
      setDocOrganizationId(current => current || user.organization);
      setObsPatientPseudoId(current => current || patient);
      setDocPatientPseudoId(current => current || patient);
    });
    return () => { active = false; };
  }, []);
  const [queueStatus, setQueueStatus] = useState<Record<string, unknown> | null>(null);
  const [resultData, setResultData] = useState<PublishResult | null>(null);
  const [resultPatient, setResultPatient] = useState("");
  const [error, setError] = useState("");
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => setQueueStatus(null), [resultData]);
  const queuedId = (resultData?.queuedReceipt as { id?: string } | undefined)?.id;
  async function checkQueuedReceipt() {
    if (!queuedId) return; setBusy(true); setError("");
    try {
      const state = await apiGet<Record<string, unknown>>("/queue/receipts/" + encodeURIComponent(queuedId)); setQueueStatus(state);
      if (state.status === "committed") setResultData(old => old ? { ...old, status: "committed" } : old);
    } catch { setError("Receipt status unavailable. Keep this reference and check again."); }
    finally { setBusy(false); }
  }
  const activePatientId = useMemo(() => {
    return tab === "observation" ? obsPatientPseudoId : docPatientPseudoId;
  }, [tab, obsPatientPseudoId, docPatientPseudoId]);

  const activeObservationPreset = useMemo(() => {
    return clinicalPresets.find((item) => item.code === obsCode) ?? clinicalPresets[0];
  }, [obsCode]);

  const activeDocumentPreset = useMemo(() => {
    return documentTypePresets.find((item) => item.code === docTypeCode) ?? documentTypePresets[0];
  }, [docTypeCode]);

  const primaryBundleCid = useMemo(() => {
    if (!resultData) {
      return "";
    }
    const value = resultData.bundleCID;
    return typeof value === "string" ? value : "";
  }, [resultData]);

  const primaryFileCid = useMemo(() => {
    if (!resultData) {
      return "";
    }
    const value = resultData.fileCID;
    return typeof value === "string" ? value : "";
  }, [resultData]);

  function applyClinicalPreset(label: string) {
    const preset = clinicalPresets.find((item) => item.label === label);
    if (!preset) {
      return;
    }

    setObsCode(preset.code);
    setObsSystem(preset.system);
    setObsDisplay(preset.display);
    setObsUnit(preset.unit);
    setObsUnitCode(preset.unitCode);
    setObsValue(preset.value);
    setObsMin(preset.min);
    setObsMax(preset.max);
  }

  function applyDocumentType(code: string) {
    const preset = documentTypePresets.find((item) => item.code === code);
    if (!preset) {
      return;
    }

    setDocTypeCode(preset.code);
    setDocTypeSystem(preset.system);
    setDocTypeDisplay(preset.display);
  }

  async function generatePatientId() {
    if (busy || generationInProgress.current) return;
    generationInProgress.current = true;
    setGenerating(true);
    setBusy(true);
    setGenerationNotice("");
    setError("");
    setFormErrors({});
    setResultData(null);
    try {
      const session = getStoredSession();
      if (!session) throw new Error("Sign in to generate a patient ID.");
      if (generationRequest.current?.token !== session.token) {
        generationRequest.current = { token: session.token, id: crypto.randomUUID() };
      }
      const { patientPseudoId, organizationId } = await apiPost<{ patientPseudoId: string; organizationId: string }>(
        "/demo-patients/generate", { requestId: generationRequest.current.id },
      );
      if (getStoredSession()?.token !== session.token) return;
      setObsPatientPseudoId(patientPseudoId);
      setDocPatientPseudoId(patientPseudoId);
      setObsOrganizationId(organizationId);
      setDocOrganizationId(organizationId);
      setPatients(current => [...new Set([...current, patientPseudoId])]);
      rememberPatient(patientPseudoId);
      setGenerationNotice("New synthetic patient ready. You can publish for this patient now.");
      generationRequest.current = null;
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      generationInProgress.current = false;
      setGenerating(false);
      setBusy(false);
    }
  }

  async function handleObservationSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || generationInProgress.current) return;
    const nextErrors: Record<string, string> = {};

    if (!obsPatientPseudoId.trim()) nextErrors.obsPatientPseudoId = "Patient pseudonym is required.";
    if (!obsOrganizationId.trim()) nextErrors.obsOrganizationId = "Organization is required.";
    if (!obsPurpose.trim()) nextErrors.obsPurpose = "Purpose is required.";
    if (!obsCode.trim()) nextErrors.obsCode = "Clinical code is required.";
    if (!obsSystem.trim()) nextErrors.obsSystem = "Coding system is required.";
    if (!obsDisplay.trim()) nextErrors.obsDisplay = "Clinical display is required.";
    if (!obsDateTime.trim()) nextErrors.obsDateTime = "Effective date-time is required.";
    if (!obsValue.trim()) nextErrors.obsValue = "Numeric value is required.";
    if (obsValue.trim() && !Number.isFinite(Number(obsValue))) nextErrors.obsValue = "Numeric value must be a valid number.";

    if (Object.keys(nextErrors).length > 0) {
      setFormErrors(nextErrors);
      setError("Please correct the form errors.");
      setResultData(null);
      return;
    }

    setBusy(true);
    setError("");
    setFormErrors({});
    setResultData(null);

    try {
      const payload = {
        patientPseudoId: obsPatientPseudoId,
        patientGender: obsPatientGender,
        patientBirthDate: obsPatientBirthDate,
        organizationId: obsOrganizationId,
        purpose: obsPurpose,
        observationCode: obsCode,
        observationSystem: obsSystem,
        observationDisplay: obsDisplay,
        effectiveDateTime: obsDateTime,
        valueQuantity: {
          value: Number(obsValue),
          unit: obsUnit,
          code: obsUnitCode
        },
        submitToFhir: obsSubmitToFhir === "true"
      };

      const path = obsEvidenceMode === "async" ? "/publish-event-async" : "/publish-event";
      const data = await apiPost(path, payload);
      setResultPatient(payload.patientPseudoId);
      setResultData(data as PublishResult);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDocumentSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || generationInProgress.current) return;
    const nextErrors: Record<string, string> = {};

    if (!docPatientPseudoId.trim()) nextErrors.docPatientPseudoId = "Patient pseudonym is required.";
    if (!docOrganizationId.trim()) nextErrors.docOrganizationId = "Organization is required.";
    if (!docPurpose.trim()) nextErrors.docPurpose = "Purpose is required.";
    if (!docTypeCode.trim()) nextErrors.docTypeCode = "Document type code is required.";
    if (!docTypeSystem.trim()) nextErrors.docTypeSystem = "Document type system is required.";
    if (!docTypeDisplay.trim()) nextErrors.docTypeDisplay = "Document type display is required.";
    if (!docDate.trim()) nextErrors.docDate = "Document date is required.";
    if (!docFile) nextErrors.docFile = "Please choose a file before publishing.";
    if (docFile && !ALLOWED_DOCUMENT_EXTENSIONS.has(getFileExtension(docFile.name))) {
      nextErrors.docFile = "Allowed file formats: PDF, JPEG, and PNG.";
    }
    if (docFile && docFile.size > MAX_DOCUMENT_BYTES) {
      nextErrors.docFile = "The selected file exceeds the 10 MB limit.";
    }

    if (Object.keys(nextErrors).length > 0) {
      setFormErrors(nextErrors);
      setError("Please correct the form errors.");
      setResultData(null);
      return;
    }

    setBusy(true);
    setError("");
    setFormErrors({});
    setResultData(null);

    try {
      const formData = new FormData();
      formData.append("patientPseudoId", docPatientPseudoId);
      formData.append("patientGender", docPatientGender);
      formData.append("patientBirthDate", docPatientBirthDate);
      formData.append("organizationId", docOrganizationId);
      formData.append("purpose", docPurpose);
      formData.append("documentTypeCode", docTypeCode);
      formData.append("documentTypeSystem", docTypeSystem);
      formData.append("documentTypeDisplay", docTypeDisplay);
      formData.append("documentDate", docDate);
      formData.append("description", docDescription);
      formData.append("submitToFhir", docSubmitToFhir);
      formData.append("file", docFile as File);

      const data = await apiPostForm("/publish-document", formData);
      setResultPatient(docPatientPseudoId);
      setResultData(data as PublishResult);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <datalist id="publish-patient-scope">
        {patients.map(patient => <option key={patient} value={patient} />)}
      </datalist>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Publish Workspace</span>
            <h2>Publish clinical data without writing FHIR JSON</h2>
            <p className="muted">
              Use form inputs only. The gateway builds the transaction Bundle, validates it, stores it in IPFS, and writes accountability evidence.
            </p>
          </div>
        </div>
      </section>

      <section className="card workspaceModeCard">
        <div>
          <span className="sectionEyebrow">Publication type</span>
          <h3>Choose the clinical payload</h3>
          <p className="muted">Both paths produce verifiable accountability evidence.</p>
        </div>
        <div className="tabRow" aria-label="Publication type">
          <button
            type="button"
            data-testid="publish-tab-observation"
            className={tab === "observation" ? "tabButton activeTab" : "tabButton"}
            onClick={() => setTab("observation")}
            disabled={busy}
            aria-pressed={tab === "observation"}
          >
            Clinical measurement
          </button>

          <button
            type="button"
            data-testid="publish-tab-document"
            className={tab === "document" ? "tabButton activeTab" : "tabButton"}
            onClick={() => setTab("document")}
            disabled={busy}
            aria-pressed={tab === "document"}
          >
            Document publish
          </button>
        </div>
      </section>

      {tab === "observation" ? (
        <section className="card formWorkspace">
          <form className="formWorkspace" onSubmit={handleObservationSubmit} data-testid="publish-observation-form">
            <FormSection
              title="Patient context"
              description="Identify the patient and the organization responsible for this publication."
            >
              <div className="patientIdRow">
                <label>
                  Patient pseudonym
                  <input
                    data-testid="publish-observation-patient"
                    list="publish-patient-scope"
                    value={obsPatientPseudoId}
                    onChange={(event) => setObsPatientPseudoId(event.target.value)}
                    required
                  />
                </label>
                <button
                  type="button"
                  className="chipButton"
                  onClick={() => void generatePatientId()}
                  disabled={busy}
                >
                  {generating ? "Generating…" : "Generate ID"}
                </button>
              </div>

              <div className="grid two">
                <label>
                  Gender
                  <select value={obsPatientGender} onChange={(event) => setObsPatientGender(event.target.value)}>
                    {genderOptions.map((item) => (
                      <option key={item} value={item}>{item}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Birth date
                  <input type="date" value={obsPatientBirthDate} onChange={(event) => setObsPatientBirthDate(event.target.value)} />
                </label>
                <label>
                  Organization
                  <input value={obsOrganizationId} readOnly required />
                </label>
                <label>
                  Purpose
                  <select value={obsPurpose} onChange={(event) => setObsPurpose(event.target.value)} required>
                    {purposeOptions.map((item) => (
                      <option key={item} value={item}>{item}</option>
                    ))}
                  </select>
                </label>
              </div>
            </FormSection>

            <FormSection
              title="Clinical measurement"
              description="Select a standard observation, then review its coded value and clinical range."
            >
              <div className="presetRow" aria-label="Clinical presets">
                {clinicalPresets.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    className={obsCode === preset.code ? "chipButton selectedChip" : "chipButton"}
                    onClick={() => applyClinicalPreset(preset.label)}
                    disabled={busy}
                    aria-pressed={obsCode === preset.code}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              <div className="grid two">
                <label>
                  Clinical code
                  <select
                    value={obsCode}
                    onChange={(event) => {
                      const selectedCode = event.target.value;
                      setObsCode(selectedCode);
                      applyClinicalPreset(clinicalPresets.find((item) => item.code === selectedCode)?.label ?? "");
                    }}
                    required
                  >
                    {clinicalPresets.map((preset) => (
                      <option key={preset.code} value={preset.code}>{preset.code} — {preset.label}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Coding system
                  <select value={obsSystem} onChange={(event) => setObsSystem(event.target.value)} required>
                    <option value={activeObservationPreset.system}>{activeObservationPreset.system}</option>
                  </select>
                </label>
              </div>

              <label>
                Clinical display
                <input value={obsDisplay} readOnly required />
              </label>

              <div className="grid three">
                <label>
                  Effective date-time
                  <input value={obsDateTime} onChange={(event) => setObsDateTime(event.target.value)} required />
                </label>
                <label>
                  Numeric value
                  <input
                    type="number"
                    min={obsMin}
                    max={obsMax}
                    step="any"
                    value={obsValue}
                    onChange={(event) => setObsValue(event.target.value)}
                    required
                  />
                  <small className="muted">Allowed range: {obsMin} to {obsMax}</small>
                </label>
                <label>
                  Unit
                  <input value={`${obsUnit} (${obsUnitCode})`} readOnly required />
                </label>
              </div>

              <div className="infoBanner">
                <strong>Designed for single-value observations:</strong> oxygen saturation, respiratory rate, temperature, heart rate, weight, and blood glucose.
              </div>
            </FormSection>

            <FormSection
              title="Delivery and evidence"
              description="Choose the downstream FHIR action and how the ledger receipt is returned."
            >
              <div className="grid two">
                <label>
                  Submit to FHIR
                  <select data-testid="publish-observation-fhir" value={obsSubmitToFhir} onChange={(event) => setObsSubmitToFhir(event.target.value)}>
                    <option value="false">false</option>
                    <option value="true">true</option>
                  </select>
                </label>
                <label>
                  Evidence mode
                  <select
                    data-testid="publish-observation-mode"
                    value={obsEvidenceMode}
                    onChange={(event) => setObsEvidenceMode(event.target.value as "sync" | "async")}
                  >
                    <option value="sync">sync</option>
                    <option value="async">async</option>
                  </select>
                </label>
              </div>

              <div className="evidencePath" aria-label="Evidence path">
                <span>Validate FHIR</span><span>Store in IPFS</span><span>Anchor receipt</span>
              </div>

              {renderFormErrors(formErrors)}

              <div className="formActionBar">
                <div>
                  <strong>Ready to publish</strong>
                  <small>The response will include the CID and accountability receipt.</small>
                </div>
                <button type="submit" className="primaryButton" disabled={busy} data-testid="publish-observation-submit">
                  {busy ? "Publishing clinical measurement..." : "Publish clinical measurement"}
                </button>
              </div>
            </FormSection>
          </form>
        </section>
      ) : null}

      {tab === "document" ? (
        <section className="card formWorkspace">
          <form className="formWorkspace" onSubmit={handleDocumentSubmit} data-testid="publish-document-form">
            <FormSection
              title="Patient context"
              description="Connect the document to a pseudonymous patient and publishing organization."
            >
              <div className="patientIdRow">
                <label>
                  Patient pseudonym
                  <input data-testid="publish-document-patient" list="publish-patient-scope" value={docPatientPseudoId} onChange={(event) => setDocPatientPseudoId(event.target.value)} required />
                </label>
                <button type="button" className="chipButton" onClick={() => void generatePatientId()} disabled={busy}>
                  {generating ? "Generating…" : "Generate ID"}
                </button>
              </div>
              <div className="grid two">
                <label>
                  Gender
                  <select value={docPatientGender} onChange={(event) => setDocPatientGender(event.target.value)}>
                    {genderOptions.map((item) => (
                      <option key={item} value={item}>{item}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Birth date
                  <input type="date" value={docPatientBirthDate} onChange={(event) => setDocPatientBirthDate(event.target.value)} />
                </label>
                <label>
                  Organization
                  <input value={docOrganizationId} readOnly required />
                </label>
                <label>
                  Purpose
                  <select value={docPurpose} onChange={(event) => setDocPurpose(event.target.value)} required>
                    {purposeOptions.map((item) => (
                      <option key={item} value={item}>{item}</option>
                    ))}
                  </select>
                </label>
              </div>
            </FormSection>

            <FormSection
              title="Document metadata"
              description="Describe the clinical document using its standard type, date, and context."
            >
              <div className="grid two">
                <label>
                  Document type
                  <select value={docTypeCode} onChange={(event) => applyDocumentType(event.target.value)} required>
                    {documentTypePresets.map((preset) => (
                      <option key={preset.code} value={preset.code}>{preset.display}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Document type code
                  <input value={docTypeCode} readOnly required />
                </label>
                <label>
                  Document type system
                  <select value={docTypeSystem} onChange={(event) => setDocTypeSystem(event.target.value)} required>
                    <option value={activeDocumentPreset.system}>{activeDocumentPreset.system}</option>
                  </select>
                </label>
                <label>
                  Document date
                  <input value={docDate} onChange={(event) => setDocDate(event.target.value)} required />
                </label>
              </div>
              <label>
                Description
                <textarea value={docDescription} onChange={(event) => setDocDescription(event.target.value)} rows={4} />
              </label>
            </FormSection>

            <FormSection
              title="File and delivery"
              description="Attach the source document and choose whether to submit its Bundle to FHIR."
            >
              <div className="grid two">
                <label className="fileDropField">
                  File upload
                  <input
                    type="file"
                    data-testid="publish-document-file"
                    accept=".pdf,.jpg,.jpeg,.png,application/pdf,image/jpeg,image/png"
                    onChange={(event) => setDocFile(event.target.files?.[0] ?? null)}
                    required
                  />
                  <small>
                    {docFile
                      ? `${docFile.name} · ${(docFile.size / (1024 * 1024)).toFixed(2)} MB`
                      : "PDF, JPEG, or PNG · Maximum 10 MB"}
                  </small>
                </label>
                <label>
                  Submit to FHIR
                  <select data-testid="publish-document-fhir" value={docSubmitToFhir} onChange={(event) => setDocSubmitToFhir(event.target.value)}>
                    <option value="false">false</option>
                    <option value="true">true</option>
                  </select>
                </label>
              </div>

              <div className="evidencePath" aria-label="Document evidence path">
                <span>Upload file</span><span>Store in IPFS</span><span>Publish reference</span>
              </div>

              <div className="formActionBar">
                <div>
                  <strong>Document evidence path</strong>
                  <small>The file is stored in IPFS before its DocumentReference is published.</small>
                </div>
                <button type="submit" className="primaryButton" disabled={busy} data-testid="publish-document-submit">
                  {busy ? "Publishing document..." : "Publish document"}
                </button>
              </div>
            </FormSection>
          </form>
        </section>
      ) : null}

      {generationNotice && !error && !resultData ? (
        <p className="card" role="status">{generationNotice}</p>
      ) : null}

      {error ? (
        <section className="card errorCard" role="alert" data-testid="publish-error">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {resultData ? (
        <>
          <section className="successCard" aria-live="polite" data-testid="publish-result">
            <div className="successHeader">
              <div>
                <span className="heroBadge successBadge">{resultData.status === "committed" ? "Publication committed" : "Receipt pending"}</span>
                <h3>Result summary</h3>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={resultPatient} />
              <SummaryRow label="Validation passed" value={String(resultData.validationPassed ?? "")} />
              <SummaryRow label="Evidence status" value={String(resultData.status ?? "")} />
              <SummaryRow label="Submitted to FHIR" value={String(resultData.submittedToFhir ?? "")} />
              <SummaryRow label="Bundle CID" value={primaryBundleCid} />
              <SummaryRow label="File CID" value={primaryFileCid} />
              <SummaryRow
                label="Mode"
                value={
                  typeof resultData.mode === "string"
                    ? resultData.mode
                    : tab === "observation"
                      ? obsEvidenceMode
                      : "sync"
                }
              />
            </div>

            <div className="actionRow">
              {resultData.status === "committed" && getStoredSession()?.user.allowedPages.includes("/consent") &&
                <Link className="actionLink" href="/consent" onClick={() => rememberPatient(resultPatient)}>Set sharing for this patient</Link>}
              {getStoredSession()?.user.allowedPages.includes("/audit") &&
                <Link className="actionLink" href="/audit" onClick={() => rememberPatient(resultPatient)}>Open audit page</Link>}

              {queuedId && <div><p>Receipt reference: <code>{queuedId}</code></p>
                <button type="button" onClick={checkQueuedReceipt} disabled={busy}>Check receipt status</button>
                <p role="status">{String(queueStatus?.status ?? resultData.status)}. Pending receipts are processed by the operator.</p></div>}
              <p className="muted">Use a committed publication receipt in Audit to verify its associated content.</p>
            </div>
          </section>

          <section className="card">
            <h3>Raw API response</h3>
            <pre data-testid="publish-result-json">{prettyJson(resultData)}</pre>
          </section>
        </>
      ) : null}
    </>
  );
}
