"use client";

import { useMemo, useState } from "react";
import { API_BASE, apiPost, apiPostForm } from "../../lib/api";

type PublishResult = Record<string, unknown>;

const clinicalPresets = [
  {
    label: "Oxygen saturation",
    code: "59408-5",
    system: "http://loinc.org",
    display: "Oxygen saturation in Arterial blood by Pulse oximetry",
    unit: "%",
    unitCode: "%",
    value: "98"
  },
  {
    label: "Respiratory rate",
    code: "9279-1",
    system: "http://loinc.org",
    display: "Respiratory rate",
    unit: "breaths/minute",
    unitCode: "/min",
    value: "16"
  },
  {
    label: "Body temperature",
    code: "8310-5",
    system: "http://loinc.org",
    display: "Body temperature",
    unit: "°C",
    unitCode: "Cel",
    value: "37"
  },
  {
    label: "Heart rate",
    code: "8867-4",
    system: "http://loinc.org",
    display: "Heart rate",
    unit: "beats/minute",
    unitCode: "/min",
    value: "75"
  },
  {
    label: "Body weight",
    code: "29463-7",
    system: "http://loinc.org",
    display: "Body weight",
    unit: "kg",
    unitCode: "kg",
    value: "70"
  },
  {
    label: "Blood glucose",
    code: "2339-0",
    system: "http://loinc.org",
    display: "Glucose [Mass/volume] in Blood",
    unit: "mg/dL",
    unitCode: "mg/dL",
    value: "95"
  }
];

function prettyJson(data: unknown) {
  return JSON.stringify(data, null, 2);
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

function makePatientPseudoId() {
  const now = new Date();
  const yyyy = String(now.getFullYear());
  const mm = String(now.getMonth() + 1).padStart(2, "0");
  const dd = String(now.getDate()).padStart(2, "0");
  const stamp = `${yyyy}${mm}${dd}`;

  let randomPart = "";

  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    randomPart = crypto.randomUUID().replaceAll("-", "").slice(0, 8).toLowerCase();
  } else {
    randomPart = Math.random().toString(36).slice(2, 10).toLowerCase();
  }

  return `eal-pat-${stamp}-${randomPart}`;
}

export default function PublishPage() {
  const [tab, setTab] = useState<"observation" | "document">("observation");

  const [obsPatientPseudoId, setObsPatientPseudoId] = useState("eal-pat-20260310-demo01");
  const [obsPatientGender, setObsPatientGender] = useState("female");
  const [obsPatientBirthDate, setObsPatientBirthDate] = useState("1999-05-10");
  const [obsOrganizationId, setObsOrganizationId] = useState("org-A");
  const [obsPurpose, setObsPurpose] = useState("treatment");
  const [obsCode, setObsCode] = useState("59408-5");
  const [obsSystem, setObsSystem] = useState("http://loinc.org");
  const [obsDisplay, setObsDisplay] = useState("Oxygen saturation in Arterial blood by Pulse oximetry");
  const [obsDateTime, setObsDateTime] = useState("2026-03-10T10:00:00Z");
  const [obsValue, setObsValue] = useState("98");
  const [obsUnit, setObsUnit] = useState("%");
  const [obsUnitCode, setObsUnitCode] = useState("%");
  const [obsSubmitToFhir, setObsSubmitToFhir] = useState("false");
  const [obsEvidenceMode, setObsEvidenceMode] = useState<"sync" | "async">("sync");

  const [docPatientPseudoId, setDocPatientPseudoId] = useState("eal-pat-20260310-demo02");
  const [docPatientGender, setDocPatientGender] = useState("female");
  const [docPatientBirthDate, setDocPatientBirthDate] = useState("1999-05-10");
  const [docOrganizationId, setDocOrganizationId] = useState("org-A");
  const [docPurpose, setDocPurpose] = useState("treatment");
  const [docTypeCode, setDocTypeCode] = useState("34108-1");
  const [docTypeSystem, setDocTypeSystem] = useState("http://loinc.org");
  const [docTypeDisplay, setDocTypeDisplay] = useState("Outpatient Note");
  const [docDate, setDocDate] = useState("2026-03-10T10:05:00Z");
  const [docDescription, setDocDescription] = useState("UI document upload");
  const [docSubmitToFhir, setDocSubmitToFhir] = useState("false");
  const [docFile, setDocFile] = useState<File | null>(null);

  const [resultData, setResultData] = useState<PublishResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const activePatientId = useMemo(() => {
    return tab === "observation" ? obsPatientPseudoId : docPatientPseudoId;
  }, [tab, obsPatientPseudoId, docPatientPseudoId]);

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
  }

  function generateObservationPatientId() {
    setObsPatientPseudoId(makePatientPseudoId());
  }

  function generateDocumentPatientId() {
    setDocPatientPseudoId(makePatientPseudoId());
  }

  async function handleObservationSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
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
      setResultData(data as PublishResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  async function handleDocumentSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResultData(null);

    try {
      if (!docFile) {
        throw new Error("Please choose a file before publishing");
      }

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
      formData.append("file", docFile);

      const data = await apiPostForm("/publish-document", formData);
      setResultData(data as PublishResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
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

      <section className="card">
        <div className="tabRow">
          <button
            type="button"
            className={tab === "observation" ? "tabButton activeTab" : "tabButton"}
            onClick={() => setTab("observation")}
            disabled={busy}
          >
            Clinical measurement
          </button>

          <button
            type="button"
            className={tab === "document" ? "tabButton activeTab" : "tabButton"}
            onClick={() => setTab("document")}
            disabled={busy}
          >
            Document publish
          </button>
        </div>
      </section>

      {tab === "observation" ? (
        <>
          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Clinical measurement form</h3>
                <p className="muted">
                  These presets are single-value medical observations that fit the current form cleanly.
                </p>
              </div>
            </div>

            <div className="presetRow">
              {clinicalPresets.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="chipButton"
                  onClick={() => applyClinicalPreset(preset.label)}
                  disabled={busy}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </section>

          <section className="card">
            <form className="grid" onSubmit={handleObservationSubmit}>
              <label>
                Patient pseudonym
                <input
                  value={obsPatientPseudoId}
                  onChange={(event) => setObsPatientPseudoId(event.target.value)}
                  required
                />
              </label>

              <div className="row">
                <button
                  type="button"
                  className="chipButton"
                  onClick={generateObservationPatientId}
                  disabled={busy}
                >
                  Generate ID
                </button>
              </div>

              <div className="grid two">
                <label>
                  Gender
                  <input value={obsPatientGender} onChange={(event) => setObsPatientGender(event.target.value)} />
                </label>

                <label>
                  Birth date
                  <input value={obsPatientBirthDate} onChange={(event) => setObsPatientBirthDate(event.target.value)} />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Organization
                  <input value={obsOrganizationId} onChange={(event) => setObsOrganizationId(event.target.value)} required />
                </label>

                <label>
                  Purpose
                  <input value={obsPurpose} onChange={(event) => setObsPurpose(event.target.value)} required />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Clinical code
                  <input value={obsCode} onChange={(event) => setObsCode(event.target.value)} required />
                </label>

                <label>
                  Coding system
                  <input value={obsSystem} onChange={(event) => setObsSystem(event.target.value)} required />
                </label>
              </div>

              <label>
                Clinical display
                <input value={obsDisplay} onChange={(event) => setObsDisplay(event.target.value)} required />
              </label>

              <div className="grid two">
                <label>
                  Effective date-time
                  <input value={obsDateTime} onChange={(event) => setObsDateTime(event.target.value)} required />
                </label>

                <label>
                  Numeric value
                  <input value={obsValue} onChange={(event) => setObsValue(event.target.value)} required />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Unit
                  <input value={obsUnit} onChange={(event) => setObsUnit(event.target.value)} required />
                </label>

                <label>
                  Unit code
                  <input value={obsUnitCode} onChange={(event) => setObsUnitCode(event.target.value)} required />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Submit to FHIR
                  <select value={obsSubmitToFhir} onChange={(event) => setObsSubmitToFhir(event.target.value)}>
                    <option value="false">false</option>
                    <option value="true">true</option>
                  </select>
                </label>

                <label>
                  Evidence mode
                  <select
                    value={obsEvidenceMode}
                    onChange={(event) => setObsEvidenceMode(event.target.value as "sync" | "async")}
                  >
                    <option value="sync">sync</option>
                    <option value="async">async</option>
                  </select>
                </label>
              </div>

              <div className="infoBanner">
                <strong>Good fit for this form:</strong> oxygen saturation, respiratory rate, temperature, heart rate, weight, and blood glucose. Blood pressure should be added later as a dedicated composite form.
              </div>

              <div className="row">
                <button type="submit" className="primaryButton" disabled={busy}>
                  {busy ? "Publishing clinical measurement..." : "Publish clinical measurement"}
                </button>
              </div>
            </form>
          </section>
        </>
      ) : null}

      {tab === "document" ? (
        <>
          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Document form</h3>
                <p className="muted">
                  Upload a file and publish a DocumentReference linked to IPFS.
                </p>
              </div>
            </div>
          </section>

          <section className="card">
            <form className="grid" onSubmit={handleDocumentSubmit}>
              <label>
                Patient pseudonym
                <input
                  value={docPatientPseudoId}
                  onChange={(event) => setDocPatientPseudoId(event.target.value)}
                  required
                />
              </label>

              <div className="row">
                <button
                  type="button"
                  className="chipButton"
                  onClick={generateDocumentPatientId}
                  disabled={busy}
                >
                  Generate ID
                </button>
              </div>

              <div className="grid two">
                <label>
                  Gender
                  <input value={docPatientGender} onChange={(event) => setDocPatientGender(event.target.value)} />
                </label>

                <label>
                  Birth date
                  <input value={docPatientBirthDate} onChange={(event) => setDocPatientBirthDate(event.target.value)} />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Organization
                  <input value={docOrganizationId} onChange={(event) => setDocOrganizationId(event.target.value)} required />
                </label>

                <label>
                  Purpose
                  <input value={docPurpose} onChange={(event) => setDocPurpose(event.target.value)} required />
                </label>
              </div>

              <div className="grid two">
                <label>
                  Document type code
                  <input value={docTypeCode} onChange={(event) => setDocTypeCode(event.target.value)} required />
                </label>

                <label>
                  Document type system
                  <input value={docTypeSystem} onChange={(event) => setDocTypeSystem(event.target.value)} required />
                </label>
              </div>

              <label>
                Document type display
                <input value={docTypeDisplay} onChange={(event) => setDocTypeDisplay(event.target.value)} required />
              </label>

              <div className="grid two">
                <label>
                  Document date
                  <input value={docDate} onChange={(event) => setDocDate(event.target.value)} required />
                </label>

                <label>
                  Submit to FHIR
                  <select value={docSubmitToFhir} onChange={(event) => setDocSubmitToFhir(event.target.value)}>
                    <option value="false">false</option>
                    <option value="true">true</option>
                  </select>
                </label>
              </div>

              <label>
                Description
                <textarea value={docDescription} onChange={(event) => setDocDescription(event.target.value)} rows={4} />
              </label>

              <label>
                File upload
                <input
                  type="file"
                  onChange={(event) => setDocFile(event.target.files?.[0] ?? null)}
                  required
                />
              </label>

              <div className="infoBanner">
                <strong>Document flow:</strong> the file is stored in IPFS, then the gateway publishes a Bundle with Patient + DocumentReference.
              </div>

              <div className="row">
                <button type="submit" className="primaryButton" disabled={busy}>
                  {busy ? "Publishing document..." : "Publish document"}
                </button>
              </div>
            </form>
          </section>
        </>
      ) : null}

      {error ? (
        <section className="card errorCard">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {resultData ? (
        <>
          <section className="successCard">
            <div className="successHeader">
              <div>
                <span className="heroBadge successBadge">Publish completed</span>
                <h3>Result summary</h3>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={activePatientId} />
              <SummaryRow label="Validation passed" value={String(resultData.validationPassed ?? "")} />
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
              <a className="actionLink" href="/audit">
                Open audit page
              </a>

              {primaryBundleCid ? (
                <a
                  className="actionLink"
                  href={`${API_BASE}/verify-cid/${encodeURIComponent(primaryBundleCid)}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Verify bundle CID
                </a>
              ) : null}

              {primaryFileCid ? (
                <a
                  className="actionLink"
                  href={`${API_BASE}/verify-cid/${encodeURIComponent(primaryFileCid)}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Verify file CID
                </a>
              ) : null}
            </div>
          </section>

          <section className="card">
            <h3>Raw API response</h3>
            <pre>{prettyJson(resultData)}</pre>
          </section>
        </>
      ) : null}
    </>
  );
}
