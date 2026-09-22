"use client";

import { useMemo, useState } from "react";
import { apiPost } from "../../lib/api";
import { FormSection } from "../../components/WorkspaceForm";

type AccessResult = Record<string, unknown>;

const scenarios = [
  {
    label: "Allowed observation access",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-A",
    resourceType: "Observation",
    purpose: "treatment"
  },
  {
    label: "Denied non-authorized organization",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-C",
    resourceType: "Observation",
    purpose: "treatment"
  },
  {
    label: "Denied purpose mismatch",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-A",
    resourceType: "Observation",
    purpose: "emergency"
  },
  {
    label: "Allowed document access",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-B",
    resourceType: "DocumentReference",
    purpose: "treatment"
  }
];

const organizationOptions = [
  "org-A",
  "org-B",
  "org-C",
  "org-Lab",
  "org-Clinic"
];

const resourceOptions = [
  "Observation",
  "DocumentReference",
  "DiagnosticReport",
  "Encounter"
];

const purposeOptions = [
  "treatment",
  "emergency",
  "care-coordination",
  "follow-up",
  "second-opinion"
];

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

export default function AccessPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("demo-pat-cons-001");
  const [requestOrg, setRequestOrg] = useState("org-A");
  const [resourceType, setResourceType] = useState("Observation");
  const [purpose, setPurpose] = useState("treatment");

  const [resultData, setResultData] = useState<AccessResult | null>(null);
  const [error, setError] = useState("");
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const decision = useMemo(() => {
    if (!resultData) {
      return "";
    }

    const value = resultData.decision;
    return typeof value === "string" ? value : "";
  }, [resultData]);

  const reason = useMemo(() => {
    if (!resultData) {
      return "";
    }

    const value = resultData.reason;
    return typeof value === "string" ? value : "";
  }, [resultData]);

  const policyVersion = useMemo(() => {
    if (!resultData) {
      return "";
    }

    const value = resultData.policyVersion;
    return value === undefined ? "" : String(value);
  }, [resultData]);

  const validFrom = useMemo(() => {
    if (!resultData) {
      return "";
    }

    const value = resultData.validFrom;
    return value === undefined || value === null ? "" : String(value);
  }, [resultData]);

  const validUntil = useMemo(() => {
    if (!resultData) {
      return "";
    }

    const value = resultData.validUntil;
    return value === undefined || value === null ? "" : String(value);
  }, [resultData]);

  function applyScenario(label: string) {
    const scenario = scenarios.find((item) => item.label === label);
    if (!scenario) {
      return;
    }

    setPatientPseudoId(scenario.patientPseudoId);
    setRequestOrg(scenario.requestOrg);
    setResourceType(scenario.resourceType);
    setPurpose(scenario.purpose);
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: Record<string, string> = {};

    if (!patientPseudoId.trim()) nextErrors.patientPseudoId = "Patient pseudonym is required.";
    if (!requestOrg.trim()) nextErrors.requestOrg = "Requesting organization is required.";
    if (!resourceType.trim()) nextErrors.resourceType = "Resource type is required.";
    if (!purpose.trim()) nextErrors.purpose = "Purpose is required.";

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
      const data = await apiPost("/access-request", {
        patientPseudoId,
        requestOrg,
        resourceType,
        purpose
      });

      setResultData(data as AccessResult);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Access Workspace</span>
            <h2>Simulate a cross-organization access request</h2>
            <p className="muted">
              Test whether a request is granted or denied according to the latest consent policy, then inspect the accountability receipt.
            </p>
          </div>
        </div>
      </section>

      <section className="card formWorkspace">
        <form className="formWorkspace" onSubmit={handleSubmit} data-testid="access-form">
          <FormSection
            title="Start from a scenario"
            description="Apply a realistic preset, then adjust any field before evaluation."
          >
            <div className="scenarioCardGrid">
              {scenarios.map((item, index) => {
                const active = (
                  patientPseudoId === item.patientPseudoId &&
                  requestOrg === item.requestOrg &&
                  resourceType === item.resourceType &&
                  purpose === item.purpose
                );
                return (
                  <button
                    key={item.label}
                    type="button"
                    className={active ? "scenarioCard scenarioCardActive" : "scenarioCard"}
                    onClick={() => applyScenario(item.label)}
                    disabled={busy}
                    aria-pressed={active}
                  >
                    <span className="scenarioCardIcon" aria-hidden="true">{index + 1}</span>
                    <span>
                      <strong>{item.label}</strong>
                      <small>{item.requestOrg} · {item.resourceType} · {item.purpose}</small>
                    </span>
                  </button>
                );
              })}
            </div>
          </FormSection>

          <FormSection
            title="Request context"
            description="Identify the patient, requesting organization, resource, and declared purpose."
          >
            <label>
              Patient pseudonym
              <input
                data-testid="access-patient"
                value={patientPseudoId}
                onChange={(event) => setPatientPseudoId(event.target.value)}
                required
              />
            </label>
            <div className="grid three">
              <label>
                Requesting organization
                <select data-testid="access-organization" value={requestOrg} onChange={(event) => setRequestOrg(event.target.value)} required>
                  {organizationOptions.map((item) => (
                    <option key={item} value={item}>{item}</option>
                  ))}
                </select>
              </label>
              <label>
                Resource type
                <select data-testid="access-resource" value={resourceType} onChange={(event) => setResourceType(event.target.value)}>
                  {resourceOptions.map((item) => (
                    <option key={item} value={item}>{item}</option>
                  ))}
                </select>
              </label>
              <label>
                Purpose
                <select data-testid="access-purpose" value={purpose} onChange={(event) => setPurpose(event.target.value)}>
                  {purposeOptions.map((item) => (
                    <option key={item} value={item}>{item}</option>
                  ))}
                </select>
              </label>
            </div>
            {renderFormErrors(formErrors)}
          </FormSection>

          <FormSection
            title="Review and evaluate"
            description="The smart contract evaluates this request against the latest active consent policy."
            className="formSectionReview"
          >
            <div className="accessEvaluationFlow" aria-label="Policy evaluation path">
              <div><strong>Request</strong><small>{requestOrg}</small></div>
              <i aria-hidden="true">→</i>
              <div><strong>Policy</strong><small>Latest consent</small></div>
              <i aria-hidden="true">→</i>
              <div><strong>Decision</strong><small>Granted or denied</small></div>
            </div>
            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Requesting organization" value={requestOrg} />
              <SummaryRow label="Resource type" value={resourceType} />
              <SummaryRow label="Purpose" value={purpose} />
            </div>
            <div className="formActionBar">
              <div>
                <strong>Atomic policy decision</strong>
                <small>The access decision and its receipt are created together on-chain.</small>
              </div>
              <button type="submit" className="primaryButton" disabled={busy} data-testid="access-submit">
                {busy ? "Evaluating access..." : "Evaluate access request"}
              </button>
            </div>
          </FormSection>
        </form>
      </section>

      {error ? (
        <section className="card errorCard" role="alert" data-testid="access-error">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {resultData ? (
        <>
          <section className={decision === "GRANTED" ? "successCard" : "card errorCard"} aria-live="polite" data-testid="access-result">
            <div className="successHeader">
              <div>
                <span className={decision === "GRANTED" ? "heroBadge successBadge" : "heroBadge"} style={decision === "DENIED" ? { background: "rgba(185,28,28,0.12)", color: "#b91c1c", borderColor: "rgba(185,28,28,0.25)" } : undefined}>
                  Access decision
                </span>
                <h3>{decision || "Decision result"}</h3>
                <p className="muted">{reason || "No reason returned"}</p>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Decision" value={decision} />
              <SummaryRow label="Reason" value={reason} />
              <SummaryRow label="Request org" value={requestOrg} />
              <SummaryRow label="Resource type" value={resourceType} />
              <SummaryRow label="Purpose" value={purpose} />
              <SummaryRow label="Policy version" value={policyVersion} />
              <SummaryRow label="Valid from" value={validFrom} />
              <SummaryRow label="Valid until" value={validUntil} />
            </div>

            <div className="actionRow">
              <a className="actionLink" href="/audit">
                Open audit page
              </a>
            </div>
          </section>

          <section className="card">
            <h3>Raw API response</h3>
            <pre data-testid="access-result-json">{prettyJson(resultData)}</pre>
          </section>
        </>
      ) : null}
    </>
  );
}
