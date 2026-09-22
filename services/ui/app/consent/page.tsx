"use client";

import { useMemo, useState } from "react";
import { apiPost } from "../../lib/api";
import { FormSection } from "../../components/WorkspaceForm";

type ConsentResult = Record<string, unknown>;

type PolicyShape = {
  patientPseudoId?: string;
  version?: number | string;
  updatedAt?: string;
  purpose?: string;
  enabled?: boolean | string;
  allowedOrgs?: string[];
  resourceTypes?: string[];
  validFrom?: string | null;
  validUntil?: string | null;
};

const orgOptions = ["org-A", "org-B", "org-C", "org-Lab", "org-Clinic"];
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

function extractPolicy(resultData: ConsentResult | null): PolicyShape {
  if (!resultData || typeof resultData !== "object") return {};

  const maybePolicy = (resultData as Record<string, unknown>).policy;
  if (maybePolicy && typeof maybePolicy === "object") {
    return maybePolicy as PolicyShape;
  }

  return resultData as PolicyShape;
}

function extractReceiptEvent(resultData: ConsentResult | null): string {
  if (!resultData || typeof resultData !== "object") return "";

  const receipt = (resultData as Record<string, unknown>).receipt;
  if (!receipt || typeof receipt !== "object") return "";

  const eventType = (receipt as Record<string, unknown>).eventType;
  return typeof eventType === "string" ? eventType : "";
}

function computeDurationDays(start?: string | null, end?: string | null) {
  if (!start || !end) return "-";

  const startDate = new Date(start);
  const endDate = new Date(end);

  if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) return "-";
  if (endDate < startDate) return "invalid";

  const diffMs = endDate.getTime() - startDate.getTime();
  const days = Math.ceil(diffMs / (1000 * 60 * 60 * 24));
  return String(days);
}

export default function ConsentPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("demo-pat-cons-001");
  const [allowedOrgs, setAllowedOrgs] = useState<string[]>(["org-A", "org-B"]);
  const [resourceTypes, setResourceTypes] = useState<string[]>(["Observation", "DocumentReference"]);
  const [purpose, setPurpose] = useState("treatment");
  const [enabled, setEnabled] = useState("true");
  const [customOrg, setCustomOrg] = useState("");
  const [validFrom, setValidFrom] = useState("2026-04-06T00:00");
  const [validUntil, setValidUntil] = useState("2026-12-31T23:59");

  const [resultData, setResultData] = useState<ConsentResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const policyData = useMemo(() => extractPolicy(resultData), [resultData]);
  const receiptEventType = useMemo(() => extractReceiptEvent(resultData), [resultData]);

  const policyVersion = useMemo(() => {
    const value = policyData.version;
    return value === undefined || value === null ? "" : String(value);
  }, [policyData]);

  const updatedAt = useMemo(() => {
    return typeof policyData.updatedAt === "string" ? policyData.updatedAt : "";
  }, [policyData]);

  const resultValidFrom = useMemo(() => {
    return typeof policyData.validFrom === "string" ? policyData.validFrom : "";
  }, [policyData]);

  const resultValidUntil = useMemo(() => {
    return typeof policyData.validUntil === "string" ? policyData.validUntil : "";
  }, [policyData]);

  function toggleItem(list: string[], value: string, setter: (items: string[]) => void) {
    if (list.includes(value)) {
      setter(list.filter((item) => item !== value));
      return;
    }

    setter([...list, value]);
  }

  function addCustomOrg() {
    const trimmed = customOrg.trim();
    if (!trimmed) {
      return;
    }

    if (!allowedOrgs.includes(trimmed)) {
      setAllowedOrgs([...allowedOrgs, trimmed]);
    }

    setCustomOrg("");
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResultData(null);

    try {
      const payload = {
        patientPseudoId,
        allowedOrgs,
        resourceTypes,
        purpose,
        enabled: enabled === "true",
        validFrom,
        validUntil
      };

      const data = await apiPost("/consent", payload);
      setResultData(data as ConsentResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke() {
    if (!patientPseudoId.trim()) {
      setError("Patient pseudonym is required before revocation.");
      setResultData(null);
      return;
    }

    setBusy(true);
    setError("");
    setResultData(null);

    try {
      const data = await apiPost("/consent/revoke", {
        patientPseudoId
      });
      setResultData(data as ConsentResult);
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
            <span className="heroBadge">EAL Consent Workspace</span>
            <h2>Configure a patient sharing policy</h2>
            <p className="muted">
              Define which organizations can access which resource types, for what purpose,
              and whether the policy is active.
            </p>
          </div>
        </div>
      </section>

      <section className="card formWorkspace">
        <form className="formWorkspace" onSubmit={handleSubmit} data-testid="consent-form">
          <FormSection
            title="Policy subject"
            description="Connect this consent policy to the patient's pseudonymous identifier."
          >
            <label>
              Patient pseudonym
              <input
                data-testid="consent-patient"
                value={patientPseudoId}
                onChange={(event) => setPatientPseudoId(event.target.value)}
                required
              />
            </label>
          </FormSection>

          <FormSection
            title="Authorized sharing scope"
            description="Select the organizations and FHIR resources covered by the policy."
          >
            <div className="selectionGroup">
              <div className="selectionGroupHeader">
                <div>
                  <strong>Allowed organizations</strong>
                  <small>Choose one or more care organizations.</small>
                </div>
                <span className="selectionCount">{allowedOrgs.length} selected</span>
              </div>
              <div className="presetRow">
                {orgOptions.map((org) => {
                  const active = allowedOrgs.includes(org);
                  return (
                    <button
                      key={org}
                      type="button"
                      className={active ? "chipButton selectedChip" : "chipButton"}
                      onClick={() => toggleItem(allowedOrgs, org, setAllowedOrgs)}
                      disabled={busy}
                      aria-pressed={active}
                    >
                      {active ? "✓ " : "+ "}{org}
                    </button>
                  );
                })}
              </div>
              <div className="patientIdRow compactInputRow">
                <label>
                  Add custom organization
                  <input
                    value={customOrg}
                    onChange={(event) => setCustomOrg(event.target.value)}
                    placeholder="Example: org-Hospital-X"
                  />
                </label>
                <button type="button" className="chipButton" onClick={addCustomOrg} disabled={busy}>
                  Add organization
                </button>
              </div>
            </div>

            <div className="selectionGroup">
              <div className="selectionGroupHeader">
                <div>
                  <strong>Allowed resource types</strong>
                  <small>Limit the policy to explicit clinical categories.</small>
                </div>
                <span className="selectionCount">{resourceTypes.length} selected</span>
              </div>
              <div className="presetRow">
                {resourceOptions.map((resourceType) => {
                  const active = resourceTypes.includes(resourceType);
                  return (
                    <button
                      key={resourceType}
                      type="button"
                      className={active ? "chipButton selectedChip" : "chipButton"}
                      onClick={() => toggleItem(resourceTypes, resourceType, setResourceTypes)}
                      disabled={busy}
                      aria-pressed={active}
                    >
                      {active ? "✓ " : "+ "}{resourceType}
                    </button>
                  );
                })}
              </div>
            </div>
          </FormSection>

          <FormSection
            title="Policy constraints"
            description="Define the permitted purpose, status, and active time window."
          >
            <div className="grid two">
              <label>
                Purpose
                <select data-testid="consent-purpose" value={purpose} onChange={(event) => setPurpose(event.target.value)}>
                  {purposeOptions.map((item) => (
                    <option key={item} value={item}>{item}</option>
                  ))}
                </select>
              </label>
              <label>
                Policy enabled
                <select data-testid="consent-enabled" value={enabled} onChange={(event) => setEnabled(event.target.value)}>
                  <option value="true">true</option>
                  <option value="false">false</option>
                </select>
              </label>
              <label>
                Valid from
                <input data-testid="consent-valid-from" type="datetime-local" value={validFrom} onChange={(event) => setValidFrom(event.target.value)} />
              </label>
              <label>
                Valid until
                <input data-testid="consent-valid-until" type="datetime-local" value={validUntil} onChange={(event) => setValidUntil(event.target.value)} />
              </label>
            </div>
          </FormSection>

          <FormSection
            title="Review and anchor"
            description="Confirm the final policy before saving it to the accountability layer."
            className="formSectionReview"
          >
            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Organizations" value={`${allowedOrgs.length} selected`} />
              <SummaryRow label="Resource types" value={`${resourceTypes.length} selected`} />
              <SummaryRow label="Purpose" value={purpose} />
              <SummaryRow label="Status" value={enabled === "true" ? "Active" : "Disabled"} />
              <SummaryRow label="Duration (days)" value={computeDurationDays(validFrom, validUntil)} />
            </div>
            <div className="reviewLists">
              <div><span>Organizations</span><strong>{allowedOrgs.join(", ") || "None selected"}</strong></div>
              <div><span>FHIR resources</span><strong>{resourceTypes.join(", ") || "None selected"}</strong></div>
              <div><span>Validity</span><strong>{validFrom || "Open"} → {validUntil || "Open"}</strong></div>
            </div>
            <div className="formActionBar">
              <div>
                <strong>Consent policy ready</strong>
                <small>Saving creates a versioned policy and its ledger receipt.</small>
              </div>
              <div className="actionRow">
                <button type="button" className="secondaryButton" disabled={busy} onClick={handleRevoke} data-testid="consent-revoke">
                  {busy ? "Processing..." : "Revoke consent policy"}
                </button>
                <button type="submit" className="primaryButton" disabled={busy} data-testid="consent-submit">
                  {busy ? "Saving policy..." : "Save consent policy"}
                </button>
              </div>
            </div>
          </FormSection>
        </form>
      </section>

      {error ? (
        <section className="card errorCard" role="alert" data-testid="consent-error">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {resultData ? (
        <>
          <section className="successCard" aria-live="polite" data-testid="consent-result">
            <div className="successHeader">
              <div>
                <span className="heroBadge successBadge">
                  {receiptEventType === "CONSENT_REVOKE" ? "Consent revoked" : "Consent saved"}
                </span>
                <h3>Result summary</h3>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={policyData.patientPseudoId ?? patientPseudoId} />
              <SummaryRow label="Receipt event" value={receiptEventType} />
              <SummaryRow label="Policy version" value={policyVersion} />
              <SummaryRow label="Updated at" value={updatedAt} />
              <SummaryRow label="Purpose" value={policyData.purpose ?? purpose} />
              <SummaryRow
                label="Enabled"
                value={
                  policyData.enabled !== undefined && policyData.enabled !== null
                    ? String(policyData.enabled)
                    : enabled
                }
              />
              <SummaryRow label="Valid from" value={resultValidFrom} />
              <SummaryRow label="Valid until" value={resultValidUntil} />
              <SummaryRow label="Duration (days)" value={computeDurationDays(resultValidFrom, resultValidUntil)} />
              <SummaryRow
                label="Organizations"
                value={
                  Array.isArray(policyData.allowedOrgs) && policyData.allowedOrgs.length > 0
                    ? policyData.allowedOrgs.join(", ")
                    : allowedOrgs.join(", ")
                }
              />
              <SummaryRow
                label="Resource types"
                value={
                  Array.isArray(policyData.resourceTypes) && policyData.resourceTypes.length > 0
                    ? policyData.resourceTypes.join(", ")
                    : resourceTypes.join(", ")
                }
              />
            </div>

            <div className="actionRow">
              <a className="actionLink" href="/audit">
                Open audit page
              </a>
            </div>
          </section>

          <section className="card">
            <h3>Raw API response</h3>
            <pre data-testid="consent-result-json">{prettyJson(resultData)}</pre>
          </section>
        </>
      ) : null}
    </>
  );
}
