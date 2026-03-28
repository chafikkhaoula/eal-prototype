"use client";

import { useMemo, useState } from "react";
import { apiPost } from "../../lib/api";

type ConsentResult = Record<string, unknown>;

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
  "research",
  "billing"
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

export default function ConsentPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("demo-pat-cons-001");
  const [allowedOrgs, setAllowedOrgs] = useState<string[]>(["org-A", "org-B"]);
  const [resourceTypes, setResourceTypes] = useState<string[]>(["Observation", "DocumentReference"]);
  const [purpose, setPurpose] = useState("treatment");
  const [enabled, setEnabled] = useState("true");
  const [customOrg, setCustomOrg] = useState("");

  const [resultData, setResultData] = useState<ConsentResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const policyVersion = useMemo(() => {
    if (!resultData || typeof resultData !== "object") {
      return "";
    }

    const policy = resultData.policy as Record<string, unknown> | undefined;
    if (!policy) {
      return "";
    }

    const value = policy.version;
    return value === undefined ? "" : String(value);
  }, [resultData]);

  const updatedAt = useMemo(() => {
    if (!resultData || typeof resultData !== "object") {
      return "";
    }

    const policy = resultData.policy as Record<string, unknown> | undefined;
    if (!policy) {
      return "";
    }

    const value = policy.updatedAt;
    return typeof value === "string" ? value : "";
  }, [resultData]);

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
        enabled: enabled === "true"
      };

      const data = await apiPost("/consent", payload);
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
              Define which organizations can access which resource types, for what purpose, and whether the policy is active.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <form className="grid" onSubmit={handleSubmit}>
          <label>
            Patient pseudonym
            <input
              value={patientPseudoId}
              onChange={(event) => setPatientPseudoId(event.target.value)}
              required
            />
          </label>

          <div className="sectionHeader">
            <div>
              <h3>Allowed organizations</h3>
              <p className="muted">Select one or more organizations allowed by this consent policy.</p>
            </div>
          </div>

          <div className="presetRow">
            {orgOptions.map((org) => {
              const active = allowedOrgs.includes(org);
              return (
                <button
                  key={org}
                  type="button"
                  className={active ? "tabButton activeTab" : "chipButton"}
                  onClick={() => toggleItem(allowedOrgs, org, setAllowedOrgs)}
                  disabled={busy}
                >
                  {org}
                </button>
              );
            })}
          </div>

          <div className="grid two">
            <label>
              Add custom organization
              <input
                value={customOrg}
                onChange={(event) => setCustomOrg(event.target.value)}
                placeholder="Example: org-Hospital-X"
              />
            </label>

            <div className="row" style={{ alignItems: "end" }}>
              <button
                type="button"
                className="chipButton"
                onClick={addCustomOrg}
                disabled={busy}
              >
                Add organization
              </button>
            </div>
          </div>

          <div className="infoBanner">
            <strong>Selected organizations:</strong>{" "}
            {allowedOrgs.length > 0 ? allowedOrgs.join(", ") : "none"}
          </div>

          <div className="sectionHeader">
            <div>
              <h3>Allowed resource types</h3>
              <p className="muted">Choose the FHIR resource categories this policy allows to be shared.</p>
            </div>
          </div>

          <div className="presetRow">
            {resourceOptions.map((resourceType) => {
              const active = resourceTypes.includes(resourceType);
              return (
                <button
                  key={resourceType}
                  type="button"
                  className={active ? "tabButton activeTab" : "chipButton"}
                  onClick={() => toggleItem(resourceTypes, resourceType, setResourceTypes)}
                  disabled={busy}
                >
                  {resourceType}
                </button>
              );
            })}
          </div>

          <div className="infoBanner">
            <strong>Selected resource types:</strong>{" "}
            {resourceTypes.length > 0 ? resourceTypes.join(", ") : "none"}
          </div>

          <div className="grid two">
            <label>
              Purpose
              <select value={purpose} onChange={(event) => setPurpose(event.target.value)}>
                {purposeOptions.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>

            <label>
              Policy enabled
              <select value={enabled} onChange={(event) => setEnabled(event.target.value)}>
                <option value="true">true</option>
                <option value="false">false</option>
              </select>
            </label>
          </div>

          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Policy preview</h3>
                <p className="muted">This is the policy that will be saved and anchored in the accountability layer.</p>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Organizations count" value={allowedOrgs.length} />
              <SummaryRow label="Resource types count" value={resourceTypes.length} />
              <SummaryRow label="Purpose" value={purpose} />
              <SummaryRow label="Enabled" value={enabled} />
              <SummaryRow label="Selected orgs" value={allowedOrgs.join(", ")} />
              <SummaryRow label="Selected resources" value={resourceTypes.join(", ")} />
            </div>
          </section>

          <div className="row">
            <button type="submit" className="primaryButton" disabled={busy}>
              {busy ? "Saving policy..." : "Save consent policy"}
            </button>
          </div>
        </form>
      </section>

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
                <span className="heroBadge successBadge">Consent saved</span>
                <h3>Result summary</h3>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Policy version" value={policyVersion} />
              <SummaryRow label="Updated at" value={updatedAt} />
              <SummaryRow label="Purpose" value={purpose} />
              <SummaryRow label="Enabled" value={enabled} />
              <SummaryRow label="Organizations" value={allowedOrgs.join(", ")} />
              <SummaryRow label="Resource types" value={resourceTypes.join(", ")} />
            </div>

            <div className="actionRow">
              <a className="actionLink" href="/audit">
                Open audit page
              </a>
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
