"use client";

import { useMemo, useState } from "react";
import { apiPost } from "../../lib/api";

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
    label: "Denied unknown org",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-Z",
    resourceType: "Observation",
    purpose: "treatment"
  },
  {
    label: "Denied wrong purpose",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-A",
    resourceType: "Observation",
    purpose: "research"
  },
  {
    label: "Allowed document access",
    patientPseudoId: "demo-pat-cons-001",
    requestOrg: "org-B",
    resourceType: "DocumentReference",
    purpose: "treatment"
  }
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

export default function AccessPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("demo-pat-cons-001");
  const [requestOrg, setRequestOrg] = useState("org-A");
  const [resourceType, setResourceType] = useState("Observation");
  const [purpose, setPurpose] = useState("treatment");

  const [resultData, setResultData] = useState<AccessResult | null>(null);
  const [error, setError] = useState("");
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
    setBusy(true);
    setError("");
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
            <span className="heroBadge">EAL Access Workspace</span>
            <h2>Simulate a cross-organization access request</h2>
            <p className="muted">
              Test whether a request is granted or denied according to the latest consent policy, then inspect the accountability receipt.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="sectionHeader">
          <div>
            <h3>Scenario presets</h3>
            <p className="muted">
              Use these to quickly simulate common access outcomes.
            </p>
          </div>
        </div>

        <div className="presetRow">
          {scenarios.map((scenario) => (
            <button
              key={scenario.label}
              type="button"
              className="chipButton"
              onClick={() => applyScenario(scenario.label)}
              disabled={busy}
            >
              {scenario.label}
            </button>
          ))}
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

          <div className="grid two">
            <label>
              Requesting organization
              <input
                value={requestOrg}
                onChange={(event) => setRequestOrg(event.target.value)}
                required
              />
            </label>

            <label>
              Resource type
              <select
                value={resourceType}
                onChange={(event) => setResourceType(event.target.value)}
              >
                {resourceOptions.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <label>
            Purpose
            <select
              value={purpose}
              onChange={(event) => setPurpose(event.target.value)}
            >
              {purposeOptions.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>

          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Request preview</h3>
                <p className="muted">
                  This is the access request that will be evaluated against the latest consent policy.
                </p>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={patientPseudoId} />
              <SummaryRow label="Requesting organization" value={requestOrg} />
              <SummaryRow label="Resource type" value={resourceType} />
              <SummaryRow label="Purpose" value={purpose} />
            </div>
          </section>

          <div className="row">
            <button type="submit" className="primaryButton" disabled={busy}>
              {busy ? "Evaluating access..." : "Evaluate access request"}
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
          <section className={decision === "GRANTED" ? "successCard" : "card errorCard"}>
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
