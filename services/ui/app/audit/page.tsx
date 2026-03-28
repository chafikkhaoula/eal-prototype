"use client";

import { useMemo, useState } from "react";
import { API_BASE, apiGet } from "../../lib/api";

type TimelineItem = {
  id: string;
  timestamp: string;
  kind: string;
  eventType: string;
  summary: string;
  decision: string;
  resourceType: string;
  purpose: string;
  requestOrg: string;
  cidType: string | null;
  cid: string;
  gatewayUrl: string | null;
  policyVersion: string;
  profileVersion: string;
  validationPassed: boolean;
};

type AuditResponse = {
  patientPseudoId: string;
  role: string;
  count: number;
  timeline: TimelineItem[];
};

const patientPresets = [
  "demo-pat-cons-001",
  "demo-pat-pub-001",
  "demo-pat-pub-002",
  "demo-pat-async-001",
  "demo-pat-ig-001"
];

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

function badgeStyle(kind: string) {
  if (kind === "publish") {
    return {
      background: "rgba(79,70,229,0.10)",
      color: "#4f46e5",
      border: "1px solid rgba(79,70,229,0.18)"
    };
  }

  if (kind === "access") {
    return {
      background: "rgba(6,182,212,0.10)",
      color: "#0891b2",
      border: "1px solid rgba(6,182,212,0.18)"
    };
  }

  if (kind === "consent") {
    return {
      background: "rgba(16,185,129,0.10)",
      color: "#047857",
      border: "1px solid rgba(16,185,129,0.18)"
    };
  }

  return {
    background: "#e5e7eb",
    color: "#374151",
    border: "1px solid #d1d5db"
  };
}

export default function AuditPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("demo-pat-cons-001");
  const [role, setRole] = useState("auditor");
  const [kindFilter, setKindFilter] = useState("all");
  const [eventFilter, setEventFilter] = useState("all");

  const [data, setData] = useState<AuditResponse | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const filteredTimeline = useMemo(() => {
    if (!data) {
      return [];
    }

    return data.timeline.filter((item) => {
      const kindOk = kindFilter === "all" || item.kind === kindFilter;
      const eventOk = eventFilter === "all" || item.eventType === eventFilter;
      return kindOk && eventOk;
    });
  }, [data, kindFilter, eventFilter]);

  const stats = useMemo(() => {
    const items = filteredTimeline;

    return {
      total: items.length,
      consent: items.filter((item) => item.kind === "consent").length,
      accessGranted: items.filter((item) => item.eventType === "ACCESS_GRANTED").length,
      accessDenied: items.filter((item) => item.eventType === "ACCESS_DENIED").length,
      publish: items.filter((item) => item.kind === "publish").length
    };
  }, [filteredTimeline]);

  const eventOptions = useMemo(() => {
    if (!data) {
      return [];
    }

    return Array.from(new Set(data.timeline.map((item) => item.eventType))).sort();
  }, [data]);

  async function handleLoad(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");

    try {
      const response = await apiGet(
        `/audit/${encodeURIComponent(patientPseudoId)}?role=${encodeURIComponent(role)}`
      );
      setData(response as AuditResponse);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  function applyPreset(value: string) {
    setPatientPseudoId(value);
  }

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Audit Workspace</span>
            <h2>Inspect the accountability timeline</h2>
            <p className="muted">
              Review consent updates, access decisions, and content anchors for a patient pseudonym in user or auditor view.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="sectionHeader">
          <div>
            <h3>Patient presets</h3>
            <p className="muted">
              Quickly load audit timelines from the demo data you already created.
            </p>
          </div>
        </div>

        <div className="presetRow">
          {patientPresets.map((preset) => (
            <button
              key={preset}
              type="button"
              className="chipButton"
              onClick={() => applyPreset(preset)}
              disabled={busy}
            >
              {preset}
            </button>
          ))}
        </div>
      </section>

      <section className="card">
        <form className="grid" onSubmit={handleLoad}>
          <div className="grid two">
            <label>
              Patient pseudonym
              <input
                value={patientPseudoId}
                onChange={(event) => setPatientPseudoId(event.target.value)}
                required
              />
            </label>

            <label>
              Role
              <select value={role} onChange={(event) => setRole(event.target.value)}>
                <option value="user">user</option>
                <option value="auditor">auditor</option>
              </select>
            </label>
          </div>

          <div className="row">
            <button type="submit" className="primaryButton" disabled={busy}>
              {busy ? "Loading audit..." : "Load audit timeline"}
            </button>
          </div>
        </form>
      </section>

      {error ? (
        <section className="card errorCard">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {data ? (
        <>
          <section className="successCard">
            <div className="successHeader">
              <div>
                <span className="heroBadge successBadge">Audit loaded</span>
                <h3>Timeline summary</h3>
              </div>
            </div>

            <div className="summaryGrid">
              <SummaryRow label="Patient pseudonym" value={data.patientPseudoId} />
              <SummaryRow label="Role" value={data.role} />
              <SummaryRow label="Total events" value={data.count} />
              <SummaryRow label="Visible after filters" value={stats.total} />
              <SummaryRow label="Consent updates" value={stats.consent} />
              <SummaryRow label="Access granted" value={stats.accessGranted} />
              <SummaryRow label="Access denied" value={stats.accessDenied} />
              <SummaryRow label="Publish anchors" value={stats.publish} />
            </div>
          </section>

          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Filters</h3>
                <p className="muted">
                  Narrow the timeline to the event categories you want to inspect.
                </p>
              </div>
            </div>

            <div className="grid two">
              <label>
                Kind
                <select value={kindFilter} onChange={(event) => setKindFilter(event.target.value)}>
                  <option value="all">all</option>
                  <option value="consent">consent</option>
                  <option value="access">access</option>
                  <option value="publish">publish</option>
                </select>
              </label>

              <label>
                Event type
                <select value={eventFilter} onChange={(event) => setEventFilter(event.target.value)}>
                  <option value="all">all</option>
                  {eventOptions.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </section>

          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Timeline</h3>
                <p className="muted">
                  Events are shown in chronological order using the normalized audit timeline from the API.
                </p>
              </div>
            </div>

            {filteredTimeline.length === 0 ? (
              <div className="infoBanner">
                No timeline items match the selected filters.
              </div>
            ) : (
              <div className="timeline">
                {filteredTimeline.map((item) => {
                  const verifyUrl =
                    item.cid && item.cid !== "[REDACTED]"
                      ? `${API_BASE}/verify-cid/${encodeURIComponent(item.cid)}`
                      : null;

                  return (
                    <article className="timelineItem" key={item.id}>
                      <div className="row">
                        <span className="badge" style={badgeStyle(item.kind)}>
                          {item.kind}
                        </span>

                        <span className="badge" style={badgeStyle(item.kind)}>
                          {item.eventType}
                        </span>

                        {item.cidType ? (
                          <span className="badge" style={badgeStyle("publish")}>
                            {item.cidType}
                          </span>
                        ) : null}
                      </div>

                      <h4>{item.summary}</h4>
                      <p className="muted">{item.timestamp}</p>

                      <div className="summaryGrid">
                        <SummaryRow label="Decision" value={item.decision} />
                        <SummaryRow label="Resource type" value={item.resourceType} />
                        <SummaryRow label="Purpose" value={item.purpose} />
                        <SummaryRow label="Request org" value={item.requestOrg} />
                        <SummaryRow label="Policy version" value={item.policyVersion} />
                        <SummaryRow label="Profile version" value={item.profileVersion} />
                        <SummaryRow label="Validation passed" value={String(item.validationPassed)} />
                        <SummaryRow label="CID" value={item.cid} />
                      </div>

                      <div className="actionRow">
                        {verifyUrl ? (
                          <a className="actionLink" href={verifyUrl} target="_blank" rel="noreferrer">
                            Verify CID
                          </a>
                        ) : null}

                        {item.gatewayUrl ? (
                          <a className="actionLink" href={item.gatewayUrl} target="_blank" rel="noreferrer">
                            Open via IPFS gateway
                          </a>
                        ) : null}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          <section className="card">
            <h3>Raw audit data</h3>
            <pre>{JSON.stringify(data, null, 2)}</pre>
          </section>
        </>
      ) : null}
    </>
  );
}
