"use client";

import { useMemo, useState } from "react";
import { apiGet } from "../../lib/api";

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
  details?: Record<string, unknown>;
};

type AuditResponse = {
  patientPseudoId: string;
  role: string;
  count: number;
  timeline: TimelineItem[];
};

type ViewCidResponse = {
  cid: string;
  gatewayUrl: string;
  size?: number;
  kind: string;
  previewText?: string;
  fullText?: string;
  summary?: Record<string, unknown>;
  rawJson?: unknown;
};

function SummaryRow({
  label,
  value,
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
      border: "1px solid rgba(79,70,229,0.18)",
    };
  }

  if (kind === "access") {
    return {
      background: "rgba(6,182,212,0.10)",
      color: "#0891b2",
      border: "1px solid rgba(6,182,212,0.18)",
    };
  }

  if (kind === "consent") {
    return {
      background: "rgba(16,185,129,0.10)",
      color: "#047857",
      border: "1px solid rgba(16,185,129,0.18)",
    };
  }

  return {
    background: "#e5e7eb",
    color: "#374151",
    border: "1px solid #d1d5db",
  };
}

function DetailCard({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section
      className="card"
      style={{
        padding: "16px",
        gap: "14px",
        background: "#fafafa",
      }}
    >
      <h4 style={{ margin: 0 }}>{title}</h4>
      {children}
    </section>
  );
}

function renderBusinessDetails(details?: Record<string, unknown>) {
  if (!details) return null;

  const consentData = details["consentData"] as Record<string, unknown> | undefined;
  const accessData = details["accessData"] as Record<string, unknown> | undefined;
  const publishData = details["publishData"] as Record<string, unknown> | undefined;

  return (
    <div style={{ display: "grid", gap: 14 }}>
      {consentData ? (
        <DetailCard title="Consent details">
          <div className="summaryGrid">
            <SummaryRow label="Purpose" value={consentData["purpose"] as string} />
            <SummaryRow label="Policy version" value={consentData["policyVersion"] as string} />
            <SummaryRow
              label="Resource types"
              value={
                Array.isArray(consentData["resourceTypes"])
                  ? (consentData["resourceTypes"] as unknown[]).join(", ")
                  : (consentData["resourceTypes"] as string)
              }
            />
          </div>
        </DetailCard>
      ) : null}

      {accessData ? (
        <DetailCard title="Access details">
          <div className="summaryGrid">
            <SummaryRow label="Decision" value={accessData["decision"] as string} />
            <SummaryRow label="Request org" value={accessData["requestOrg"] as string} />
            <SummaryRow label="Resource type" value={accessData["resourceType"] as string} />
            <SummaryRow label="Purpose" value={accessData["purpose"] as string} />
            <SummaryRow label="Policy version" value={accessData["policyVersion"] as string} />
          </div>
        </DetailCard>
      ) : null}

      {publishData ? (
        <DetailCard title="Publish details">
          <div className="summaryGrid">
            <SummaryRow label="Bundle CID" value={publishData["bundleCID"] as string} />
            <SummaryRow label="File CID" value={publishData["fileCID"] as string} />
            <SummaryRow label="Resource type" value={publishData["resourceType"] as string} />
            <SummaryRow label="Purpose" value={publishData["purpose"] as string} />
          </div>

          {publishData["gatewayUrl"] ? (
            <div className="actionRow">
              <a
                className="actionLink"
                href={String(publishData["gatewayUrl"])}
                target="_blank"
                rel="noreferrer"
              >
                Open gateway
              </a>
            </div>
          ) : null}
        </DetailCard>
      ) : null}
    </div>
  );
}

function renderVisualization(viewResult: ViewCidResponse | null) {
  if (!viewResult) return null;

  const summary = viewResult.summary as Record<string, unknown> | undefined;
  const counts = summary?.counts as Record<string, number> | undefined;
  const resources = summary?.resources as Record<string, unknown>[] | undefined;
  const resourceTypes = summary?.resourceTypes as string[] | undefined;

  return (
    <DetailCard title="Data visualization">
      <div className="summaryGrid">
        <SummaryRow label="CID" value={viewResult.cid} />
        <SummaryRow label="Kind" value={viewResult.kind} />
        <SummaryRow label="Size" value={viewResult.size} />
      </div>

      {summary?.resourceCount ? (
        <>
          <div className="summaryGrid">
            <SummaryRow label="Resource count" value={summary.resourceCount as number} />
            <SummaryRow
              label="Resource types"
              value={resourceTypes ? resourceTypes.join(", ") : "-"}
            />
          </div>

          {counts ? (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
              {Object.entries(counts).map(([key, value]) => (
                <span
                  key={key}
                  className="badge"
                  style={{
                    background: "#eef2ff",
                    color: "#4338ca",
                    border: "1px solid #c7d2fe",
                  }}
                >
                  {key}: {value}
                </span>
              ))}
            </div>
          ) : null}

          {resources && resources.length > 0 ? (
            <div style={{ display: "grid", gap: 12 }}>
              {resources.map((resource, index) => (
                <div
                  key={index}
                  style={{
                    border: "1px solid #e5e7eb",
                    borderRadius: 14,
                    padding: 14,
                    background: "#fff",
                  }}
                >
                  <h5 style={{ margin: "0 0 10px 0" }}>
                    {String(resource.resourceType ?? "Resource")}
                  </h5>

                  <div className="summaryGrid">
                    {Object.entries(resource)
                      .filter(([key]) => key !== "resourceType")
                      .map(([key, value]) => (
                        <SummaryRow
                          key={key}
                          label={key}
                          value={value === null || value === undefined ? "-" : String(value)}
                        />
                      ))}
                  </div>
                </div>
              ))}
            </div>
          ) : null}
        </>
      ) : null}

      {!summary?.resourceCount && viewResult.kind === "text" && viewResult.fullText ? (
        <div
          style={{
            border: "1px solid #e5e7eb",
            borderRadius: 14,
            padding: 14,
            background: "#fff",
            whiteSpace: "pre-wrap",
            lineHeight: 1.6,
          }}
        >
          {viewResult.fullText}
        </div>
      ) : null}

      {!summary?.resourceCount && viewResult.kind === "json" && summary ? (
        <div className="summaryGrid">
          {Object.entries(summary).map(([key, value]) => (
            <SummaryRow
              key={key}
              label={key}
              value={Array.isArray(value) ? value.join(", ") : String(value)}
            />
          ))}
        </div>
      ) : null}

      {viewResult.kind === "binary" ? (
        <div className="infoBanner">
          This CID points to binary content. Open it through the gateway if authorized.
        </div>
      ) : null}

      {viewResult.gatewayUrl ? (
        <div className="actionRow">
          <a
            className="actionLink"
            href={viewResult.gatewayUrl}
            target="_blank"
            rel="noreferrer"
          >
            Open content
          </a>
        </div>
      ) : null}
    </DetailCard>
  );
}

export default function AuditPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("bench-audit-001");
  const [kindFilter, setKindFilter] = useState("all");
  const [eventFilter, setEventFilter] = useState("all");

  const [data, setData] = useState<AuditResponse | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const [selectedItem, setSelectedItem] = useState<TimelineItem | null>(null);
  const [verifyResult, setVerifyResult] = useState<Record<string, unknown> | null>(null);
  const [viewResult, setViewResult] = useState<ViewCidResponse | null>(null);
  const [cidBusy, setCidBusy] = useState(false);
  const [cidError, setCidError] = useState("");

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
    setVerifyResult(null);
    setViewResult(null);
    setSelectedItem(null);
    setCidError("");

    try {
      const response = await apiGet(`/audit/${encodeURIComponent(patientPseudoId)}`);
      const auditData = response as AuditResponse;
      setData(auditData);
      setSelectedItem(auditData.timeline[0] ?? null);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyCid(cid: string) {
    setCidBusy(true);
    setCidError("");
    setVerifyResult(null);

    try {
      const result = await apiGet(`/verify-cid/${encodeURIComponent(cid)}`);
      setVerifyResult(result as Record<string, unknown>);
    } catch (err) {
      setCidError(err instanceof Error ? err.message : "CID verification failed");
    } finally {
      setCidBusy(false);
    }
  }

  async function handleViewCid(cid: string) {
    setCidBusy(true);
    setCidError("");
    setViewResult(null);

    try {
      const result = await apiGet(`/view-cid/${encodeURIComponent(cid)}`);
      setViewResult(result as ViewCidResponse);
    } catch (err) {
      setCidError(err instanceof Error ? err.message : "CID viewing failed");
    } finally {
      setCidBusy(false);
    }
  }

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Audit Workspace</span>
            <h2>Inspect the accountability timeline</h2>
            <p className="muted">
              Review workflow evidence, analyze decisions, and visualize published data in a clean audit view.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="sectionHeader">
          <div>
            <h3>Load patient audit</h3>
            <p className="muted">
              Enter a patient pseudonym and inspect the full accountability timeline.
            </p>
          </div>
        </div>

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

            <div className="row" style={{ alignItems: "end" }}>
              <button type="submit" className="primaryButton" disabled={busy}>
                {busy ? "Loading audit..." : "Load audit timeline"}
              </button>
            </div>
          </div>
        </form>
      </section>

      {error ? (
        <section className="card errorCard">
          <div className="error">{error}</div>
        </section>
      ) : null}

      {data ? (
        <section
          style={{
            display: "grid",
            gridTemplateColumns: "0.95fr 1.15fr",
            gap: 20,
            alignItems: "start",
          }}
        >
          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Timeline</h3>
                <p className="muted">
                  Events are displayed in chronological order from the audit history.
                </p>
              </div>
            </div>

            {filteredTimeline.length === 0 ? (
              <div className="infoBanner">No timeline items match the selected filters.</div>
            ) : (
              <div className="timeline">
                {filteredTimeline.map((item) => (
                  <article
                    className={`timelineItem selectable ${selectedItem?.id === item.id ? "selected" : ""}`}
                    key={item.id}
                    onClick={() => {
                      setSelectedItem(item);
                      setVerifyResult(null);
                      setViewResult(null);
                      setCidError("");
                    }}
                    style={{
                      cursor: "pointer",
                      border:
                        selectedItem?.id === item.id
                          ? "1px solid #4f46e5"
                          : undefined,
                      boxShadow:
                        selectedItem?.id === item.id
                          ? "0 0 0 3px rgba(79,70,229,0.08)"
                          : undefined,
                    }}
                  >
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
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Selected event</h3>
                <p className="muted">
                  Inspect the selected event in a clean card-based layout.
                </p>
              </div>
            </div>

            {selectedItem ? (
              <>
                <div className="summaryGrid">
                  <SummaryRow label="Patient pseudonym" value={data.patientPseudoId} />
                  <SummaryRow label="Role" value={data.role} />
                  <SummaryRow label="Event type" value={selectedItem.eventType} />
                  <SummaryRow label="Timestamp" value={selectedItem.timestamp} />
                  <SummaryRow label="Kind" value={selectedItem.kind} />
                  <SummaryRow label="Decision" value={selectedItem.decision} />
                  <SummaryRow label="Request org" value={selectedItem.requestOrg} />
                  <SummaryRow label="Resource type" value={selectedItem.resourceType} />
                  <SummaryRow label="Purpose" value={selectedItem.purpose} />
                  <SummaryRow label="Policy version" value={selectedItem.policyVersion} />
                  <SummaryRow label="Profile version" value={selectedItem.profileVersion} />
                  <SummaryRow label="Validation passed" value={String(selectedItem.validationPassed)} />
                  <SummaryRow label="CID" value={selectedItem.cid} />
                </div>

                {renderBusinessDetails(selectedItem.details)}

                {selectedItem.cid && selectedItem.cid !== "[REDACTED]" ? (
                  <div className="actionRow">
                    <button
                      type="button"
                      className="primaryButton"
                      onClick={() => handleVerifyCid(selectedItem.cid)}
                      disabled={cidBusy}
                    >
                      {cidBusy ? "Checking..." : "Verify CID"}
                    </button>

                    <button
                      type="button"
                      className="secondaryButton"
                      onClick={() => handleViewCid(selectedItem.cid)}
                      disabled={cidBusy}
                    >
                      {cidBusy ? "Loading..." : "View data"}
                    </button>

                    {selectedItem.gatewayUrl ? (
                      <a
                        className="actionLink"
                        href={selectedItem.gatewayUrl}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open via IPFS gateway
                      </a>
                    ) : null}
                  </div>
                ) : (
                  <div className="infoBanner">No CID attached to this event.</div>
                )}

                {cidError ? (
                  <section className="card errorCard">
                    <div className="error">{cidError}</div>
                  </section>
                ) : null}

                {verifyResult ? (
                  <DetailCard title="CID verification">
                    <div className="summaryGrid">
                      {Object.entries(verifyResult).map(([key, value]) => (
                        <SummaryRow key={key} label={key} value={String(value)} />
                      ))}
                    </div>
                  </DetailCard>
                ) : null}

                {renderVisualization(viewResult)}
              </>
            ) : (
              <div className="infoBanner">Select an event from the timeline.</div>
            )}
          </section>
        </section>
      ) : null}
    </>
  );
}
