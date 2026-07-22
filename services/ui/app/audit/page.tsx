"use client";

import { useMemo, useState } from "react";
import { apiGet } from "../../lib/api";

type LinksBlock = {
  correlationId: string;
  relatedEventIds: string[];
  samePolicyEventIds: string[];
  sameCidEventIds: string[];
};

type TraceabilityBlock = {
  receiptId: string;
  correlationId: string;
  sourceWorkflow: string;
  evidenceType: string;
  actorOrg: string;
  policyVersion: string;
  txTimestamp: string;
  bundleCID?: string;
  fileCID?: string;
  cidPresent: boolean;
  gatewayAvailable: boolean;
  gatewayUrl?: string | null;
  validationPassed: boolean;
  decision?: string;
  purpose?: string;
  resourceType?: string;
  status?: string;
};

type TimelineItem = {
  id: string;
  orderIndex: number;
  timestamp: string;
  kind: string;
  eventType: string;
  summary: string;
  decision: string;
  resourceType: string;
  purpose: string;
  actorOrg: string;
  cid: string;
  gatewayUrl: string | null;
  policyVersion: string;
  profileVersion: string;
  validationPassed: boolean;
  sourceWorkflow: string;
  status: string;
  validFrom?: string | null;
  validUntil?: string | null;
  details?: Record<string, unknown>;
  traceability?: TraceabilityBlock;
  rawReceipt?: Record<string, unknown>;
  links?: LinksBlock;
};

type ChainSummary = {
  eventCount: number;
  workflowCounts: Record<string, number>;
  statusCounts: Record<string, number>;
  eventTypeCounts: Record<string, number>;
  correlationCount: number;
};

type AuditResponse = {
  patientPseudoId: string;
  role: string;
  count: number;
  chainSummary?: ChainSummary;
  timeline: TimelineItem[];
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
  if (kind === "publish") return { background: "#eef2ff", color: "#4338ca", border: "1px solid #c7d2fe" };
  if (kind === "consent") return { background: "#ecfdf5", color: "#047857", border: "1px solid #a7f3d0" };
  if (kind === "access") return { background: "#ecfeff", color: "#0f766e", border: "1px solid #a5f3fc" };
  if (kind === "granted") return { background: "#ecfdf5", color: "#047857", border: "1px solid #a7f3d0" };
  if (kind === "denied") return { background: "#fef2f2", color: "#b91c1c", border: "1px solid #fecaca" };
  return { background: "#f3f4f6", color: "#374151", border: "1px solid #d1d5db" };
}

function DetailCard({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="card" style={{ padding: 16, gap: 14, background: "#fafafa" }}>
      <h4 style={{ margin: 0 }}>{title}</h4>
      {children}
    </section>
  );
}

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export default function AuditPage() {
  const [patientPseudoId, setPatientPseudoId] = useState("bench-audit-001");
  const [kindFilter, setKindFilter] = useState("all");
  const [decisionFilter, setDecisionFilter] = useState("all");

  const [data, setData] = useState<AuditResponse | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [selectedItem, setSelectedItem] = useState<TimelineItem | null>(null);

  const filteredTimeline = useMemo(() => {
    if (!data) return [];

    return data.timeline.filter((item) => {
      const kindOk = kindFilter === "all" || item.kind === kindFilter;
      const decisionOk = decisionFilter === "all" || item.decision === decisionFilter;
      return kindOk && decisionOk;
    });
  }, [data, kindFilter, decisionFilter]);

  const decisionOptions = useMemo(() => {
    if (!data) return [];
    return Array.from(new Set(data.timeline.map((item) => item.decision).filter(Boolean))).sort();
  }, [data]);

  async function handleLoad(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setSelectedItem(null);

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

  function exportJson() {
    if (!data) return;
    downloadFile(
      `audit_${data.patientPseudoId}.json`,
      JSON.stringify(data, null, 2),
      "application/json"
    );
  }

  function exportHtmlReport() {
    if (!data) return;

    const rows = filteredTimeline
      .map(
        (item) => `
<tr>
  <td>${escapeHtml(item.timestamp)}</td>
  <td>${escapeHtml(item.eventType)}</td>
  <td>${escapeHtml(item.sourceWorkflow)}</td>
  <td>${escapeHtml(item.actorOrg)}</td>
  <td>${escapeHtml(item.decision || "-")}</td>
  <td>${escapeHtml(item.policyVersion || "-")}</td>
  <td>${escapeHtml(item.traceability?.correlationId || "-")}</td>
</tr>`
      )
      .join("");

    const html = `
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Audit Traceability Report</title>
  <style>
    body { font-family: Arial, sans-serif; padding: 24px; color: #111827; }
    h1,h2 { margin-bottom: 8px; }
    .card { border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(180px, 1fr)); gap: 12px; }
    .metric { border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px; background: #f8fafc; }
    .label { font-size: 12px; color: #64748b; margin-bottom: 4px; }
    .value { font-size: 18px; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border: 1px solid #e5e7eb; padding: 8px; text-align: left; }
    th { background: #f8fafc; }
  </style>
</head>
<body>
  <h1>EAL Audit Traceability Report</h1>
  <p>Patient pseudonym: <strong>${escapeHtml(data.patientPseudoId)}</strong></p>

  <div class="card">
    <h2>Chain summary</h2>
    <div class="grid">
      <div class="metric"><div class="label">Event count</div><div class="value">${data.chainSummary?.eventCount ?? 0}</div></div>
      <div class="metric"><div class="label">Correlation groups</div><div class="value">${data.chainSummary?.correlationCount ?? 0}</div></div>
      <div class="metric"><div class="label">Role</div><div class="value">${escapeHtml(data.role)}</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Timeline</h2>
    <table>
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Event type</th>
          <th>Source workflow</th>
          <th>Actor org</th>
          <th>Decision</th>
          <th>Policy version</th>
          <th>Correlation ID</th>
        </tr>
      </thead>
      <tbody>
        ${rows || '<tr><td colspan="7">No events</td></tr>'}
      </tbody>
    </table>
  </div>
</body>
</html>`.trim();

    downloadFile(
      `audit_traceability_report_${data.patientPseudoId}.html`,
      html,
      "text/html;charset=utf-8"
    );
  }

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Audit Workspace</span>
            <h2>Traceable audit timeline</h2>
            <p className="muted">
              Navigate events, inspect traceability links, and export a structured audit report.
            </p>
          </div>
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
              Kind
              <select value={kindFilter} onChange={(event) => setKindFilter(event.target.value)}>
                <option value="all">all</option>
                <option value="publish">publish</option>
                <option value="access">access</option>
                <option value="consent">consent</option>
              </select>
            </label>
          </div>

          <div className="grid two">
            <label>
              Decision
              <select value={decisionFilter} onChange={(event) => setDecisionFilter(event.target.value)}>
                <option value="all">all</option>
                {decisionOptions.map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
            </label>

            <div className="actionRow" style={{ alignItems: "end" }}>
              <button type="submit" className="primaryButton" disabled={busy}>
                {busy ? "Loading..." : "Load audit"}
              </button>

              <button type="button" className="secondaryButton" onClick={exportJson} disabled={!data}>
                Export JSON
              </button>

              <button type="button" className="secondaryButton" onClick={exportHtmlReport} disabled={!data}>
                Export HTML report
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

      {data?.chainSummary ? (
        <section className="card">
          <h3>Chain summary</h3>
          <div className="summaryGrid">
            <SummaryRow label="Event count" value={data.chainSummary.eventCount} />
            <SummaryRow label="Correlation groups" value={data.chainSummary.correlationCount} />
            <SummaryRow label="Role" value={data.role} />
            <SummaryRow label="Workflow counts" value={JSON.stringify(data.chainSummary.workflowCounts)} />
            <SummaryRow label="Status counts" value={JSON.stringify(data.chainSummary.statusCounts)} />
            <SummaryRow label="Event type counts" value={JSON.stringify(data.chainSummary.eventTypeCounts)} />
          </div>
        </section>
      ) : null}

      {data ? (
        <section style={{ display: "grid", gridTemplateColumns: "0.95fr 1.15fr", gap: 20, alignItems: "start" }}>
          <section className="card">
            <div className="sectionHeader">
              <div>
                <h3>Timeline</h3>
                <p className="muted">Events reconstructed from the accountability ledger.</p>
              </div>
            </div>

            {filteredTimeline.length === 0 ? (
              <div className="infoBanner">No events match the selected filters.</div>
            ) : (
              <div className="timeline">
                {filteredTimeline.map((item) => (
                  <article
                    key={item.id}
                    className={`timelineItem selectable ${selectedItem?.id === item.id ? "selected" : ""}`}
                    onClick={() => setSelectedItem(item)}
                    style={{
                      cursor: "pointer",
                      border: selectedItem?.id === item.id ? "1px solid #4f46e5" : undefined,
                      boxShadow: selectedItem?.id === item.id ? "0 0 0 3px rgba(79,70,229,0.08)" : undefined,
                    }}
                  >
                    <div className="row">
                      <span className="badge" style={badgeStyle(item.kind)}>{item.kind}</span>
                      <span className="badge" style={badgeStyle(item.status)}>{item.status}</span>
                      <span className="badge" style={badgeStyle("other")}>{item.sourceWorkflow}</span>
                      {item.policyVersion ? (
                        <span className="badge" style={badgeStyle("other")}>policy v{item.policyVersion}</span>
                      ) : null}
                    </div>

                    <h4>{item.summary}</h4>
                    <p className="muted">{item.timestamp}</p>

                    <div className="summaryGrid">
                      <SummaryRow label="Actor org" value={item.actorOrg} />
                      <SummaryRow label="Decision" value={item.decision} />
                      <SummaryRow label="Purpose" value={item.purpose} />
                      <SummaryRow label="Correlation ID" value={item.traceability?.correlationId} />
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
                <p className="muted">Inspect the selected event and its traceability chain.</p>
              </div>
            </div>

            {selectedItem ? (
              <>
                <DetailCard title="Event details">
                  <div className="summaryGrid">
                    <SummaryRow label="Patient pseudonym" value={data.patientPseudoId} />
                    <SummaryRow label="Event type" value={selectedItem.eventType} />
                    <SummaryRow label="Timestamp" value={selectedItem.timestamp} />
                    <SummaryRow label="Source workflow" value={selectedItem.sourceWorkflow} />
                    <SummaryRow label="Decision" value={selectedItem.decision} />
                    <SummaryRow label="Purpose" value={selectedItem.purpose} />
                    <SummaryRow label="Actor org" value={selectedItem.actorOrg} />
                    <SummaryRow label="Policy version" value={selectedItem.policyVersion} />
                    <SummaryRow label="Valid from" value={selectedItem.validFrom} />
                    <SummaryRow label="Valid until" value={selectedItem.validUntil} />
                    <SummaryRow label="Validation passed" value={String(selectedItem.validationPassed)} />
                    <SummaryRow label="CID" value={selectedItem.cid} />
                  </div>
                </DetailCard>

                {selectedItem.traceability ? (
                  <DetailCard title="Traceability chain">
                    <div className="summaryGrid">
                      <SummaryRow label="Receipt ID" value={selectedItem.traceability.receiptId} />
                      <SummaryRow label="Correlation ID" value={selectedItem.traceability.correlationId} />
                      <SummaryRow label="Evidence type" value={selectedItem.traceability.evidenceType} />
                      <SummaryRow label="Ledger timestamp" value={selectedItem.traceability.txTimestamp} />
                      <SummaryRow label="CID present" value={String(selectedItem.traceability.cidPresent)} />
                      <SummaryRow label="Gateway available" value={String(selectedItem.traceability.gatewayAvailable)} />
                    </div>
                  </DetailCard>
                ) : null}

                {selectedItem.links ? (
                  <DetailCard title="Related events">
                    <div className="summaryGrid">
                      <SummaryRow label="Related events" value={selectedItem.links.relatedEventIds.join(", ")} />
                      <SummaryRow label="Same policy events" value={selectedItem.links.samePolicyEventIds.join(", ")} />
                      <SummaryRow label="Same CID events" value={selectedItem.links.sameCidEventIds.join(", ")} />
                    </div>
                  </DetailCard>
                ) : null}

                {selectedItem.gatewayUrl ? (
                  <div className="actionRow">
                    <a className="actionLink" href={selectedItem.gatewayUrl} target="_blank" rel="noreferrer">
                      Open via IPFS gateway
                    </a>
                  </div>
                ) : null}

                <DetailCard title="Raw receipt">
                  <pre>{JSON.stringify(selectedItem.rawReceipt, null, 2)}</pre>
                </DetailCard>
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
