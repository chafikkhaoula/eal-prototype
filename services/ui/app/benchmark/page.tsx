'use client';

import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { apiPost } from '../../lib/api';

type Workflow = 'publish' | 'consent' | 'access' | 'audit';
type PublishScenario = 'sync' | 'async';
type ConsentScenario = 'update_same_patient' | 'create_many_patients';
type AccessScenario = 'granted' | 'denied';
type AuditScenario = 'timeline_only' | 'timeline_plus_verify';
type MetricKey = 'avg_ms' | 'p95_ms' | 'rps' | 'total_wall_seconds';

type PublishResult = {
  workflow: 'publish';
  scenario: PublishScenario;
  iterations: number;
  submitToFhir: boolean;
  success_count: number;
  error_count: number;
  avg_ms: number;
  p95_ms: number;
  rps: number;
  total_wall_seconds: number;
  flush_ms?: number;
};

type ConsentResult = {
  workflow: 'consent';
  scenario: ConsentScenario;
  iterations: number;
  success_count: number;
  error_count: number;
  avg_ms: number;
  p95_ms: number;
  rps: number;
  total_wall_seconds: number;
};

type AccessResult = {
  workflow: 'access';
  scenario: AccessScenario;
  iterations: number;
  granted_count: number;
  denied_count: number;
  success_count: number;
  error_count: number;
  avg_ms: number;
  p95_ms: number;
  rps: number;
  total_wall_seconds: number;
};

type AuditResult = {
  workflow: 'audit';
  scenario: AuditScenario;
  iterations: number;
  success_count: number;
  error_count: number;
  avg_ms: number;
  p95_ms: number;
  rps: number;
  total_wall_seconds: number;
  timeline_reconstruction_ms?: number;
  cid_verification_ms?: number;
};

type BenchmarkResult = PublishResult | ConsentResult | AccessResult | AuditResult;

type HistoryEntry = {
  id: string;
  createdAt: string;
  label: string;
  data: BenchmarkResult;
};

const metricOptions: { key: MetricKey; label: string; unit: string }[] = [
  { key: 'avg_ms', label: 'Average latency', unit: 'ms' },
  { key: 'p95_ms', label: 'P95 latency', unit: 'ms' },
  { key: 'rps', label: 'Throughput', unit: 'req/s' },
  { key: 'total_wall_seconds', label: 'Total wall time', unit: 's' }
];

export default function BenchmarkPage() {
  const [workflow, setWorkflow] = useState<Workflow>('publish');
  const [scenario, setScenario] = useState<string>('sync');
  const [iterations, setIterations] = useState<number>(10);
  const [submitToFhir, setSubmitToFhir] = useState<boolean>(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<BenchmarkResult | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [selectedMetric, setSelectedMetric] = useState<MetricKey>('avg_ms');

  const scenarioOptions = useMemo(() => {
    if (workflow === 'publish') {
      return [
        { value: 'sync', label: 'Sync' },
        { value: 'async', label: 'Async' }
      ];
    }
    if (workflow === 'consent') {
      return [
        { value: 'update_same_patient', label: 'Update same patient' },
        { value: 'create_many_patients', label: 'Create many patients' }
      ];
    }
    if (workflow === 'access') {
      return [
        { value: 'granted', label: 'Granted' },
        { value: 'denied', label: 'Denied' }
      ];
    }
    return [
      { value: 'timeline_only', label: 'Timeline only' },
      { value: 'timeline_plus_verify', label: 'Timeline + verify CID' }
    ];
  }, [workflow]);

  useEffect(() => {
    if (workflow === 'publish') setScenario('sync');
    if (workflow === 'consent') setScenario('update_same_patient');
    if (workflow === 'access') setScenario('granted');
    if (workflow === 'audit') setScenario('timeline_only');
    setResult(null);
    setError('');
  }, [workflow]);

  async function runBenchmark() {
    setBusy(true);
    setError('');
    setResult(null);

    try {
      const payload: Record<string, unknown> = {
        workflow,
        scenario,
        iterations
      };

      if (workflow === 'publish') {
        payload.submitToFhir = submitToFhir;
      }

      const data = await apiPost('/benchmark/run', payload);
      const benchmark = data as BenchmarkResult;
      const entry: HistoryEntry = {
        id: `${Date.now()}`,
        createdAt: new Date().toISOString(),
        label: `${benchmark.workflow} • ${benchmark.scenario}`,
        data: benchmark
      };

      setResult(benchmark);
      setHistory((prev) => [entry, ...prev].slice(0, 12));
    } catch (e: any) {
      setError(e?.message || 'Benchmark failed');
    } finally {
      setBusy(false);
    }
  }

  function downloadFile(filename: string, content: string, mimeType: string) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  function exportCurrentJson() {
    if (!result) return;
    downloadFile(
      `benchmark_${result.workflow}_${result.scenario}.json`,
      JSON.stringify(result, null, 2),
      'application/json'
    );
  }

  function exportHistoryCsv() {
    if (history.length === 0) return;

    const headers = [
      'createdAt',
      'workflow',
      'scenario',
      'iterations',
      'avg_ms',
      'p95_ms',
      'rps',
      'total_wall_seconds',
      'success_count',
      'error_count',
      'flush_ms',
      'granted_count',
      'denied_count',
      'timeline_reconstruction_ms',
      'cid_verification_ms'
    ];

    const rows = history.map((entry) => {
      const row = entry.data as BenchmarkResult;
      return [
        entry.createdAt,
        row.workflow,
        row.scenario,
        row.iterations,
        row.avg_ms,
        row.p95_ms,
        row.rps,
        row.total_wall_seconds,
        row.success_count,
        row.error_count,
        'flush_ms' in row ? row.flush_ms ?? '' : '',
        'granted_count' in row ? row.granted_count ?? '' : '',
        'denied_count' in row ? row.denied_count ?? '' : '',
        'timeline_reconstruction_ms' in row ? row.timeline_reconstruction_ms ?? '' : '',
        'cid_verification_ms' in row ? row.cid_verification_ms ?? '' : ''
      ];
    });

    const csv = [
      headers.join(','),
      ...rows.map((row) =>
        row.map((value) => `"${String(value ?? '').replace(/"/g, '""')}"`).join(',')
      )
    ].join('\n');

    downloadFile('benchmark_history.csv', csv, 'text/csv;charset=utf-8');
  }

  function exportHtmlReport() {
    if (!result) return;

    const historyRows = history
      .map(
        (entry) => `
          <tr>
            <td>${escapeHtml(entry.createdAt)}</td>
            <td>${escapeHtml(entry.data.workflow)}</td>
            <td>${escapeHtml(entry.data.scenario)}</td>
            <td>${entry.data.avg_ms}</td>
            <td>${entry.data.p95_ms}</td>
            <td>${entry.data.rps}</td>
            <td>${entry.data.total_wall_seconds}</td>
          </tr>
        `
      )
      .join('');

    const html = `
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Benchmark Report</title>
  <style>
    body { font-family: Arial, sans-serif; padding: 24px; color: #111827; }
    h1, h2 { margin-bottom: 8px; }
    .card { border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(180px, 1fr)); gap: 12px; }
    .metric { border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px; background: #f8fafc; }
    .label { font-size: 12px; color: #64748b; margin-bottom: 4px; }
    .value { font-size: 18px; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { border: 1px solid #e5e7eb; padding: 8px; text-align: left; }
    th { background: #f8fafc; }
    pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 12px; overflow: auto; }
  </style>
</head>
<body>
  <h1>EAL Benchmark Report</h1>
  <p>Workflow: <strong>${escapeHtml(result.workflow)}</strong> | Scenario: <strong>${escapeHtml(result.scenario)}</strong></p>

  <div class="card">
    <h2>Current result</h2>
    <div class="grid">
      <div class="metric"><div class="label">Average latency</div><div class="value">${result.avg_ms} ms</div></div>
      <div class="metric"><div class="label">P95 latency</div><div class="value">${result.p95_ms} ms</div></div>
      <div class="metric"><div class="label">Throughput</div><div class="value">${result.rps} req/s</div></div>
      <div class="metric"><div class="label">Total wall time</div><div class="value">${result.total_wall_seconds} s</div></div>
      <div class="metric"><div class="label">Success count</div><div class="value">${result.success_count}</div></div>
      <div class="metric"><div class="label">Error count</div><div class="value">${result.error_count}</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Run history</h2>
    <table>
      <thead>
        <tr>
          <th>Created at</th>
          <th>Workflow</th>
          <th>Scenario</th>
          <th>Avg (ms)</th>
          <th>P95 (ms)</th>
          <th>Throughput</th>
          <th>Total wall time (s)</th>
        </tr>
      </thead>
      <tbody>
        ${historyRows || '<tr><td colspan="7">No history yet</td></tr>'}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Raw JSON</h2>
    <pre>${escapeHtml(JSON.stringify(result, null, 2))}</pre>
  </div>
</body>
</html>
    `.trim();

    downloadFile(
      `benchmark_report_${result.workflow}_${result.scenario}.html`,
      html,
      'text/html;charset=utf-8'
    );
  }

  const selectedMetricMeta = metricOptions.find((item) => item.key === selectedMetric)!;

  const chartData = history
    .map((entry) => ({
      id: entry.id,
      label: `${entry.data.workflow}/${entry.data.scenario}`,
      value: Number(entry.data[selectedMetric]),
      createdAt: entry.createdAt
    }))
    .reverse();

  const maxValue = Math.max(...chartData.map((item) => item.value), 1);

  return (
    <main style={styles.page}>
      <div style={styles.headerBlock}>
        <h1 style={styles.h1}>Benchmark</h1>
        <p style={styles.subtext}>
          Compare accountable workflow performance across Publish, Consent, Access, and Audit.
        </p>
      </div>

      <section style={styles.card}>
        <h2 style={styles.h2}>Configuration</h2>

        <div style={styles.grid}>
          <label style={styles.label}>
            <span style={styles.labelText}>Workflow</span>
            <select
              value={workflow}
              onChange={(e) => setWorkflow(e.target.value as Workflow)}
              style={styles.input}
            >
              <option value="publish">Publish</option>
              <option value="consent">Consent</option>
              <option value="access">Access</option>
              <option value="audit">Audit</option>
            </select>
          </label>

          <label style={styles.label}>
            <span style={styles.labelText}>Scenario</span>
            <select
              value={scenario}
              onChange={(e) => setScenario(e.target.value)}
              style={styles.input}
            >
              {scenarioOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <label style={styles.label}>
            <span style={styles.labelText}>Iterations</span>
            <input
              type="number"
              min={1}
              max={5000}
              value={iterations}
              onChange={(e) => setIterations(Number(e.target.value))}
              style={styles.input}
            />
          </label>

          {workflow === 'publish' && (
            <label style={styles.checkboxRow}>
              <input
                type="checkbox"
                checked={submitToFhir}
                onChange={(e) => setSubmitToFhir(e.target.checked)}
              />
              <span>Submit to FHIR</span>
            </label>
          )}
        </div>

        <div style={styles.actionRow}>
          <button onClick={runBenchmark} disabled={busy} style={styles.button}>
            {busy ? 'Running...' : 'Run Benchmark'}
          </button>

          <button onClick={exportCurrentJson} disabled={!result} style={styles.secondaryButton}>
            Export JSON
          </button>

          <button onClick={exportHistoryCsv} disabled={history.length === 0} style={styles.secondaryButton}>
            Export CSV
          </button>

          <button onClick={exportHtmlReport} disabled={!result} style={styles.secondaryButton}>
            Export HTML report
          </button>
        </div>
      </section>

      {error && (
        <section style={styles.errorBox}>
          <strong>Error:</strong> {error}
        </section>
      )}

      {result && (
        <section style={styles.card}>
          <h2 style={styles.h2}>Results</h2>

          <div style={styles.resultsGrid}>
            <Metric label="Workflow" value={result.workflow} />
            <Metric label="Scenario" value={result.scenario} />
            <Metric label="Iterations" value={String(result.iterations)} />
            <Metric label="Average latency" value={`${result.avg_ms} ms`} />
            <Metric label="P95 latency" value={`${result.p95_ms} ms`} />
            <Metric label="Throughput" value={`${result.rps} req/s`} />
            <Metric label="Total wall time" value={`${result.total_wall_seconds} s`} />
            <Metric label="Success count" value={String(result.success_count)} />
            <Metric label="Error count" value={String(result.error_count)} />

            {result.workflow === 'publish' && result.flush_ms !== undefined && (
              <Metric label="Flush time" value={`${result.flush_ms} ms`} />
            )}

            {result.workflow === 'access' && (
              <>
                <Metric label="Granted count" value={String(result.granted_count)} />
                <Metric label="Denied count" value={String(result.denied_count)} />
              </>
            )}

            {result.workflow === 'audit' && result.timeline_reconstruction_ms !== undefined && (
              <Metric label="Timeline reconstruction" value={`${result.timeline_reconstruction_ms} ms`} />
            )}

            {result.workflow === 'audit' && result.cid_verification_ms !== undefined && (
              <Metric label="CID verification" value={`${result.cid_verification_ms} ms`} />
            )}
          </div>

          <details style={styles.details}>
            <summary>Raw JSON</summary>
            <pre style={styles.pre}>{JSON.stringify(result, null, 2)}</pre>
          </details>
        </section>
      )}

      {history.length > 0 && (
        <section style={styles.card}>
          <div style={styles.chartHeader}>
            <div>
              <h2 style={styles.h2}>Benchmark graph</h2>
              <p style={styles.subtext}>
                Compare successive runs by metric.
              </p>
            </div>

            <label style={styles.labelCompact}>
              <span style={styles.labelText}>Metric</span>
              <select
                value={selectedMetric}
                onChange={(e) => setSelectedMetric(e.target.value as MetricKey)}
                style={styles.input}
              >
                {metricOptions.map((option) => (
                  <option key={option.key} value={option.key}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div style={styles.chartBox}>
            <svg width="100%" height={Math.max(240, chartData.length * 52)} viewBox={`0 0 900 ${Math.max(240, chartData.length * 52)}`}>
              {chartData.map((item, index) => {
                const y = 28 + index * 52;
                const barWidth = (item.value / maxValue) * 420;
                return (
                  <g key={item.id}>
                    <text x="10" y={y + 14} fontSize="13" fill="#334155">
                      {item.label}
                    </text>
                    <rect x="260" y={y} width="420" height="22" rx="8" fill="#e2e8f0" />
                    <rect x="260" y={y} width={barWidth} height="22" rx="8" fill="#4f46e5" />
                    <text x="700" y={y + 15} fontSize="13" fill="#0f172a">
                      {formatMetricValue(item.value, selectedMetricMeta.unit)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div style={styles.historyList}>
            {history.map((entry) => (
              <div key={entry.id} style={styles.historyCard}>
                <div style={styles.historyTitle}>{entry.label}</div>
                <div style={styles.historyMeta}>
                  {new Date(entry.createdAt).toLocaleString()}
                </div>
                <div style={styles.historyMetrics}>
                  <span>Avg: {entry.data.avg_ms} ms</span>
                  <span>P95: {entry.data.p95_ms} ms</span>
                  <span>RPS: {entry.data.rps}</span>
                  <span>Total: {entry.data.total_wall_seconds} s</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </main>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div style={styles.metricCard}>
      <div style={styles.metricLabel}>{label}</div>
      <div style={styles.metricValue}>{value}</div>
    </div>
  );
}

function formatMetricValue(value: number, unit: string) {
  return `${Number(value).toFixed(3)} ${unit}`;
}

function escapeHtml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

const styles: Record<string, CSSProperties> = {
  page: { display: 'grid', gap: '16px', padding: '24px', maxWidth: '1200px', margin: '0 auto' },
  headerBlock: { display: 'grid', gap: '6px' },
  h1: { margin: 0, fontSize: '2rem', fontWeight: 800 },
  subtext: { margin: 0, color: '#64748b', lineHeight: 1.5 },
  card: {
    background: '#fff',
    borderRadius: '18px',
    border: '1px solid #e5e7eb',
    padding: '20px',
    boxShadow: '0 12px 32px rgba(15, 23, 42, 0.06)',
    display: 'grid',
    gap: '16px'
  },
  h2: { margin: 0, fontSize: '1.1rem', fontWeight: 700 },
  grid: {
    display: 'grid',
    gap: '14px',
    gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
    alignItems: 'end'
  },
  label: { display: 'grid', gap: '8px' },
  labelCompact: { display: 'grid', gap: '8px', minWidth: '240px' },
  labelText: { fontWeight: 600, color: '#111827' },
  input: {
    borderRadius: '12px',
    border: '1px solid #cbd5e1',
    padding: '10px 12px',
    fontSize: '0.95rem',
    outline: 'none',
    background: '#fff'
  },
  checkboxRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    minHeight: '42px',
    fontWeight: 600,
    color: '#0f172a'
  },
  actionRow: { display: 'flex', flexWrap: 'wrap', gap: '10px' },
  button: {
    border: 'none',
    borderRadius: '999px',
    background: 'linear-gradient(135deg, #2563eb, #4f46e5)',
    color: '#fff',
    padding: '12px 18px',
    fontWeight: 700,
    cursor: 'pointer'
  },
  secondaryButton: {
    border: '1px solid #cbd5e1',
    borderRadius: '999px',
    background: '#fff',
    color: '#0f172a',
    padding: '12px 18px',
    fontWeight: 700,
    cursor: 'pointer'
  },
  errorBox: {
    border: '1px solid rgba(220, 38, 38, 0.25)',
    background: 'rgba(254, 226, 226, 0.7)',
    color: '#991b1b',
    borderRadius: '16px',
    padding: '14px 16px'
  },
  resultsGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px' },
  metricCard: {
    borderRadius: '14px',
    border: '1px solid #e5e7eb',
    padding: '14px',
    background: '#f8fafc',
    display: 'grid',
    gap: '6px'
  },
  metricLabel: { fontSize: '0.85rem', color: '#64748b' },
  metricValue: { fontSize: '1rem', fontWeight: 700, color: '#0f172a' },
  details: { borderTop: '1px solid #e5e7eb', paddingTop: '12px' },
  pre: {
    margin: 0,
    background: '#0f172a',
    color: '#e2e8f0',
    padding: '14px',
    borderRadius: '14px',
    overflowX: 'auto',
    fontSize: '0.85rem'
  },
  chartHeader: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'end',
    gap: '16px',
    flexWrap: 'wrap'
  },
  chartBox: {
    border: '1px solid #e5e7eb',
    borderRadius: '16px',
    background: '#fff',
    padding: '12px',
    overflowX: 'auto'
  },
  historyList: { display: 'grid', gap: '10px' },
  historyCard: {
    border: '1px solid #e5e7eb',
    borderRadius: '14px',
    padding: '12px',
    background: '#f8fafc',
    display: 'grid',
    gap: '6px'
  },
  historyTitle: { fontWeight: 700, color: '#111827' },
  historyMeta: { fontSize: '0.85rem', color: '#64748b' },
  historyMetrics: { display: 'flex', flexWrap: 'wrap', gap: '12px', fontSize: '0.9rem', color: '#334155' }
};
