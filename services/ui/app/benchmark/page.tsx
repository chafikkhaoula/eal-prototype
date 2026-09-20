'use client';

import { useEffect, useMemo, useState } from 'react';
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

const workflowOptions: {
  value: Workflow;
  label: string;
  description: string;
}[] = [
  { value: 'publish', label: 'Publish', description: 'FHIR validation, IPFS, and ledger evidence' },
  { value: 'consent', label: 'Consent', description: 'Versioned patient policy updates' },
  { value: 'access', label: 'Access', description: 'On-chain policy decision and receipt' },
  { value: 'audit', label: 'Audit', description: 'Timeline reconstruction and CID checks' }
];

const iterationPresets = [10, 100, 500, 1000];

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
  const activeWorkflow = workflowOptions.find((item) => item.value === workflow)!;
  const activeScenario = scenarioOptions.find((item) => item.value === scenario)?.label ?? scenario;
  const successRate = result && result.iterations > 0
    ? Math.round((result.success_count / result.iterations) * 100)
    : 0;

  return (
    <div className="benchmarkPage">
      <section className="heroCard benchmarkHero">
        <div className="heroContent">
          <div>
            <span className="heroBadge">EAL Benchmark Workspace</span>
            <h2>Measure accountable workflow performance</h2>
            <p className="muted">
              Run controlled Publish, Consent, Access, and Audit workloads and inspect their latency and throughput.
            </p>
          </div>
          <div className="benchmarkHeroVisual" aria-hidden="true">
            <div className="benchmarkPulseBars">
              <i /><i /><i /><i /><i /><i /><i />
            </div>
            <div>
              <strong>Live experiment view</strong>
              <small>Latency · throughput · reliability</small>
            </div>
          </div>
        </div>
      </section>

      <section className="card benchmarkConfigurator">
        <div className="sectionHeader">
          <div>
            <span className="sectionEyebrow">Experiment setup</span>
            <h3>Configure a benchmark run</h3>
            <p className="muted">Choose the workflow, workload path, and number of measured requests.</p>
          </div>
          <span className="benchmarkReadyBadge">Ready to configure</span>
        </div>

        <div className="benchmarkConfigSection">
          <div className="benchmarkConfigLabel">
            <div><strong>Select a workflow</strong><small>What do you want to measure?</small></div>
          </div>
          <div className="workflowCardGrid">
            {workflowOptions.map((option) => (
              <button
                key={option.value}
                type="button"
                className={workflow === option.value ? 'workflowCard workflowCardActive' : 'workflowCard'}
                onClick={() => setWorkflow(option.value)}
                aria-pressed={workflow === option.value}
              >
                <span className="workflowCardIcon"><WorkflowGlyph workflow={option.value} /></span>
                <span className="workflowCardCopy">
                  <strong>{option.label}</strong>
                  <small>{option.description}</small>
                </span>
                <span className="workflowCardCheck" aria-hidden="true">✓</span>
              </button>
            ))}
          </div>
        </div>

        <div className="benchmarkConfigSection">
          <div className="benchmarkConfigLabel">
            <div><strong>Choose a scenario</strong><small>Pick the execution path to exercise.</small></div>
          </div>
          <div className="scenarioOptionGrid">
            {scenarioOptions.map((option) => (
              <button
                key={option.value}
                type="button"
                className={scenario === option.value ? 'scenarioOption scenarioOptionActive' : 'scenarioOption'}
                onClick={() => setScenario(option.value)}
                aria-pressed={scenario === option.value}
              >
                <span>{scenario === option.value ? '●' : '○'}</span>
                <strong>{option.label}</strong>
              </button>
            ))}
          </div>
        </div>

        <div className="benchmarkConfigSection benchmarkScaleSection">
          <div className="benchmarkConfigLabel">
            <div><strong>Set the workload scale</strong><small>Use a preset or enter 1–5,000 iterations.</small></div>
          </div>
          <div className="benchmarkScaleGrid">
            <label className="benchmarkIterationField">
              Iterations
              <input
                type="number"
                min={1}
                max={5000}
                value={iterations}
                onChange={(e) => setIterations(Number(e.target.value))}
              />
            </label>
            <div className="iterationPresets" aria-label="Iteration presets">
              {iterationPresets.map((value) => (
                <button
                  key={value}
                  type="button"
                  className={iterations === value ? 'iterationPreset iterationPresetActive' : 'iterationPreset'}
                  onClick={() => setIterations(value)}
                  aria-pressed={iterations === value}
                >
                  {value.toLocaleString()}
                </button>
              ))}
            </div>
            {workflow === 'publish' ? (
              <label className="benchmarkToggleCard">
                <span>
                  <strong>Submit to FHIR</strong>
                  <small>Include the downstream FHIR transaction.</small>
                </span>
                <input
                  type="checkbox"
                  checked={submitToFhir}
                  onChange={(e) => setSubmitToFhir(e.target.checked)}
                />
              </label>
            ) : (
              <div className="benchmarkContextCard">
                <strong>{activeWorkflow.label} workflow</strong>
                <small>{activeWorkflow.description}</small>
              </div>
            )}
          </div>
        </div>

        <div className="benchmarkLaunchBar">
          <div className="benchmarkRunSummary">
            <span className="workflowCardIcon"><WorkflowGlyph workflow={workflow} /></span>
            <div>
              <small>Configured experiment</small>
              <strong>{activeWorkflow.label} · {activeScenario} · {iterations.toLocaleString()} requests</strong>
            </div>
          </div>
          <button type="button" onClick={runBenchmark} disabled={busy} className="primaryButton benchmarkRunButton">
            {busy ? <><span className="buttonSpinner" aria-hidden="true" /> Running benchmark…</> : 'Run benchmark'}
          </button>
        </div>
      </section>

      {error && (
        <section className="card errorCard" role="alert">
          <strong>Error:</strong> {error}
        </section>
      )}

      {result && (
        <section className="card benchmarkResultsPanel" aria-live="polite">
          <div className="sectionHeader">
            <div>
              <span className="sectionEyebrow">Latest measured run</span>
              <h3>Benchmark results</h3>
              <p className="muted">{result.workflow} · {result.scenario} · {result.iterations.toLocaleString()} requests</p>
            </div>
            <div className="actionRow">
              <span className="benchmarkCompleteBadge"><i /> Completed</span>
              <button type="button" onClick={exportCurrentJson} className="secondaryButton">Export JSON</button>
              <button type="button" onClick={exportHtmlReport} className="secondaryButton">Export report</button>
            </div>
          </div>

          <div className="benchmarkOutcomeGrid">
            <div
              className="successGauge"
              style={{
                background: `conic-gradient(#1aa37c ${successRate * 3.6}deg, #e5efed 0)`
              }}
            >
              <div><strong>{successRate}%</strong><span>success</span></div>
            </div>
            <div className="benchmarkPrimaryMetrics">
              <Metric label="Average latency" value={`${result.avg_ms} ms`} hint="Mean response time" tone="teal" />
              <Metric label="P95 latency" value={`${result.p95_ms} ms`} hint="95th percentile" tone="blue" />
              <Metric label="Throughput" value={`${result.rps} req/s`} hint="Completed requests" tone="green" />
              <Metric label="Wall time" value={`${result.total_wall_seconds} s`} hint="End-to-end run" tone="amber" />
            </div>
          </div>

          <div className="resultsGrid benchmarkSecondaryMetrics">
            <Metric label="Workflow" value={result.workflow} />
            <Metric label="Scenario" value={result.scenario} />
            <Metric label="Iterations" value={String(result.iterations)} />
            <Metric label="Success count" value={String(result.success_count)} tone="green" />
            <Metric label="Error count" value={String(result.error_count)} tone={result.error_count > 0 ? "red" : "neutral"} />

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

          <details className="rawDetails">
            <summary>Inspect raw JSON response</summary>
            <pre>{JSON.stringify(result, null, 2)}</pre>
          </details>
        </section>
      )}

      {history.length > 0 && (
        <section className="card benchmarkHistoryPanel">
          <div className="chartHeader sectionHeader">
            <div>
              <span className="sectionEyebrow">Visual comparison</span>
              <h3>Run history</h3>
              <p className="muted">
                Compare successive workloads using one metric at a time.
              </p>
            </div>
            <div className="chartControls">
              <label className="metricSelect">
                <span>Metric</span>
                <select
                  value={selectedMetric}
                  onChange={(e) => setSelectedMetric(e.target.value as MetricKey)}
                >
                  {metricOptions.map((option) => (
                    <option key={option.key} value={option.key}>{option.label}</option>
                  ))}
                </select>
              </label>
              <button type="button" onClick={exportHistoryCsv} className="secondaryButton">Export CSV</button>
            </div>
          </div>

          <div className="chartLegend" aria-hidden="true">
            {workflowOptions.map((option) => (
              <span key={option.value}><i className={`legendDot legend-${option.value}`} />{option.label}</span>
            ))}
          </div>

          <div className="chartBox benchmarkChartBox">
            <svg width="100%" height={Math.max(240, chartData.length * 52)} viewBox={`0 0 900 ${Math.max(240, chartData.length * 52)}`}>
              <defs>
                <linearGradient id="publishBar" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#0f766e" /><stop offset="1" stopColor="#2bb3a3" /></linearGradient>
                <linearGradient id="consentBar" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#2563a6" /><stop offset="1" stopColor="#61a8d8" /></linearGradient>
                <linearGradient id="accessBar" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#16805c" /><stop offset="1" stopColor="#5fc496" /></linearGradient>
                <linearGradient id="auditBar" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#b66a16" /><stop offset="1" stopColor="#e5aa55" /></linearGradient>
              </defs>
              {[0, 1, 2, 3, 4].map((tick) => (
                <g key={tick}>
                  <line x1={260 + tick * 105} x2={260 + tick * 105} y1="8" y2={Math.max(232, chartData.length * 52 - 8)} stroke="#dce8e6" strokeDasharray="4 6" />
                  <text x={260 + tick * 105} y={Math.max(238, chartData.length * 52 - 1)} textAnchor="middle" fontSize="11" fill="#789095">
                    {formatMetricValue((maxValue * tick) / 4, selectedMetricMeta.unit)}
                  </text>
                </g>
              ))}
              {chartData.map((item, index) => {
                const y = 28 + index * 52;
                const barWidth = (item.value / maxValue) * 420;
                const itemWorkflow = item.label.split('/')[0] as Workflow;
                return (
                  <g key={item.id}>
                    <text x="10" y={y + 14} fontSize="13" fontWeight="650" fill="#28454b">
                      {item.label}
                    </text>
                    <rect x="260" y={y} width="420" height="22" rx="8" fill="#edf3f2" />
                    <rect x="260" y={y} width={barWidth} height="22" rx="8" fill={`url(#${itemWorkflow}Bar)`} />
                    <text x="700" y={y + 15} fontSize="13" fontWeight="700" fill="#12282e">
                      {formatMetricValue(item.value, selectedMetricMeta.unit)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="historyList">
            {history.map((entry) => (
              <div key={entry.id} className="historyCard">
                <div className="historyCardHeader">
                  <span className={`historyWorkflowIcon history-${entry.data.workflow}`}><WorkflowGlyph workflow={entry.data.workflow} /></span>
                  <div>
                    <div className="historyTitle">{entry.label}</div>
                    <div className="historyMeta">{new Date(entry.createdAt).toLocaleString()}</div>
                  </div>
                  <span className="historyStatus">{entry.data.error_count === 0 ? 'Passed' : `${entry.data.error_count} errors`}</span>
                </div>
                <div className="historyMetrics">
                  <span><small>Average</small><strong>{entry.data.avg_ms} ms</strong></span>
                  <span><small>P95</small><strong>{entry.data.p95_ms} ms</strong></span>
                  <span><small>Throughput</small><strong>{entry.data.rps} req/s</strong></span>
                  <span><small>Wall time</small><strong>{entry.data.total_wall_seconds} s</strong></span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function Metric({
  label,
  value,
  hint,
  tone = 'neutral'
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: 'neutral' | 'teal' | 'blue' | 'green' | 'amber' | 'red';
}) {
  return (
    <div className={`metricCard metricTone-${tone}`}>
      <div className="metricLabel">{label}</div>
      <div className="metricValue">{value}</div>
      {hint ? <div className="metricHint">{hint}</div> : null}
    </div>
  );
}

function WorkflowGlyph({ workflow }: { workflow: Workflow }) {
  if (workflow === 'publish') {
    return (
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 16V4m0 0L8 8m4-4 4 4M5 14v4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4" />
      </svg>
    );
  }
  if (workflow === 'consent') {
    return (
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 3 5 6v5c0 4.7 2.8 8.5 7 10 4.2-1.5 7-5.3 7-10V6l-7-3Z" />
        <path d="m9 12 2 2 4-5" />
      </svg>
    );
  }
  if (workflow === 'access') {
    return (
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <circle cx="8" cy="12" r="3" />
        <path d="M11 12h9m-3 0v3m-3-3v2" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M4 5h16v14H4zM8 9h8M8 13h8M8 17h5" />
    </svg>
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
