'use client';

import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { apiPost } from '../../lib/api';

type Workflow = 'publish' | 'consent' | 'access' | 'audit';
type PublishScenario = 'sync' | 'async';
type ConsentScenario = 'update_same_patient' | 'create_many_patients';
type AccessScenario = 'granted' | 'denied';
type AuditScenario = 'timeline_only' | 'timeline_plus_verify';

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

export default function BenchmarkPage() {
  const [workflow, setWorkflow] = useState<Workflow>('publish');
  const [scenario, setScenario] = useState<string>('sync');
  const [iterations, setIterations] = useState<number>(10);
  const [submitToFhir, setSubmitToFhir] = useState<boolean>(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<BenchmarkResult | null>(null);

  const scenarioOptions = useMemo(() => {
    if (workflow === 'publish') {
      return [
        { value: 'sync', label: 'Sync' },
        { value: 'async', label: 'Async' },
      ];
    }
    if (workflow === 'consent') {
      return [
        { value: 'update_same_patient', label: 'Update same patient' },
        { value: 'create_many_patients', label: 'Create many patients' },
      ];
    }
    if (workflow === 'access') {
      return [
        { value: 'granted', label: 'Granted' },
        { value: 'denied', label: 'Denied' },
      ];
    }
    return [
      { value: 'timeline_only', label: 'Timeline only' },
      { value: 'timeline_plus_verify', label: 'Timeline + verify CID' },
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
        iterations,
      };

      if (workflow === 'publish') {
        payload.submitToFhir = submitToFhir;
      }

      const data = await apiPost('/benchmark/run', payload);
      setResult(data as BenchmarkResult);
    } catch (e: any) {
      setError(e?.message || 'Benchmark failed');
    } finally {
      setBusy(false);
    }
  }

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
              max={500}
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

        <button onClick={runBenchmark} disabled={busy} style={styles.button}>
          {busy ? 'Running...' : 'Run Benchmark'}
        </button>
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

const styles: Record<string, CSSProperties> = {
  page: { display: 'grid', gap: '16px', padding: '24px', maxWidth: '1100px', margin: '0 auto' },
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
    gap: '16px',
  },
  h2: { margin: 0, fontSize: '1.1rem', fontWeight: 700 },
  grid: {
    display: 'grid',
    gap: '14px',
    gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
    alignItems: 'end',
  },
  label: { display: 'grid', gap: '8px' },
  labelText: { fontWeight: 600, color: '#111827' },
  input: {
    borderRadius: '12px',
    border: '1px solid #cbd5e1',
    padding: '10px 12px',
    fontSize: '0.95rem',
    outline: 'none',
    background: '#fff',
  },
  checkboxRow: { display: 'flex', alignItems: 'center', gap: '10px', minHeight: '42px', fontWeight: 600, color: '#0f172a' },
  button: {
    border: 'none',
    borderRadius: '999px',
    background: 'linear-gradient(135deg, #2563eb, #4f46e5)',
    color: '#fff',
    padding: '12px 18px',
    fontWeight: 700,
    cursor: 'pointer',
    width: 'fit-content',
  },
  errorBox: {
    border: '1px solid rgba(220, 38, 38, 0.25)',
    background: 'rgba(254, 226, 226, 0.7)',
    color: '#991b1b',
    borderRadius: '16px',
    padding: '14px 16px',
  },
  resultsGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px' },
  metricCard: { borderRadius: '14px', border: '1px solid #e5e7eb', padding: '14px', background: '#f8fafc', display: 'grid', gap: '6px' },
  metricLabel: { fontSize: '0.85rem', color: '#64748b' },
  metricValue: { fontSize: '1rem', fontWeight: 700, color: '#111827' },
  details: { background: '#f8fafc', borderRadius: '14px', padding: '10px 12px' },
  pre: { overflowX: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word', margin: 0 },
};
