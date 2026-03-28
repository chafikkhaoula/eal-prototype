'use client';

import { useEffect, useMemo, useState } from 'react';

type Workflow = 'publish' | 'consent' | 'access';
type PublishScenario = 'sync' | 'async';
type ConsentScenario = 'update_same_patient' | 'create_many_patients';
type AccessScenario = 'granted' | 'denied';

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

type BenchmarkResult = PublishResult | ConsentResult | AccessResult;

const API_BASE = process.env.NEXT_PUBLIC_API_BASE || 'http://localhost:8000';

function getStoredToken(): string | null {
  if (typeof window === 'undefined') return null;

  const directKeys = [
    'token',
    'authToken',
    'accessToken',
    'jwt',
    'jwtToken',
  ];

  for (const key of directKeys) {
    const v = localStorage.getItem(key) || sessionStorage.getItem(key);
    if (v && v.trim()) return v;
  }

  const jsonKeys = [
    'auth',
    'user',
    'session',
    'authState',
    'eal_auth',
  ];

  for (const key of jsonKeys) {
    const raw = localStorage.getItem(key) || sessionStorage.getItem(key);
    if (!raw) continue;

    try {
      const parsed = JSON.parse(raw);
      const candidate =
        parsed?.token ||
        parsed?.accessToken ||
        parsed?.authToken ||
        parsed?.jwt ||
        parsed?.jwtToken ||
        parsed?.user?.token ||
        parsed?.user?.accessToken;

      if (candidate && typeof candidate === 'string') {
        return candidate;
      }
    } catch {
      // ignore invalid JSON
    }
  }

  return null;
}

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
    return [
      { value: 'granted', label: 'Granted' },
      { value: 'denied', label: 'Denied' },
    ];
  }, [workflow]);

  useEffect(() => {
    if (workflow === 'publish') setScenario('sync');
    if (workflow === 'consent') setScenario('update_same_patient');
    if (workflow === 'access') setScenario('granted');
    setResult(null);
    setError('');
  }, [workflow]);

  async function runBenchmark() {
    setBusy(true);
    setError('');
    setResult(null);

    try {
      const token = getStoredToken();
      if (!token) {
        throw new Error(
          'Missing token. Please log in again. Open browser console and check localStorage/sessionStorage keys.'
        );
      }

      const payload: Record<string, unknown> = {
        workflow,
        scenario,
        iterations,
      };

      if (workflow === 'publish') {
        payload.submitToFhir = submitToFhir;
      }

      const response = await fetch(`${API_BASE}/benchmark/run`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });

      const data = await response.json();

      if (!response.ok) {
        const detail =
          typeof data?.detail === 'string'
            ? data.detail
            : JSON.stringify(data?.detail ?? data);
        throw new Error(detail || 'Benchmark failed');
      }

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
          Compare accountable workflow performance across Publish, Consent, and Access.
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

            {'flush_ms' in result && typeof result.flush_ms === 'number' && (
              <Metric label="Flush cost" value={`${result.flush_ms} ms`} />
            )}

            {'granted_count' in result && (
              <>
                <Metric label="Granted count" value={String(result.granted_count)} />
                <Metric label="Denied count" value={String(result.denied_count)} />
              </>
            )}
          </div>

          <div style={styles.rawBox}>
            <h3 style={styles.h3}>Raw JSON</h3>
            <pre style={styles.pre}>{JSON.stringify(result, null, 2)}</pre>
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

const styles: { [key: string]: React.CSSProperties } = {
  page: {
    padding: '24px',
    maxWidth: '1100px',
    margin: '0 auto',
    display: 'grid',
    gap: '20px',
  },
  headerBlock: {
    display: 'grid',
    gap: '8px',
  },
  h1: {
    margin: 0,
    fontSize: '30px',
    fontWeight: 700,
  },
  h2: {
    margin: 0,
    fontSize: '20px',
    fontWeight: 700,
  },
  h3: {
    margin: 0,
    fontSize: '16px',
    fontWeight: 700,
  },
  subtext: {
    margin: 0,
    color: '#555',
  },
  card: {
    border: '1px solid #ddd',
    borderRadius: '12px',
    padding: '20px',
    display: 'grid',
    gap: '16px',
    background: '#fff',
  },
  grid: {
    display: 'grid',
    gap: '14px',
    maxWidth: '520px',
  },
  label: {
    display: 'grid',
    gap: '6px',
  },
  labelText: {
    fontWeight: 600,
  },
  input: {
    height: '40px',
    padding: '8px 10px',
    borderRadius: '8px',
    border: '1px solid #ccc',
    fontSize: '14px',
  },
  checkboxRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    fontWeight: 500,
  },
  button: {
    width: 'fit-content',
    minWidth: '160px',
    height: '42px',
    padding: '0 16px',
    border: 'none',
    borderRadius: '10px',
    cursor: 'pointer',
    background: '#111',
    color: '#fff',
    fontWeight: 600,
  },
  errorBox: {
    border: '1px solid #f0b7b7',
    background: '#fff3f3',
    color: '#8a1f1f',
    borderRadius: '12px',
    padding: '16px',
    whiteSpace: 'pre-wrap',
  },
  resultsGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
    gap: '12px',
  },
  metricCard: {
    border: '1px solid #e4e4e4',
    borderRadius: '10px',
    padding: '14px',
    background: '#fafafa',
  },
  metricLabel: {
    fontSize: '13px',
    color: '#666',
    marginBottom: '6px',
  },
  metricValue: {
    fontSize: '18px',
    fontWeight: 700,
  },
  rawBox: {
    display: 'grid',
    gap: '10px',
  },
  pre: {
    margin: 0,
    padding: '14px',
    background: '#0f172a',
    color: '#e2e8f0',
    borderRadius: '10px',
    overflowX: 'auto',
    fontSize: '13px',
  },
};
