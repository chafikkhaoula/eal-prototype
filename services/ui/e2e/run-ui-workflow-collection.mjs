#!/usr/bin/env node

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";
import process from "node:process";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const OBSERVATION_SCHEMA_VERSION = 2;
const REPO_ROOT = path.resolve(SCRIPT_DIR, "../../..");
const DEFAULT_PROTOCOL = path.join(
  REPO_ROOT,
  "scripts/experiments/eal-ui-workflow-protocol.json",
);

const ROLE_USERS = {
  Clinician: "clinician1",
  ConsentManager: "consent1",
  Requester: "requester1",
  Auditor: "auditor1",
  Admin: "admin1",
};

function showHelp() {
  process.stdout.write(`
EAL UI workflow collector

Usage:
  node e2e/run-ui-workflow-collection.mjs [options]

Options:
  --mode smoke|full          Smoke uses one client, one repeat, one case.
  --output-root PATH         New evidence directory to create.
  --protocol PATH            Protocol JSON (default: repository protocol).
  --operation ID[,ID...]     Run only selected operation IDs.
  --clients N[,N...]         Override client levels.
  --iterations N             Override measured cases per repeat.
  --repeats N                Override repeat count.
  --base-url URL             Override UI base URL.
  --api-base-url URL         Override API base URL.
  --headed                   Show Chromium instead of headless mode.
  --allow-dirty              Permit an uncommitted Git worktree.
  --help                     Show this message.
`);
}

function parseArgs(argv) {
  const options = {
    mode: "full",
    protocolPath: DEFAULT_PROTOCOL,
    outputRoot: null,
    operations: null,
    clients: null,
    iterations: null,
    repeats: null,
    baseUrl: null,
    apiBaseUrl: null,
    headed: false,
    allowDirty: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];

    if (arg === "--help") {
      showHelp();
      process.exit(0);
    }

    if (arg === "--headed") {
      options.headed = true;
      continue;
    }

    if (arg === "--allow-dirty") {
      options.allowDirty = true;
      continue;
    }

    const value = argv[index + 1];
    if (!value || value.startsWith("--")) {
      throw new Error(`Missing value for ${arg}`);
    }

    index += 1;

    if (arg === "--mode") options.mode = value;
    else if (arg === "--protocol") options.protocolPath = path.resolve(value);
    else if (arg === "--output-root") options.outputRoot = path.resolve(value);
    else if (arg === "--operation") {
      options.operations = value.split(",").map((item) => item.trim()).filter(Boolean);
    } else if (arg === "--clients") {
      options.clients = value.split(",").map((item) => Number.parseInt(item, 10));
    } else if (arg === "--iterations") options.iterations = Number.parseInt(value, 10);
    else if (arg === "--repeats") options.repeats = Number.parseInt(value, 10);
    else if (arg === "--base-url") options.baseUrl = value;
    else if (arg === "--api-base-url") options.apiBaseUrl = value;
    else throw new Error(`Unknown option: ${arg}`);
  }

  if (!["smoke", "full"].includes(options.mode)) {
    throw new Error("--mode must be smoke or full");
  }

  return options;
}

function utcStamp(date = new Date()) {
  return date.toISOString().replaceAll(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

function round(value, digits = 3) {
  if (!Number.isFinite(value)) return null;
  const scale = 10 ** digits;
  return Math.round(value * scale) / scale;
}

function sha256Buffer(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

async function sha256File(filePath) {
  return sha256Buffer(await fs.readFile(filePath));
}

function runCommand(command, args, { optional = false } = {}) {
  try {
    return execFileSync(command, args, {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch (error) {
    if (optional) return null;
    throw error;
  }
}

async function writeJson(filePath, value) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function csvCell(value) {
  if (value === null || value === undefined) return "";
  const text = typeof value === "object" ? JSON.stringify(value) : String(value);
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

async function writeCsv(filePath, rows, columns) {
  const lines = [columns.join(",")];
  for (const row of rows) {
    lines.push(columns.map((column) => csvCell(row[column])).join(","));
  }
  await fs.writeFile(filePath, `${lines.join("\n")}\n`, "utf8");
}

function percentile(values, fraction) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((left, right) => left - right);
  const index = Math.max(0, Math.ceil(fraction * sorted.length) - 1);
  return round(sorted[index]);
}

function mean(values) {
  if (values.length === 0) return null;
  return round(values.reduce((total, value) => total + value, 0) / values.length);
}

function standardDeviation(values) {
  if (values.length < 2) return 0;
  const average = values.reduce((total, value) => total + value, 0) / values.length;
  const variance = values.reduce((total, value) => total + ((value - average) ** 2), 0)
    / (values.length - 1);
  return round(Math.sqrt(variance));
}

function summarize(operation, clients, records, repeatMetadata) {
  const successful = records.filter((record) => record.success);
  const correct = records.filter((record) => record.semanticCorrect);
  const latencies = successful.map((record) => record.uiLatencyMs);
  const httpDurations = successful
    .map((record) => record.httpDurationMs)
    .filter((value) => Number.isFinite(value));
  const uiOverheads = successful
    .map((record) => record.uiOverheadMs)
    .filter((value) => Number.isFinite(value));
  const measuredWallMs = repeatMetadata.reduce(
    (total, repeat) => total + repeat.measuredWallMs,
    0,
  );

  return {
    operationId: operation.id,
    workflow: operation.workflow,
    scenario: operation.scenario,
    completionScope: operation.completionScope,
    clients,
    repeats: repeatMetadata.length,
    totalAttempts: records.length,
    successCount: successful.length,
    failureCount: records.length - successful.length,
    semanticCorrectCount: correct.length,
    semanticCorrectnessPercent: records.length
      ? round((correct.length / records.length) * 100)
      : 0,
    uiLatencyMs: {
      mean: mean(latencies),
      standardDeviation: standardDeviation(latencies),
      min: latencies.length ? round(Math.min(...latencies)) : null,
      median: percentile(latencies, 0.5),
      p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99),
      max: latencies.length ? round(Math.max(...latencies)) : null,
    },
    httpDurationMs: {
      mean: mean(httpDurations),
      p95: percentile(httpDurations, 0.95),
    },
    uiOverheadMs: {
      mean: mean(uiOverheads),
      p95: percentile(uiOverheads, 0.95),
    },
    measuredWallMs: round(measuredWallMs),
    throughputInteractionsPerSecond: measuredWallMs > 0
      ? round(records.length / (measuredWallMs / 1000))
      : null,
    httpStatusCounts: records.reduce((counts, record) => {
      const key = String(record.httpStatus ?? "none");
      counts[key] = (counts[key] ?? 0) + 1;
      return counts;
    }, {}),
  };
}

function compactEvidence(operation, body) {
  const receipt = body?.receipt ?? body?.queuedReceipt ?? body?.bundleReceipt ?? null;
  const policy = body?.policy ?? null;

  return {
    status: body?.status ?? null,
    validationPassed: body?.validationPassed ?? receipt?.validationPassed ?? null,
    submittedToFhir: body?.submittedToFhir ?? null,
    bundleCID: body?.bundleCID ?? receipt?.bundleCID ?? null,
    fileCID: body?.fileCID ?? receipt?.fileCID ?? null,
    receiptId: receipt?.id ?? null,
    eventType: receipt?.eventType ?? null,
    decision: body?.decision ?? receipt?.decision ?? null,
    policyVersion: body?.policyVersion ?? receipt?.policyVersion ?? policy?.version ?? null,
    policyEnabled: policy?.enabled ?? body?.enabled ?? null,
    queueLength: body?.queue?.queueLength ?? null,
    eventCount: body?.count ?? body?.chainSummary?.eventCount ?? null,
    timelineEventTypes: Array.isArray(body?.timeline)
      ? body.timeline.map((item) => item.eventType)
      : null,
    fileReceiptId: body?.fileReceipt?.id ?? null,
    bundleReceiptId: body?.bundleReceipt?.id ?? null,
  };
}

function validateResponse(operation, body, displayedBody, uiEventCount, patientPseudoId, status) {
  const checks = [];
  const add = (name, passed, actual = null) => checks.push({ name, passed: Boolean(passed), actual });
  const receipt = body?.receipt ?? body?.queuedReceipt ?? body?.bundleReceipt ?? null;

  add("http_success", status >= 200 && status < 300, status);

  if (operation.workflow !== "audit") {
    add(
      "displayed_json_matches_response",
      JSON.stringify(displayedBody) === JSON.stringify(body),
    );
  }

  if (operation.workflow === "publish") {
    add("status_ok", body?.status === "ok", body?.status);
    add("validation_passed", body?.validationPassed === true, body?.validationPassed);
    add("bundle_cid_present", typeof body?.bundleCID === "string" && body.bundleCID.length > 0);
    add("fhir_mode_matches", body?.submittedToFhir === operation.submitToFhir, body?.submittedToFhir);

    if (operation.endpoint === "/publish-event") {
      add("receipt_event", receipt?.eventType === "PUBLISH", receipt?.eventType);
      add("receipt_patient", receipt?.patientPseudoId === patientPseudoId, receipt?.patientPseudoId);
    } else if (operation.endpoint === "/publish-event-async") {
      add("queue_acknowledged", body?.queue?.queued === true, body?.queue?.queued);
      add("queued_event", body?.queuedReceipt?.eventType === "PUBLISH", body?.queuedReceipt?.eventType);
      add("queued_patient", body?.queuedReceipt?.patientPseudoId === patientPseudoId, body?.queuedReceipt?.patientPseudoId);
    } else {
      add("file_cid_present", typeof body?.fileCID === "string" && body.fileCID.length > 0);
      add("file_receipt_event", body?.fileReceipt?.eventType === "PUBLISH", body?.fileReceipt?.eventType);
      add("bundle_receipt_event", body?.bundleReceipt?.eventType === "PUBLISH", body?.bundleReceipt?.eventType);
      add("distinct_document_receipts", body?.fileReceipt?.id !== body?.bundleReceipt?.id);
    }
  }

  if (operation.workflow === "consent") {
    add("status_ok", body?.status === "ok", body?.status);
    add("receipt_event", receipt?.eventType === operation.expectedEventType, receipt?.eventType);
    add("receipt_decision", receipt?.decision === operation.expectedDecision, receipt?.decision);
    add("policy_patient", body?.policy?.patientPseudoId === patientPseudoId, body?.policy?.patientPseudoId);

    if (operation.id === "consent_create") {
      add("policy_version_one", Number(body?.policy?.version) === 1, body?.policy?.version);
    }
    if (operation.id === "consent_update") {
      add("policy_version_two", Number(body?.policy?.version) === 2, body?.policy?.version);
    }
    if (operation.id === "consent_revoke") {
      add("policy_disabled", body?.policy?.enabled === false, body?.policy?.enabled);
    }
  }

  if (operation.workflow === "access") {
    add("decision", body?.decision === operation.expectedDecision, body?.decision);
    add("receipt_event", receipt?.eventType === operation.expectedEventType, receipt?.eventType);
    add("receipt_patient", receipt?.patientPseudoId === patientPseudoId, receipt?.patientPseudoId);
    add(
      "atomic_evaluation",
      body?.consentEvaluation === "atomic-ledger-transaction",
      body?.consentEvaluation,
    );
  }

  if (operation.workflow === "audit") {
    const count = Number(body?.count);
    const timeline = Array.isArray(body?.timeline) ? body.timeline : [];
    const receipts = Array.isArray(body?.receipts) ? body.receipts : [];
    const events = new Set(timeline.map((item) => item.eventType));
    add("patient", body?.patientPseudoId === patientPseudoId, body?.patientPseudoId);
    add("minimum_events", count >= operation.expectedMinimumEvents, count);
    add("timeline_count", timeline.length === count, timeline.length);
    add("receipt_count", receipts.length === count, receipts.length);
    add("ui_event_count", uiEventCount === count, uiEventCount);
    for (const eventType of ["PUBLISH", "CONSENT_CREATE", "ACCESS_GRANTED", "ACCESS_DENIED"]) {
      add(`contains_${eventType.toLowerCase()}`, events.has(eventType), [...events]);
    }
  }

  return {
    passed: checks.every((check) => check.passed),
    checks,
  };
}

function operationResponseMatches(operation, response, patientPseudoId) {
  const url = new URL(response.url());
  if (response.request().method().toUpperCase() !== operation.method) return false;
  const expectedPath = operation.endpoint
    ?? `${operation.endpointPrefix}${encodeURIComponent(patientPseudoId)}`;
  return url.pathname === expectedPath
    || url.pathname === `/backend${expectedPath}`;
}

async function login(page, baseUrl, role, password, timeout) {
  const username = ROLE_USERS[role];
  if (!username) throw new Error(`No demo user configured for role ${role}`);

  await page.goto(`${baseUrl}/login`, { waitUntil: "domcontentloaded", timeout });
  await page.getByTestId("login-page").waitFor({ state: "visible", timeout });
  await page.getByTestId("login-username").fill(username);
  await page.getByTestId("login-password").fill(password);

  await Promise.all([
    page.waitForURL((url) => url.pathname !== "/login", { timeout }),
    page.getByTestId("login-submit").click(),
  ]);
}

async function openWorkflow(page, baseUrl, pathname, readyTestId, timeout) {
  const current = new URL(page.url());
  if (current.pathname !== pathname) {
    await page.goto(`${baseUrl}${pathname}`, { waitUntil: "domcontentloaded", timeout });
  }
  await page.getByTestId(readyTestId).waitFor({ state: "visible", timeout });
}

function consentWindow() {
  const start = new Date(Date.now() - (24 * 60 * 60 * 1000));
  const end = new Date(Date.now() + (365 * 24 * 60 * 60 * 1000));
  return {
    start: start.toISOString().slice(0, 16),
    end: end.toISOString().slice(0, 16),
  };
}

async function fillConsent(page, patientPseudoId, purpose = "treatment") {
  const window = consentWindow();
  await page.getByTestId("consent-patient").fill(patientPseudoId);
  await page.getByTestId("consent-purpose").selectOption(purpose);
  await page.getByTestId("consent-enabled").selectOption("true");
  await page.getByTestId("consent-valid-from").fill(window.start);
  await page.getByTestId("consent-valid-until").fill(window.end);
}

function emptyResponseDetails() {
  return {
    httpStatus: null,
    httpDurationMs: null,
    httpContentType: null,
    responseBodyText: null,
    responseBodyFormat: null,
    failureStage: "request",
    semanticValidationPerformed: false,
    validationChecks: [],
  };
}

// Keep transport evidence before parsing or waiting for the successful UI result.
async function readWorkflowResponse(response, details) {
  details.httpStatus = response.status();
  details.httpContentType = response.headers()["content-type"] ?? null;
  details.validationChecks = [{
    name: "http_success",
    passed: response.ok(),
    actual: details.httpStatus,
  }];
  details.failureStage = "response_body";
  try {
    const failure = await response.finished();
    if (failure) throw failure;
  } finally {
    const timing = response.request().timing();
    details.httpDurationMs = Number.isFinite(timing.responseEnd) && timing.responseEnd >= 0
      ? round(timing.responseEnd)
      : null;
  }

  details.responseBodyText = await response.text();
  let body;
  try {
    body = JSON.parse(details.responseBodyText);
    details.responseBodyFormat = "json";
  } catch {
    details.responseBodyFormat = "text";
  }

  if (!response.ok()) {
    details.failureStage = "http";
    throw new Error(`HTTP ${details.httpStatus}: ${details.responseBodyText.slice(0, 2000)}`);
  }
  if (details.responseBodyFormat !== "json") {
    details.failureStage = "response_json";
    details.validationChecks.push({ name: "response_json", passed: false });
    throw new Error(`Expected a JSON workflow response, received HTTP ${details.httpStatus} with a non-JSON body`);
  }
  return body;
}

export async function untimedUiAction({
  page,
  operation,
  patientPseudoId,
  triggerTestId,
  resultTestId,
  timeout,
}) {
  const details = emptyResponseDetails();
  try {
    const [response] = await Promise.all([
      page.waitForResponse(
        (candidate) => operationResponseMatches(operation, candidate, patientPseudoId),
        { timeout },
      ),
      page.getByTestId(triggerTestId).click(),
    ]);
    const body = await readWorkflowResponse(response, details);
    details.failureStage = "ui_result";
    await page.getByTestId(resultTestId).waitFor({ state: "visible", timeout });
    return body;
  } catch (error) {
    const failure = new Error(`Untimed UI setup failed: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
    failure.uiEvidence = { ...details, patientPseudoId, endpoint: operation.endpoint };
    throw failure;
  }
}

async function createConsentThroughUi(page, config, patientPseudoId) {
  await openWorkflow(page, config.baseUrl, "/consent", "consent-form", config.timeout);
  await fillConsent(page, patientPseudoId);
  const body = await untimedUiAction({
    page,
    operation: { method: "POST", endpoint: "/consent" },
    patientPseudoId,
    triggerTestId: "consent-submit",
    resultTestId: "consent-result",
    timeout: config.timeout,
  });
  if (body?.receipt?.eventType !== "CONSENT_CREATE") {
    throw new Error(`Expected CONSENT_CREATE during setup, got ${body?.receipt?.eventType}`);
  }
  return body;
}

async function publishObservationThroughUi(page, config, patientPseudoId) {
  await openWorkflow(page, config.baseUrl, "/publish", "publish-tab-observation", config.timeout);
  await page.getByTestId("publish-tab-observation").click();
  await page.getByTestId("publish-observation-patient").fill(patientPseudoId);
  await page.getByTestId("publish-observation-fhir").selectOption("false");
  await page.getByTestId("publish-observation-mode").selectOption("sync");
  const body = await untimedUiAction({
    page,
    operation: { method: "POST", endpoint: "/publish-event" },
    patientPseudoId,
    triggerTestId: "publish-observation-submit",
    resultTestId: "publish-result",
    timeout: config.timeout,
  });
  if (body?.receipt?.eventType !== "PUBLISH") {
    throw new Error(`Expected PUBLISH during audit setup, got ${body?.receipt?.eventType}`);
  }
  return body;
}

async function accessThroughUi(page, config, patientPseudoId, requestOrg, purpose) {
  await openWorkflow(page, config.baseUrl, "/access", "access-form", config.timeout);
  await page.getByTestId("access-patient").fill(patientPseudoId);
  await page.getByTestId("access-organization").selectOption(requestOrg);
  await page.getByTestId("access-resource").selectOption("Observation");
  await page.getByTestId("access-purpose").selectOption(purpose);
  return untimedUiAction({
    page,
    operation: { method: "POST", endpoint: "/access-request" },
    patientPseudoId,
    triggerTestId: "access-submit",
    resultTestId: "access-result",
    timeout: config.timeout,
  });
}

function patientIdFor(runId, operationId, clients, repeat, clientIndex, attempt, phase) {
  const digest = sha256Buffer(Buffer.from([
    runId,
    operationId,
    clients,
    repeat,
    clientIndex,
    attempt,
    phase,
  ].join("|"))).slice(0, 18);
  const operation = operationId.replaceAll("_", "-").slice(0, 22);
  return `ui-${operation}-${digest}`;
}

async function prepareMeasuredCase({
  session,
  operation,
  config,
  patientPseudoId,
  fixturePath,
}) {
  const { page } = session;

  if (operation.id.startsWith("publish_observation")) {
    await openWorkflow(page, config.baseUrl, "/publish", "publish-tab-observation", config.timeout);
    await page.getByTestId("publish-tab-observation").click();
    await page.getByTestId("publish-observation-patient").fill(patientPseudoId);
    await page.getByTestId("publish-observation-fhir").selectOption(String(operation.submitToFhir));
    await page.getByTestId("publish-observation-mode").selectOption(operation.evidenceMode);
    return {
      triggerTestId: "publish-observation-submit",
      resultTestId: "publish-result",
      resultJsonTestId: "publish-result-json",
      previousAuditSequence: null,
    };
  }

  if (operation.id.startsWith("publish_document")) {
    await openWorkflow(page, config.baseUrl, "/publish", "publish-tab-document", config.timeout);
    await page.getByTestId("publish-tab-document").click();
    await page.getByTestId("publish-document-form").waitFor({ state: "visible", timeout: config.timeout });
    await page.getByTestId("publish-document-patient").fill(patientPseudoId);
    await page.getByTestId("publish-document-fhir").selectOption(String(operation.submitToFhir));
    await page.getByTestId("publish-document-file").setInputFiles(fixturePath);
    return {
      triggerTestId: "publish-document-submit",
      resultTestId: "publish-result",
      resultJsonTestId: "publish-result-json",
      previousAuditSequence: null,
    };
  }

  if (operation.workflow === "consent") {
    await openWorkflow(page, config.baseUrl, "/consent", "consent-form", config.timeout);

    if (["consent_update", "consent_revoke"].includes(operation.id)) {
      await fillConsent(page, patientPseudoId);
      await untimedUiAction({
        page,
        operation: { method: "POST", endpoint: "/consent" },
        patientPseudoId,
        triggerTestId: "consent-submit",
        resultTestId: "consent-result",
        timeout: config.timeout,
      });
    }

    await fillConsent(page, patientPseudoId, operation.id === "consent_update" ? "follow-up" : "treatment");
    return {
      triggerTestId: operation.id === "consent_revoke" ? "consent-revoke" : "consent-submit",
      resultTestId: "consent-result",
      resultJsonTestId: "consent-result-json",
      previousAuditSequence: null,
    };
  }

  if (operation.workflow === "access") {
    await openWorkflow(page, config.baseUrl, "/access", "access-form", config.timeout);
    await page.getByTestId("access-patient").fill(patientPseudoId);
    await page.getByTestId("access-organization").selectOption(
      operation.id === "access_denied_organization" ? "org-C" : "org-A",
    );
    await page.getByTestId("access-resource").selectOption("Observation");
    await page.getByTestId("access-purpose").selectOption(
      operation.id === "access_denied_purpose" ? "emergency" : "treatment",
    );
    return {
      triggerTestId: "access-submit",
      resultTestId: "access-result",
      resultJsonTestId: "access-result-json",
      previousAuditSequence: null,
    };
  }

  if (operation.workflow === "audit") {
    await openWorkflow(page, config.baseUrl, "/audit", "audit-form", config.timeout);
    await page.getByTestId("audit-patient").fill(patientPseudoId);
    const result = page.getByTestId("audit-result");
    const previousAuditSequence = await result.count()
      ? Number(await result.getAttribute("data-load-sequence"))
      : 0;
    return {
      triggerTestId: "audit-submit",
      resultTestId: "audit-result",
      resultJsonTestId: null,
      previousAuditSequence,
    };
  }

  throw new Error(`Unsupported operation ${operation.id}`);
}

export async function measurePreparedCase({
  session,
  operation,
  config,
  prepared,
  patientPseudoId,
  identity,
  failureDirectory,
}) {
  const { page } = session;
  const startedAt = new Date().toISOString();
  const startedMono = performance.now();
  const details = emptyResponseDetails();
  let responseEvidence = null;

  try {
    const [response] = await Promise.all([
      page.waitForResponse(
        (candidate) => operationResponseMatches(operation, candidate, patientPseudoId),
        { timeout: config.timeout },
      ),
      page.getByTestId(prepared.triggerTestId).click(),
    ]);
    const body = await readWorkflowResponse(response, details);
    responseEvidence = compactEvidence(operation, body);
    details.failureStage = "ui_result";

    const result = page.getByTestId(prepared.resultTestId);
    await result.waitFor({ state: "visible", timeout: config.timeout });

    if (operation.workflow === "audit") {
      await page.waitForFunction(
        ({ testId, previous }) => {
          const element = document.querySelector(`[data-testid="${testId}"]`);
          return element !== null
            && Number(element.getAttribute("data-load-sequence")) > previous;
        },
        { testId: prepared.resultTestId, previous: prepared.previousAuditSequence },
        { timeout: config.timeout },
      );
    } else {
      const expectedJson = JSON.stringify(body, null, 2);
      await page.waitForFunction(
        ({ testId, expected }) => {
          const element = document.querySelector(`[data-testid="${testId}"]`);
          return element?.textContent?.trim() === expected.trim();
        },
        { testId: prepared.resultJsonTestId, expected: expectedJson },
        { timeout: config.timeout },
      );
    }

    const finishedMono = performance.now();
    const finishedAt = new Date().toISOString();
    let displayedBody = null;
    let uiEventCount = null;

    if (prepared.resultJsonTestId) {
      displayedBody = JSON.parse(await page.getByTestId(prepared.resultJsonTestId).innerText());
    } else if (operation.workflow === "audit") {
      uiEventCount = Number(await page.getByTestId("audit-event-count").innerText());
    }

    const httpDurationMs = details.httpDurationMs;
    const uiLatencyMs = round(finishedMono - startedMono);
    details.failureStage = "semantic_validation";
    const validation = validateResponse(
      operation,
      body,
      displayedBody,
      uiEventCount,
      patientPseudoId,
      response.status(),
    );

    return {
      ...identity,
      ...details,
      startedAt,
      finishedAt,
      patientPseudoId,
      success: response.ok() && validation.passed,
      semanticCorrect: validation.passed,
      uiLatencyMs,
      httpDurationMs,
      uiOverheadMs: httpDurationMs === null ? null : round(uiLatencyMs - httpDurationMs),
      httpStatus: response.status(),
      responseEvidence,
      validationChecks: validation.checks,
      semanticValidationPerformed: true,
      failureStage: validation.passed ? null : "semantic_validation",
      latencyStop: "rendered_result",
      responseBodyText: validation.passed ? null : details.responseBodyText,
      error: validation.passed ? null : "Semantic validation failed",
      screenshot: null,
    };
  } catch (error) {
    // Diagnostic I/O must not inflate the recorded time to failure detection.
    const finishedMono = performance.now();
    const finishedAt = new Date().toISOString();
    const failureName = [
      operation.id,
      `c${identity.clients}`,
      `r${identity.repeat}`,
      `u${identity.clientIndex}`,
      `i${identity.attempt}`,
    ].join("-");
    const screenshotPath = path.join(failureDirectory, `${failureName}.png`);
    let screenshot = null;
    try {
      await fs.mkdir(failureDirectory, { recursive: true });
      await page.screenshot({ path: screenshotPath, fullPage: true, timeout: 10000 });
      screenshot = path.relative(config.outputRoot, screenshotPath);
    } catch {
      // Preserve the measured failure even when diagnostics cannot be written.
    }

    return {
      ...identity,
      ...details,
      startedAt,
      finishedAt,
      patientPseudoId,
      success: false,
      semanticCorrect: false,
      uiLatencyMs: round(finishedMono - startedMono),
      uiOverheadMs: null,
      responseEvidence,
      latencyStop: "failure_detected",
      error: error instanceof Error ? error.message : String(error),
      screenshot,
    };
  }
}

async function createSession(browser, config, role, pathname, readyTestId, label) {
  const context = await browser.newContext({
    viewport: config.viewport,
    locale: "en-US",
    timezoneId: "UTC",
  });
  context.setDefaultTimeout(config.timeout);
  const page = await context.newPage();
  await login(page, config.baseUrl, role, config.password, config.timeout);
  await openWorkflow(page, config.baseUrl, pathname, readyTestId, config.timeout);
  return { context, page, label, traceActive: false };
}

async function startTraces(sessions) {
  for (const session of sessions) {
    await session.context.tracing.start({ screenshots: true, snapshots: true, sources: true });
    session.traceActive = true;
  }
}

async function stopTraces(sessions, traceDirectory, prefix, failedClientIndexes) {
  await fs.mkdir(traceDirectory, { recursive: true });
  for (let index = 0; index < sessions.length; index += 1) {
    const session = sessions[index];
    if (!session.traceActive) continue;
    if (failedClientIndexes.has(index)) {
      await session.context.tracing.stop({
        path: path.join(traceDirectory, `${prefix}-client-${index + 1}.zip`),
      });
    } else {
      await session.context.tracing.stop();
    }
    session.traceActive = false;
  }
}

async function closeSessions(sessions) {
  for (const session of sessions) {
    await session.context.close().catch(() => {});
  }
}

async function flushAsyncQueue(adminPage, config, reason) {
  const started = performance.now();
  const result = await adminPage.evaluate(async ({ apiBaseUrl, flushReason }) => {
    const raw = window.localStorage.getItem("eal_session");
    if (!raw) throw new Error("Admin browser session is missing");
    const session = JSON.parse(raw);
    const response = await fetch(`${apiBaseUrl}/flush`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${session.token}`,
        "X-EAL-Maintenance-Reason": flushReason,
      },
    });
    const body = await response.json();
    if (!response.ok) throw new Error(JSON.stringify(body));
    return { status: response.status, body };
  }, { apiBaseUrl: config.apiBaseUrl, flushReason: reason });

  return {
    capturedAt: new Date().toISOString(),
    reason,
    durationMs: round(performance.now() - started),
    ...result,
  };
}

async function seedCondition(operation, clients, adminPage, config, runId) {
  const fixedPatients = [];
  if (!["access", "audit"].includes(operation.workflow)) return fixedPatients;

  for (let clientIndex = 0; clientIndex < clients; clientIndex += 1) {
    const patientPseudoId = patientIdFor(
      runId,
      operation.id,
      clients,
      0,
      clientIndex + 1,
      0,
      "condition-seed",
    );

    if (operation.workflow === "audit") {
      await publishObservationThroughUi(adminPage, config, patientPseudoId);
    }

    await createConsentThroughUi(adminPage, config, patientPseudoId);

    if (operation.workflow === "audit") {
      const granted = await accessThroughUi(adminPage, config, patientPseudoId, "org-A", "treatment");
      if (granted?.decision !== "GRANTED") {
        throw new Error(`Audit setup expected GRANTED, got ${granted?.decision}`);
      }
      const denied = await accessThroughUi(adminPage, config, patientPseudoId, "org-A", "emergency");
      if (denied?.decision !== "DENIED") {
        throw new Error(`Audit setup expected DENIED, got ${denied?.decision}`);
      }
    }

    fixedPatients.push(patientPseudoId);
  }

  return fixedPatients;
}

async function createPdfFixture(outputRoot) {
  const fixtureDirectory = path.join(outputRoot, "fixtures");
  const fixturePath = path.join(fixtureDirectory, "eal-synthetic-clinical-note.pdf");
  const pdf = [
    "%PDF-1.4",
    "1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj",
    "2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj",
    "3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 144]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj",
    "4 0 obj<</Length 71>>stream",
    "BT /F1 12 Tf 24 96 Td (Synthetic EAL clinical note - research data) Tj ET",
    "endstream endobj",
    "5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj",
    "xref",
    "0 6",
    "0000000000 65535 f ",
    "trailer<</Root 1 0 R/Size 6>>",
    "startxref",
    "0",
    "%%EOF",
    "",
  ].join("\n");
  await fs.mkdir(fixtureDirectory, { recursive: true });
  await fs.writeFile(fixturePath, pdf, "utf8");
  return fixturePath;
}

async function collectEnvironment(config, browserVersion, protocolPath) {
  const status = runCommand("git", ["status", "--porcelain=v1"]);
  if (status && !config.allowDirty) {
    throw new Error("Git worktree is dirty. Commit changes or pass --allow-dirty for a smoke run.");
  }

  const apiHealthResponse = await fetch(`${config.apiBaseUrl}/health`);
  const apiHealth = await apiHealthResponse.json();
  if (!apiHealthResponse.ok || apiHealth?.status !== "ok") {
    throw new Error(`API health check failed: ${JSON.stringify(apiHealth)}`);
  }

  const uiResponse = await fetch(`${config.baseUrl}/login`, { redirect: "manual" });
  if (![200, 307, 308].includes(uiResponse.status)) {
    throw new Error(`UI preflight returned HTTP ${uiResponse.status}`);
  }

  return {
    capturedAt: new Date().toISOString(),
    collector: {
      path: path.relative(REPO_ROOT, fileURLToPath(import.meta.url)),
      sha256: await sha256File(fileURLToPath(import.meta.url)),
      observationSchemaVersion: OBSERVATION_SCHEMA_VERSION,
    },
    git: {
      branch: runCommand("git", ["branch", "--show-current"]),
      commit: runCommand("git", ["rev-parse", "HEAD"]),
      dirty: Boolean(status),
      status: status ? status.split("\n") : [],
    },
    runtime: {
      node: process.version,
      platform: process.platform,
      architecture: process.arch,
      chromium: browserVersion,
      uiBaseUrl: config.baseUrl,
      apiBaseUrl: config.apiBaseUrl,
      apiHealth,
      apiContainerImage: runCommand(
        "docker",
        ["inspect", "eal-api", "--format", "{{.Image}}"],
        { optional: true },
      ),
      uiContainerImage: runCommand(
        "docker",
        ["inspect", "eal-ui", "--format", "{{.Image}}"],
        { optional: true },
      ),
    },
    protocol: {
      path: path.relative(REPO_ROOT, protocolPath),
      sha256: await sha256File(protocolPath),
    },
  };
}

async function listFilesRecursively(root, current = root) {
  const entries = await fs.readdir(current, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(current, entry.name);
    if (entry.isDirectory()) files.push(...await listFilesRecursively(root, fullPath));
    else if (entry.isFile()) files.push(path.relative(root, fullPath));
  }
  return files;
}

async function writeManifest(outputRoot) {
  const manifestName = "EVIDENCE_MANIFEST.sha256";
  const files = (await listFilesRecursively(outputRoot))
    .filter((name) => name !== manifestName)
    .sort((left, right) => left.localeCompare(right));
  const lines = [];
  for (const name of files) {
    lines.push(`${await sha256File(path.join(outputRoot, name))}  ${name}`);
  }
  await fs.writeFile(path.join(outputRoot, manifestName), `${lines.join("\n")}\n`, "utf8");
}

function readyTestIdFor(operation) {
  if (operation.workflow === "publish") {
    return operation.id.startsWith("publish_document")
      ? "publish-tab-document"
      : "publish-tab-observation";
  }
  return `${operation.workflow}-form`;
}

async function runCollection(config, protocol) {
  const outputRoot = config.outputRoot;
  await fs.mkdir(outputRoot, { recursive: false });
  const fixturePath = await createPdfFixture(outputRoot);
  await writeJson(path.join(outputRoot, "PROTOCOL.json"), protocol);

  const allRecords = [];
  const allSummaries = [];
  const conditionIndex = [];
  const maintenanceActions = [];
  let browser = null;
  let environment = null;
  let fatalError = null;

  try {
    const { chromium } = await import("playwright");
    browser = await chromium.launch({
      headless: !config.headed,
      args: ["--disable-dev-shm-usage"],
    });
    environment = await collectEnvironment(
      config,
      browser.version(),
      config.protocolPath,
    );
    await writeJson(path.join(outputRoot, "ENVIRONMENT.json"), environment);

    for (const operation of config.operations) {
      for (const clients of config.clients) {
        if (config.iterations % clients !== 0) {
          throw new Error(
            `iterations (${config.iterations}) must be divisible by clients (${clients})`,
          );
        }

        const conditionName = `${operation.id}__clients-${clients}`;
        const conditionDirectory = path.join(outputRoot, "conditions", conditionName);
        const failureDirectory = path.join(outputRoot, "failures");
        const traceDirectory = path.join(outputRoot, "traces");
        await fs.mkdir(conditionDirectory, { recursive: true });

        process.stdout.write(`CONDITION_START=${conditionName}\n`);

        let adminSession = null;
        if (["access", "audit"].includes(operation.workflow)
          || operation.evidenceMode === "async") {
          adminSession = await createSession(
            browser,
            config,
            "Admin",
            "/publish",
            "publish-tab-observation",
            `${conditionName}-admin`,
          );
        }

        const fixedPatients = adminSession
          ? await seedCondition(
            operation,
            clients,
            adminSession.page,
            config,
            config.runId,
          )
          : [];

        const sessions = [];
        for (let clientIndex = 0; clientIndex < clients; clientIndex += 1) {
          sessions.push(await createSession(
            browser,
            config,
            operation.role,
            operation.page,
            readyTestIdFor(operation),
            `${conditionName}-client-${clientIndex + 1}`,
          ));
        }

        const conditionRecords = [];
        const repeatMetadata = [];

        try {
          for (let warmupBatch = 1; warmupBatch <= config.warmupBatches; warmupBatch += 1) {
            const prepared = await Promise.all(sessions.map(async (session, clientIndex) => {
              const patientPseudoId = fixedPatients[clientIndex] ?? patientIdFor(
                config.runId,
                operation.id,
                clients,
                0,
                clientIndex + 1,
                warmupBatch,
                "warmup",
              );
              return {
                patientPseudoId,
                prepared: await prepareMeasuredCase({
                  session,
                  operation,
                  config,
                  patientPseudoId,
                  fixturePath,
                }),
              };
            }));

            const warmupRecords = await Promise.all(prepared.map((item, clientIndex) => (
              measurePreparedCase({
                session: sessions[clientIndex],
                operation,
                config,
                prepared: item.prepared,
                patientPseudoId: item.patientPseudoId,
                identity: {
                  runId: config.runId,
                  operationId: operation.id,
                  workflow: operation.workflow,
                  scenario: operation.scenario,
                  completionScope: operation.completionScope,
                  clients,
                  repeat: 0,
                  clientIndex: clientIndex + 1,
                  attempt: warmupBatch,
                  warmup: true,
                },
                failureDirectory,
              })
            )));

            if (warmupRecords.some((record) => !record.success)) {
              await writeJson(
                path.join(conditionDirectory, "WARMUP_FAILURES.json"),
                warmupRecords,
              );
              throw new Error(`Warm-up failed for ${conditionName}`);
            }
          }

          if (operation.evidenceMode === "async" && adminSession) {
            maintenanceActions.push(await flushAsyncQueue(
              adminSession.page,
              config,
              `${conditionName}:after-warmup`,
            ));
          }

          for (let repeat = 1; repeat <= config.repeats; repeat += 1) {
            await startTraces(sessions);
            const repeatRecords = [];
            let measuredWallMs = 0;
            const rounds = config.iterations / clients;

            for (let roundIndex = 1; roundIndex <= rounds; roundIndex += 1) {
              const prepared = await Promise.all(sessions.map(async (session, clientIndex) => {
                const patientPseudoId = fixedPatients[clientIndex] ?? patientIdFor(
                  config.runId,
                  operation.id,
                  clients,
                  repeat,
                  clientIndex + 1,
                  roundIndex,
                  "measured",
                );
                return {
                  patientPseudoId,
                  prepared: await prepareMeasuredCase({
                    session,
                    operation,
                    config,
                    patientPseudoId,
                    fixturePath,
                  }),
                };
              }));

              const roundStarted = performance.now();
              const records = await Promise.all(prepared.map((item, clientIndex) => (
                measurePreparedCase({
                  session: sessions[clientIndex],
                  operation,
                  config,
                  prepared: item.prepared,
                  patientPseudoId: item.patientPseudoId,
                  identity: {
                    runId: config.runId,
                    operationId: operation.id,
                    workflow: operation.workflow,
                    scenario: operation.scenario,
                    completionScope: operation.completionScope,
                    clients,
                    repeat,
                    clientIndex: clientIndex + 1,
                    attempt: ((roundIndex - 1) * clients) + clientIndex + 1,
                    warmup: false,
                  },
                  failureDirectory,
                })
              )));
              measuredWallMs += performance.now() - roundStarted;
              repeatRecords.push(...records);
              conditionRecords.push(...records);
              allRecords.push(...records);

              process.stdout.write(
                `PROGRESS=${conditionName}|repeat=${repeat}|attempts=${repeatRecords.length}/${config.iterations}\n`,
              );
            }

            const failedClientIndexes = new Set(
              repeatRecords
                .filter((record) => !record.success)
                .map((record) => record.clientIndex - 1),
            );
            await stopTraces(
              sessions,
              traceDirectory,
              `${conditionName}-repeat-${repeat}`,
              failedClientIndexes,
            );

            const repeatInfo = {
              repeat,
              attempts: repeatRecords.length,
              successes: repeatRecords.filter((record) => record.success).length,
              failures: repeatRecords.filter((record) => !record.success).length,
              measuredWallMs: round(measuredWallMs),
              throughputInteractionsPerSecond: measuredWallMs > 0
                ? round(repeatRecords.length / (measuredWallMs / 1000))
                : null,
            };
            repeatMetadata.push(repeatInfo);

            await writeJson(
              path.join(conditionDirectory, `repeat-${repeat}-observations.json`),
              repeatRecords,
            );
            await writeJson(
              path.join(conditionDirectory, `repeat-${repeat}-metadata.json`),
              repeatInfo,
            );

            if (operation.evidenceMode === "async" && adminSession) {
              maintenanceActions.push(await flushAsyncQueue(
                adminSession.page,
                config,
                `${conditionName}:after-repeat-${repeat}`,
              ));
            }
          }
        } finally {
          for (const session of sessions) {
            if (session.traceActive) {
              await session.context.tracing.stop().catch(() => {});
            }
          }
          await closeSessions(sessions);
          if (adminSession) await adminSession.context.close().catch(() => {});
        }

        const summary = summarize(operation, clients, conditionRecords, repeatMetadata);
        allSummaries.push(summary);
        conditionIndex.push({
          condition: conditionName,
          operationId: operation.id,
          clients,
          result: summary.failureCount === 0 && summary.semanticCorrectnessPercent === 100
            ? "PASS"
            : "FAIL",
          attempts: summary.totalAttempts,
          summaryFile: path.relative(
            outputRoot,
            path.join(conditionDirectory, "SUMMARY.json"),
          ),
        });

        await writeJson(path.join(conditionDirectory, "SUMMARY.json"), summary);
        await writeJson(path.join(outputRoot, "CONDITION_INDEX.json"), conditionIndex);
        await writeJson(path.join(outputRoot, "MAINTENANCE_ACTIONS.json"), maintenanceActions);

        process.stdout.write(
          `CONDITION_END=${conditionName}|result=${conditionIndex.at(-1).result}\n`,
        );

        if (config.pauseBetweenConditionsSeconds > 0) {
          await new Promise((resolve) => {
            setTimeout(resolve, config.pauseBetweenConditionsSeconds * 1000);
          });
        }
      }
    }
  } catch (error) {
    fatalError = error;
  } finally {
    if (browser) await browser.close().catch(() => {});
  }

  const observationColumns = [
    "runId", "operationId", "workflow", "scenario", "completionScope", "clients",
    "repeat", "clientIndex", "attempt", "startedAt", "finishedAt", "patientPseudoId",
    "success", "semanticCorrect", "uiLatencyMs", "httpDurationMs", "uiOverheadMs",
    "httpStatus", "responseEvidence", "error", "screenshot",
    "httpContentType", "responseBodyText", "responseBodyFormat", "failureStage",
    "semanticValidationPerformed", "latencyStop", "validationChecks",
  ];
  const summaryColumns = [
    "operationId", "workflow", "scenario", "completionScope", "clients", "repeats",
    "totalAttempts", "successCount", "failureCount", "semanticCorrectCount",
    "semanticCorrectnessPercent", "uiLatencyMs", "httpDurationMs", "uiOverheadMs",
    "measuredWallMs", "throughputInteractionsPerSecond", "httpStatusCounts",
  ];

  await writeJson(path.join(outputRoot, "UI_WORKFLOW_OBSERVATIONS.json"), allRecords);
  await writeCsv(
    path.join(outputRoot, "UI_WORKFLOW_OBSERVATIONS.csv"),
    allRecords,
    observationColumns,
  );
  await writeJson(path.join(outputRoot, "UI_WORKFLOW_SUMMARIES.json"), allSummaries);
  await writeCsv(
    path.join(outputRoot, "UI_WORKFLOW_SUMMARIES.csv"),
    allSummaries,
    summaryColumns,
  );
  await writeJson(path.join(outputRoot, "CONDITION_INDEX.json"), conditionIndex);
  await writeJson(path.join(outputRoot, "MAINTENANCE_ACTIONS.json"), maintenanceActions);

  const measuredExpected = config.operations.length
    * config.clients.length
    * config.iterations
    * config.repeats;
  const failureCount = allRecords.filter((record) => !record.success).length;
  const runMetadata = {
    observationSchemaVersion: OBSERVATION_SCHEMA_VERSION,
    latencyTiming: {
      successfulAttempts: "trigger to rendered result",
      failedAttempts: "rendered result if present, otherwise failure detection; excludes diagnostic screenshots",
      failedHttpResponseDoesNotWaitForSuccessElement: true,
    },
    runId: config.runId,
    capturedAt: new Date().toISOString(),
    mode: config.mode,
    result: !fatalError
      && allRecords.length === measuredExpected
      && failureCount === 0
      ? "PASS"
      : "FAIL",
    source: "rendered EAL web interface driven by Playwright Chromium",
    benchmarkEndpointUsed: false,
    syntheticTestData: true,
    businessOperationsExecuted: true,
    loginAndSetupExcludedFromLatency: true,
    asynchronousFlushExcludedFromLatency: true,
    operationCount: config.operations.length,
    conditionCount: config.operations.length * config.clients.length,
    expectedMeasuredAttempts: measuredExpected,
    observedMeasuredAttempts: allRecords.length,
    failureCount,
    fatalError: fatalError instanceof Error ? fatalError.stack : fatalError ? String(fatalError) : null,
    fatalEvidence: fatalError?.uiEvidence ?? null,
    environment,
    nextAction: failureCount === 0 && !fatalError
      ? "REVIEW_UI_WORKFLOW_DATASET"
      : "REVIEW_PRESERVED_UI_COLLECTION_FAILURES",
  };
  await writeJson(path.join(outputRoot, "RUN_METADATA.json"), runMetadata);
  await writeManifest(outputRoot);

  process.stdout.write(`OUTPUT_ROOT=${outputRoot}\n`);
  process.stdout.write(`OBSERVED_MEASURED_ATTEMPTS=${allRecords.length}\n`);
  process.stdout.write(`FAILURES=${failureCount}\n`);
  process.stdout.write(`UI_WORKFLOW_COLLECTION=${runMetadata.result}\n`);
  process.stdout.write(`NEXT_ACTION=${runMetadata.nextAction}\n`);

  if (fatalError) throw fatalError;
  if (runMetadata.result !== "PASS") process.exitCode = 1;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const protocol = JSON.parse(await fs.readFile(options.protocolPath, "utf8"));
  const protocolOperationIds = new Set(protocol.operations.map((operation) => operation.id));
  const selectedIds = options.operations ?? [...protocolOperationIds];

  for (const operationId of selectedIds) {
    if (!protocolOperationIds.has(operationId)) {
      throw new Error(`Unknown operation ID: ${operationId}`);
    }
  }

  const operations = protocol.operations.filter((operation) => selectedIds.includes(operation.id));
  const smoke = options.mode === "smoke";
  const clients = smoke ? [1] : (options.clients ?? protocol.measurement.clients);
  const iterations = smoke ? 1 : (options.iterations ?? protocol.measurement.iterationsPerRepeat);
  const repeats = smoke ? 1 : (options.repeats ?? protocol.measurement.repeats);
  const warmupBatches = smoke ? 0 : protocol.measurement.warmupBatchesPerCondition;

  if (clients.some((value) => !Number.isInteger(value) || value < 1)) {
    throw new Error("Every client level must be a positive integer");
  }
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw new Error("Iterations must be a positive integer");
  }
  if (!Number.isInteger(repeats) || repeats < 1) {
    throw new Error("Repeats must be a positive integer");
  }

  const runId = `${utcStamp()}-${crypto.randomBytes(4).toString("hex")}`.toLowerCase();
  const outputRoot = options.outputRoot ?? path.join(
    REPO_ROOT,
    "results",
    `ui-workflow-${runId}`,
  );

  try {
    await fs.access(outputRoot);
    throw new Error(`Output path already exists: ${outputRoot}`);
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }

  const config = {
    mode: options.mode,
    runId,
    outputRoot,
    protocolPath: options.protocolPath,
    operations,
    clients,
    iterations,
    repeats,
    warmupBatches,
    pauseBetweenConditionsSeconds: smoke
      ? 0
      : protocol.measurement.pauseBetweenConditionsSeconds,
    timeout: protocol.measurement.timeoutMilliseconds,
    viewport: protocol.browser.viewport,
    baseUrl: (options.baseUrl ?? protocol.baseUrl).replace(/\/$/, ""),
    apiBaseUrl: (options.apiBaseUrl ?? protocol.apiBaseUrl).replace(/\/$/, ""),
    headed: options.headed,
    allowDirty: options.allowDirty,
    password: process.env.EAL_UI_DEMO_PASSWORD ?? "demo123",
  };

  process.stdout.write(`RUN_ID=${runId}\n`);
  process.stdout.write(`MODE=${config.mode}\n`);
  process.stdout.write(`OPERATIONS=${operations.length}\n`);
  process.stdout.write(`CLIENT_LEVELS=${clients.join(",")}\n`);
  process.stdout.write(`ITERATIONS_PER_REPEAT=${iterations}\n`);
  process.stdout.write(`REPEATS=${repeats}\n`);
  process.stdout.write(`OUTPUT_ROOT=${outputRoot}\n`);

  await runCollection(config, protocol);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  (async () => {
    if (process.env.EAL_ALLOW_HISTORICAL_UI_PROTOCOL !== "1") throw new Error("Historical unsigned UI protocol: incompatible with evidence v2. Use test:ui:signed and scripts/security/signed_client.py. Enable EAL_ALLOW_HISTORICAL_UI_PROTOCOL=1 only against an intentionally restored historical deployment.");
    await main();
  })().catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
    process.exitCode = 1;
  });
}
