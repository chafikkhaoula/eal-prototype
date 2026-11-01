import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";

import { measurePreparedCase, untimedUiAction } from "./run-ui-workflow-collection.mjs";

const patientPseudoId = "synthetic-error-regression";
const operation = {
  id: "access_granted",
  workflow: "access",
  method: "POST",
  endpoint: "/access-request",
  expectedDecision: "GRANTED",
  expectedEventType: "ACCESS_GRANTED",
};
const validBody = {
  decision: "GRANTED",
  consentEvaluation: "atomic-ledger-transaction",
  receipt: { eventType: "ACCESS_GRANTED", patientPseudoId },
};

// Only the browser boundary is simulated. The production action, response
// capture, timing, validation and failure-record construction run unchanged.
function browserBoundary({
  body = JSON.stringify(validBody), status = 200, contentType = "application/json",
  responseTimeout = false, bodyError = null, completionError = null,
  uiError = null, screenshotError = false, audit = false,
} = {}) {
  const calls = { clicks: 0, resultWaits: 0, freshnessWaits: 0, screenshots: 0 };
  let resolveResponse;
  const responsePromise = new Promise((resolve) => { resolveResponse = resolve; });
  const response = {
    status: () => status,
    ok: () => status >= 200 && status < 300,
    headers: () => ({ "content-type": contentType }),
    finished: async () => completionError,
    text: async () => {
      if (bodyError) throw bodyError;
      return body;
    },
    json: async () => JSON.parse(body),
    request: () => ({ method: () => audit ? "GET" : "POST", timing: () => ({ responseEnd: 47.125 }) }),
    url: () => audit
      ? `http://127.0.0.1/backend/audit/${patientPseudoId}`
      : "http://127.0.0.1/backend/access-request",
  };
  const page = {
    waitForResponse: (predicate) => {
      assert.equal(predicate(response), true, "the response must match the operation");
      return responseTimeout
        ? Promise.reject(new Error("response deadline exceeded"))
        : responsePromise;
    },
    getByTestId: (testId) => ({
      click: async () => {
        calls.clicks += 1;
        resolveResponse(response);
      },
      waitFor: async () => {
        calls.resultWaits += 1;
        assert.equal(status, 200, "HTTP errors must bypass the successful-result wait");
        if (uiError) throw uiError;
      },
      innerText: async () => testId === "audit-event-count" ? "4" : body,
    }),
    waitForFunction: async () => { calls.freshnessWaits += 1; },
    screenshot: async ({ path: screenshotPath }) => {
      calls.screenshots += 1;
      calls.screenshotStartedAt = Date.now();
      calls.screenshotStartedMono = performance.now();
      if (screenshotError) throw new Error("screenshot unavailable");
      await delay(30);
      await fs.writeFile(screenshotPath, "mock screenshot");
    },
  };
  return { page, calls };
}

async function measured(t, boundaryOptions = {}, selectedOperation = operation) {
  const outputRoot = await fs.mkdtemp(path.join(os.tmpdir(), "eal-collector-test-"));
  t.after(() => fs.rm(outputRoot, { recursive: true, force: true }));
  const { page, calls } = browserBoundary(boundaryOptions);
  const before = performance.now();
  const record = await measurePreparedCase({
    session: { page },
    operation: selectedOperation,
    config: { timeout: 120000, outputRoot },
    prepared: {
      triggerTestId: "access-submit", resultTestId: "access-result",
      resultJsonTestId: boundaryOptions.audit ? null : "access-result-json",
      previousAuditSequence: 1,
    },
    patientPseudoId,
    identity: { clients: 10, repeat: 1, clientIndex: 1, attempt: 1 },
    failureDirectory: path.join(outputRoot, "failures"),
  });
  return { record, calls, before };
}

for (const fixture of [
  { name: "JSON 500 from Fabric", status: 500, body: '{"detail":{"raw":"peer connection deadline exceeded"}}', format: "json" },
  { name: "plain-text 500 from the UI proxy", status: 500, body: "Internal Server Error", contentType: "text/plain", format: "text" },
  { name: "plain-text 503", status: 503, body: "Service Unavailable", contentType: "text/plain", format: "text" },
]) {
  test(`${fixture.name}: preserve status, body and timing without waiting for a success element`, async (t) => {
    const { record, calls, before } = await measured(t, fixture);
    assert.equal(record.success, false);
    assert.equal(record.httpStatus, fixture.status);
    assert.equal(record.httpDurationMs, 47.125);
    assert.equal(record.responseBodyText, fixture.body);
    assert.equal(record.responseBodyFormat, fixture.format);
    assert.equal(record.failureStage, "http");
    assert.equal(record.semanticValidationPerformed, false);
    assert.equal(record.latencyStop, "failure_detected");
    assert.match(record.error, new RegExp(`HTTP ${fixture.status}`));
    assert.equal(calls.resultWaits, 0);
    assert.equal(calls.clicks, 1, "failed writes must not be retried");
    assert.equal(calls.screenshots, 1);
    assert.ok(Date.parse(record.finishedAt) <= calls.screenshotStartedAt);
    assert.ok(record.uiLatencyMs <= calls.screenshotStartedMono - before + 0.001,
      "diagnostic screenshot time must not enter failure latency");
    assert.equal(record.uiOverheadMs, null);
  });
}

test("a 200 response with invalid JSON remains a protocol failure with its original body", async (t) => {
  const { record, calls } = await measured(t, { body: "not JSON", contentType: "text/plain" });
  assert.equal(record.success, false);
  assert.equal(record.httpStatus, 200);
  assert.equal(record.responseBodyText, "not JSON");
  assert.equal(record.failureStage, "response_json");
  assert.equal(calls.resultWaits, 0);
});

test("a UI timeout after HTTP 200 retains response and compact receipt evidence", async (t) => {
  const { record } = await measured(t, { uiError: new Error("result did not render") });
  assert.equal(record.success, false);
  assert.equal(record.httpStatus, 200);
  assert.equal(record.httpDurationMs, 47.125);
  assert.deepEqual(JSON.parse(record.responseBodyText), validBody);
  assert.equal(record.responseEvidence.eventType, "ACCESS_GRANTED");
  assert.equal(record.failureStage, "ui_result");
  assert.equal(record.semanticValidationPerformed, false);
});

test("a timeout before any response never invents HTTP status or response evidence", async (t) => {
  const { record } = await measured(t, { responseTimeout: true });
  assert.equal(record.success, false);
  assert.equal(record.httpStatus, null);
  assert.equal(record.httpDurationMs, null);
  assert.equal(record.responseBodyText, null);
  assert.equal(record.failureStage, "request");
  assert.match(record.error, /response deadline exceeded/);
});

test("a screenshot failure cannot replace or discard the HTTP failure", async (t) => {
  const { record } = await measured(t, { status: 500, body: "proxy failed", screenshotError: true });
  assert.equal(record.httpStatus, 500);
  assert.equal(record.responseBodyText, "proxy failed");
  assert.equal(record.screenshot, null);
  assert.match(record.error, /HTTP 500/);
});

for (const fixture of [
  { name: "body read rejects", bodyError: new Error("body unavailable") },
  { name: "request completion fails", completionError: new Error("connection reset") },
]) {
  test(`${fixture.name}: retain received status and available timing`, async (t) => {
    const { record } = await measured(t, fixture);
    assert.equal(record.success, false);
    assert.equal(record.httpStatus, 200);
    assert.equal(record.httpDurationMs, 47.125);
    assert.equal(record.responseBodyText, null);
    assert.equal(record.failureStage, "response_body");
  });
}

for (const decision of ["GRANTED", "DENIED"]) {
  test(`valid HTTP 200 ${decision} still requires rendered JSON and semantic validation`, async (t) => {
    const eventType = decision === "GRANTED" ? "ACCESS_GRANTED" : "ACCESS_DENIED";
    const body = { ...validBody, decision, receipt: { eventType, patientPseudoId } };
    const { record, calls } = await measured(t, { body: JSON.stringify(body) }, {
      ...operation, expectedDecision: decision, expectedEventType: eventType,
    });
    assert.equal(record.success, true);
    assert.equal(record.semanticCorrect, true);
    assert.equal(record.semanticValidationPerformed, true);
    assert.equal(record.failureStage, null);
    assert.equal(record.latencyStop, "rendered_result");
    assert.equal(record.responseBodyText, null);
    assert.equal(record.httpStatus, 200);
    assert.equal(calls.resultWaits, 1);
    assert.equal(calls.freshnessWaits, 1);
    assert.equal(calls.screenshots, 0);
  });
}

test("a rendered but wrong decision remains a semantic failure", async (t) => {
  const body = { ...validBody, decision: "DENIED" };
  const { record } = await measured(t, { body: JSON.stringify(body) });
  assert.equal(record.success, false);
  assert.equal(record.semanticCorrect, false);
  assert.equal(record.semanticValidationPerformed, true);
  assert.equal(record.failureStage, "semantic_validation");
  assert.equal(record.httpStatus, 200);
  assert.deepEqual(JSON.parse(record.responseBodyText), body);
});

test("audit success still waits for a fresh timeline and checks displayed event count", async (t) => {
  const events = ["PUBLISH", "CONSENT_CREATE", "ACCESS_GRANTED", "ACCESS_DENIED"];
  const body = { patientPseudoId, count: 4, receipts: events.map(() => ({})), timeline: events.map((eventType) => ({ eventType })) };
  const { record, calls } = await measured(t, { body: JSON.stringify(body), audit: true }, {
    id: "audit_timeline", workflow: "audit", method: "GET", endpointPrefix: "/audit/", expectedMinimumEvents: 4,
  });
  assert.equal(record.success, true);
  assert.equal(calls.freshnessWaits, 1);
  assert.equal(record.responseEvidence.eventCount, 4);
});

for (const body of ['{"detail":"consent setup failed"}', "Internal Server Error"]) {
  test(`untimed consent setup preserves its HTTP 500 evidence (${body.startsWith("{") ? "JSON" : "text"})`, async () => {
    const { page, calls } = browserBoundary({ status: 500, body });
    await assert.rejects(untimedUiAction({
      page, operation, patientPseudoId, triggerTestId: "consent-submit",
      resultTestId: "consent-result", timeout: 120000,
    }), (error) => {
      assert.match(error.message, /Untimed UI setup failed: HTTP 500/);
      assert.equal(error.uiEvidence.httpStatus, 500);
      assert.equal(error.uiEvidence.httpDurationMs, 47.125);
      assert.equal(error.uiEvidence.responseBodyText, body);
      assert.equal(error.uiEvidence.patientPseudoId, patientPseudoId);
      return true;
    });
    assert.equal(calls.resultWaits, 0);
    assert.equal(calls.clicks, 1);
  });
}

test("successful untimed setup still waits for the visible result", async () => {
  const { page, calls } = browserBoundary();
  const body = await untimedUiAction({
    page, operation, patientPseudoId, triggerTestId: "consent-submit",
    resultTestId: "consent-result", timeout: 120000,
  });
  assert.deepEqual(body, validBody);
  assert.equal(calls.resultWaits, 1);
});
