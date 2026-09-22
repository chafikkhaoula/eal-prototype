# EAL browser-mediated workflow evaluation

## Purpose

This protocol measures the EAL application as a user experiences it. Every measured operation is initiated by a Chromium browser interacting with the rendered `/publish`, `/consent`, `/access`, or `/audit` page. The `/benchmark/run` endpoint is not used.

The primary metric is `uiLatencyMs`: monotonic elapsed time immediately before the submit-button click until the corresponding result is rendered and visible. The collector also records the HTTP resource timing exposed by Playwright, calculates UI overhead, validates the displayed JSON where available, and checks workflow-specific receipt semantics.

This is an end-to-end user-perceived measurement. It includes browser event handling, HTTP transport, API processing, FHIR/IPFS/Fabric work required by the selected workflow, response parsing, and React rendering. It must not be described as pure chaincode latency or pure backend latency.

References:

- Playwright actionability and automatic waiting: <https://playwright.dev/docs/actionability>
- Playwright isolated browser contexts: <https://playwright.dev/docs/browser-contexts>
- Playwright network and request timing APIs: <https://playwright.dev/docs/api/class-request#request-timing>
- W3C High Resolution Time: <https://www.w3.org/TR/hr-time-3/>

## Frozen matrix

- 13 visible UI scenarios.
- Client levels: 1, 5, and 10 isolated browser contexts.
- One warm-up batch per condition. The batch contains one interaction per client.
- 30 measured interactions per repeat and condition.
- Three independent repeats.
- 39 measured conditions.
- 3,510 measured UI interactions.
- 208 warm-up UI interactions.

The protocol definition is `scripts/experiments/eal-ui-workflow-protocol.json`.
The UI image installs the exact dependency graph from `package-lock.json` with
`npm ci`, so rebuilding the measurement interface does not silently resolve a
different set of package versions.

## Workflows

### Publish

The collector exercises observation publication in synchronous and asynchronous modes, each with and without HAPI FHIR submission. It also publishes a valid synthetic PDF document with and without HAPI FHIR submission.

Synchronous latency ends when the committed receipt is rendered. Asynchronous latency ends when the queue acknowledgement is rendered. These values have different completion semantics and must be reported in separate rows. Queue flushing is a post-condition maintenance action and is excluded from asynchronous UI latency.

### Consent

The collector creates, updates, and revokes policies through the consent page. Update and revoke prerequisites are created through the UI outside the timed interval. Patient pseudonyms are unique, synthetic values.

### Access

The collector measures one granted decision and two denied decisions: unauthorized organization and purpose mismatch. Active policies are created through the consent UI before the timed access interaction. Decision and receipt creation remain atomic in the application workflow.

### Audit

The collector first creates a small synthetic evidence chain through the publish, consent, and access pages. It then measures only the audit-page request and rendering interval. The returned timeline must contain at least four events and the UI event count must match the API response observed by the browser.

## Isolation and timing

Each concurrent client uses its own Playwright `BrowserContext`, page, local storage, and authenticated role session. Login, page navigation, state seeding, and asynchronous queue flushing are excluded from measured latency. A condition starts only after every client page is loaded and its form is ready.

For each interaction the collector stores:

- UTC start and finish timestamps;
- UI latency;
- HTTP duration from browser request timing when available;
- UI overhead (`uiLatencyMs - httpDurationMs`);
- HTTP status;
- semantic correctness result;
- patient pseudonym;
- receipt ID, event type, decision, policy version, bundle CID, and file CID when applicable;
- failure message and screenshot path when applicable.

## Correctness rules

A case passes only when the browser receives a successful response, the expected result is visible, the displayed JSON matches the response for pages exposing raw JSON, and workflow-specific invariants hold. Examples include a non-empty bundle CID for publication, `CONSENT_CREATE`/`CONSENT_UPDATE`/`CONSENT_REVOKE` for policy operations, and the expected `GRANTED` or `DENIED` access decision.

## Installation

From `services/ui`:

```bash
npm ci
npx playwright install chromium
```

The Chromium installation command follows the official Playwright browser-management workflow: <https://playwright.dev/docs/browsers>.

## Smoke collection

With EAL running on ports 3000 and 8000:

```bash
cd services/ui
npm run collect:ui:smoke -- \
  --allow-dirty \
  --output-root /mnt/c/Users/khcha/Downloads/eal-ui-smoke
```

Smoke mode runs every scenario once with one browser client. It is a functional validation, not a manuscript dataset.

## Full collection

```bash
cd services/ui
npm run collect:ui:full -- \
  --output-root /mnt/c/Users/khcha/Downloads/eal-ui-final
```

The full command refuses a dirty Git worktree unless `--allow-dirty` is explicitly provided.

## Evidence outputs

The output directory contains:

- `RUN_METADATA.json`;
- `PROTOCOL.json`;
- `ENVIRONMENT.json`;
- `UI_WORKFLOW_OBSERVATIONS.json` and `.csv`;
- `UI_WORKFLOW_SUMMARIES.json` and `.csv`;
- per-condition and per-repeat records;
- screenshots and Playwright traces for failed repeats;
- `EVIDENCE_MANIFEST.sha256`.

The collector preserves failures rather than deleting partial evidence. A non-zero exit code means at least one measured case or protocol invariant failed.
