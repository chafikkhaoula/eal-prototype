// Real rendered UI and WebCrypto with a stubbed API. No live Fabric transactions.
import test from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createCipheriv, createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, verify } from "node:crypto";
const base = process.env.EAL_UI_TEST_URL ?? "http://127.0.0.1:3100";
const b64 = bytes => Buffer.from(bytes).toString("base64url");

async function fixture(run, { paired = false } = {}) {
  const browser = await chromium.launch({ ...(process.env.EAL_BROWSER_EXECUTABLE ? { executablePath: process.env.EAL_BROWSER_EXECUTABLE } : {}), args: ["--no-sandbox", "--disable-dev-shm-usage"] });
  const context = await browser.newContext(); const page = await context.newPage();
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const actor = "browser-operator", password = "isolated-test-password";
  const publicKeySPKI = b64(publicKey.export({ type: "spki", format: "der" }));
  const user = { username: actor, actorId: actor, organization: "org-A", role: "Admin", patients: ["browser-patient"],
    profileVersion: "eal-ig-lite-1.0.0", publicKeySPKI, allowedPages: ["/publish", "/consent", "/access", "/audit"] };
  const salt = randomBytes(16), iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", pbkdf2Sync(password, salt, 600000, 32, "sha256"), iv); cipher.setAAD(Buffer.from(actor));
  const encrypted = Buffer.concat([cipher.update(privateKey.export({ type: "pkcs8", format: "der" })), cipher.final(), cipher.getAuthTag()]);
  const pack = { schema: "EAL_CLIENT_KEY_V1", actorId: actor, publicKeySPKI, iterations: 600000, salt: b64(salt), iv: b64(iv), ciphertext: b64(encrypted) };
  const submissions = [], errors = []; let policyVersion = 0, loseNext = false, lastReceipt, policy = null;
  await page.route("**/backend/**", async route => {
    const request = route.request(), path = new URL(request.url()).pathname.replace("/backend", "");
    const respond = (body, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    try {
      if (path === "/auth/login") { assert.equal(request.postDataJSON().password, password); return respond({ token: "isolated-session", user }); }
      assert.equal(request.headers().authorization, "Bearer isolated-session");
      if (path === "/auth/me") return respond({ user });
      if (path.startsWith("/access/workspace/")) return respond({ policyStatus: "saved", contentDeliveryEnabled: true, publications: [{ id: "pub-file", resourceType: "DocumentReference", parts: ["file"], publishedAt: "2026-11-21T12:00:00Z" }] });
      if (/^\/access\/receipts\/signed-[0-9a-f]{64}\/content$/.test(path)) {
        assert.ok(path.includes(lastReceipt.receiptId));
        return route.fulfill({ status: 200, contentType: "application/pdf", headers: {
          "content-disposition": 'attachment; filename="eal-publication.pdf"',
        }, body: "%PDF-1.5 isolated test content" });
      }
      if (path.startsWith("/audit/")) return respond({
        patientPseudoId: "browser-patient", count: 1, timeline: [{
          id: "private-receipt-id", timestamp: "2026-11-21T12:00:00Z", eventType: "PUBLISH", kind: "publish",
          validationPassed: true, resourceType: "DocumentReference", actorOrg: "org-A",
          traceability: { fileCID: "private-cid-value" }, summary: "CID and raw JSON",
        }],
      });
      if (path.startsWith("/verify-receipt/")) return respond({ verificationStatus: "MATCH", cid: "private-cid-value" });
      if (path.startsWith("/consent/active/")) return respond({ version: policyVersion, policy, requestingOrganizations: ["org-A", "org-B"] });
      if (path.startsWith("/requests/")) return respond(lastReceipt);
      if (path.startsWith("/queue/receipts/")) return respond({ receiptId: "queued-1", status: "committed" });
      if (path === "/publish-event-async") return respond({ status: "pending", mode: "async", validationPassed: true, queuedReceipt: { id: "queued-1" }, bundleCID: "published-cid" });
      if (["/access-request", "/consent", "/consent/revoke"].includes(path)) {
        const envelope = request.postDataJSON();
        assert.ok(verify("sha256", Buffer.from("EAL_SIGNED_REQUEST_V1\n" + envelope.body), { key: publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(envelope.signature, "base64url")));
        const body = JSON.parse(envelope.body); assert.equal(body.actorId, actor); assert.equal(body.patientPseudoId, "browser-patient");
        const id = "signed-" + createHash("sha256").update(actor + "\0" + body.requestId).digest("hex"); submissions.push(body);
        if (body.operation === "CONSENT_UPSERT") { policyVersion++; policy = body.parameters; }
        if (body.operation === "CONSENT_REVOKE") { policyVersion++; policy = { ...policy, enabled: false }; }
        const allowed = body.parameters.purpose === "treatment";
        lastReceipt = { status: "committed", receiptId: id,
          decision: body.operation === "ACCESS_EVALUATE" ? (allowed ? "GRANTED" : "DENIED")
            : body.operation === "CONSENT_REVOKE" ? "REVOKED" : "CREATED",
          reason: body.operation === "ACCESS_EVALUATE" ? (allowed ? "Allowed by policy" : "Purpose not allowed") : undefined,
          receipt: { patientPseudoId: "browser-patient", policyVersion: String(policyVersion) } };

        if (loseNext) { loseNext = false; return respond({ detail: { code: "outcome_unknown", receiptId: id } }, 503); }
        return respond(lastReceipt);
      }
      return respond({ detail: "Unexpected fixture route " + path }, 404);
    } catch (error) { errors.push(error); return respond({ detail: "Fixture assertion failed" }, 500); }
  });
  async function login(activation = false, remember = false) {
    const fragment = b64(Buffer.from(JSON.stringify(pack)));
    await page.goto(base + (activation ? "/login?activate=1#eal-activate=" + fragment : "/login"));
    if (activation) {
      await page.getByRole("heading", { name: "Set up this device" }).waitFor();
      if (remember) await page.getByRole("checkbox", { name: "Remember this device for future sign-ins" }).check();
    }
    await page.getByTestId("login-username").fill(actor);
    await page.getByTestId("login-password").fill(password);
    await page.getByTestId("login-submit").click();
    await page.waitForURL("**/publish");
  }
  try {
    await login(true, paired);
    assert.equal(await page.getByRole("link", { name: /benchmark/i }).count(), 0);
    await run({ page, login, submissions, loseReply: () => { loseNext = true; } });
    assert.deepEqual(errors, []);
    const storage = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
    assert.equal(storage.includes("ciphertext"), paired);
    assert.ok(!storage.includes(password), "Plaintext password must not persist in browser storage");
  } finally { await browser.close(); }
}

test("request the selected file, reconcile a lost reply and download the approved record", { timeout: 90000 }, () => fixture(async ({ page, submissions, loseReply }) => {
  await page.getByRole("link", { name: /^Access/ }).click();
  await page.getByLabel("Published record").selectOption("pub-file");
  assert.equal(await page.getByLabel("Signing key file").count(), 0);
  loseReply();
  await page.getByRole("button", { name: "Request access", exact: true }).click();
  await page.getByRole("heading", { name: "Confirming your request" }).waitFor();
  assert.deepEqual(submissions[0].parameters, { publishReceiptId: "pub-file", targetPart: "file", purpose: "treatment" });
  await page.reload();
  await page.getByRole("button", { name: "Check status" }).click();
  await page.getByRole("heading", { name: "Access granted" }).waitFor();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download approved record" }).click();
  assert.equal((await download).suggestedFilename(), "eal-publication.pdf");
  assert.equal(submissions.length, 1);
  assert.ok(!(await page.locator("main").innerText()).includes("signed-"));
}));

test("a refused request explains why and does not offer a download", { timeout: 90000 }, () => fixture(async ({ page }) => {
  await page.getByRole("link", { name: /^Access/ }).click();
  await page.getByLabel("Published record").selectOption("pub-file");
  await page.getByLabel("Why do you need access?").selectOption("second-opinion");
  await page.getByRole("button", { name: "Request access", exact: true }).click();
  await page.getByRole("heading", { name: "Access denied" }).waitFor();
  await page.getByText("The sharing rule does not cover the selected purpose.").waitFor();
  assert.equal(await page.getByRole("button", { name: "Download approved record" }).count(), 0);
}));

test("save and revoke a sharing rule with the correct hidden policy versions", { timeout: 90000 }, () => fixture(async ({ page, submissions }) => {
  await page.getByRole("link", { name: /^Consent/ }).click();
  await page.getByText("No sharing rule yet", { exact: true }).waitFor();
  await page.getByRole("checkbox", { name: "org-A", exact: true }).check();
  await page.getByRole("button", { name: "Save sharing rule" }).click();
  await page.getByRole("heading", { name: "Sharing rule saved" }).waitFor();
  await page.getByRole("button", { name: "Revoke sharing", exact: true }).click();
  await page.getByRole("heading", { name: "Sharing revoked" }).waitFor();
  assert.equal(submissions[0].parameters.expectedVersion, 0);
  assert.deepEqual(submissions[1].parameters, { expectedVersion: 1 });
}));

test("asynchronous publication reports pending until commitment and hides the storage ID", { timeout: 90000 }, () => fixture(async ({ page }) => {
  await page.getByLabel(/Measured value/).fill("98");
  await page.getByText("Optional patient and delivery details").click();
  await page.getByTestId("publish-observation-mode").selectOption("async");
  await page.getByTestId("publish-observation-submit").click();
  await page.getByRole("heading", { name: "Publication pending", exact: true }).waitFor();
  assert.equal(await page.getByRole("heading", { name: "Record published", exact: true }).count(), 0);
  await page.getByRole("button", { name: "Check status" }).click();
  await page.getByRole("heading", { name: "Record published", exact: true }).waitFor();
  assert.ok(!(await page.getByTestId("publish-result").innerText()).includes("published-cid"));
}));

test("returning user only needs ordinary login on a remembered browser", { timeout: 90000 }, () => fixture(async ({ page, login }) => {
  await page.getByRole("button", { name: "Log out" }).click();
  await page.waitForURL("**/login");
  await login();
  await page.getByRole("link", { name: /^Consent/ }).click();
  await page.getByRole("checkbox", { name: "org-A", exact: true }).check();
  await page.getByRole("button", { name: "Save sharing rule" }).click();
  await page.getByRole("heading", { name: "Sharing rule saved" }).waitFor();
  assert.equal(await page.getByLabel("Device confirmation").count(), 0);
}, { paired: true }));

test("audit presents patient activity and integrity without technical IDs", { timeout: 90000 }, () => fixture(async ({ page }) => {
  await page.getByRole("link", { name: /^Audit/ }).click();
  await page.getByRole("button", { name: "View activity" }).click();
  await page.getByRole("rowheader", { name: "Record published" }).waitFor();
  await page.getByRole("button", { name: "Check integrity" }).click();
  await page.getByText("Integrity confirmed").waitFor();
  const output = await page.getByTestId("audit-result").innerText();
  assert.doesNotMatch(output, /private-receipt-id|private-cid-value|raw JSON/);
}));
