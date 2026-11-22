// Real rendered UI and WebCrypto with a stubbed API. No live Fabric transactions.
import test from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createCipheriv, createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, verify } from "node:crypto";
const base = process.env.EAL_UI_TEST_URL ?? "http://127.0.0.1:3100";
const b64 = bytes => Buffer.from(bytes).toString("base64url");

async function fixture(run, { paired = false } = {}) {
  const browser = await chromium.launch({ ...(process.env.EAL_BROWSER_EXECUTABLE ? { executablePath: process.env.EAL_BROWSER_EXECUTABLE } : {}), args: ["--no-sandbox"] });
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
      if (path.startsWith("/access/workspace/")) return respond({ policyStatus: "saved", contentDeliveryEnabled: false, publications: [{ id: "pub-file", resourceType: "DocumentReference", parts: ["file"], publishedAt: "2026-11-21T12:00:00Z" }] });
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
        lastReceipt = { status: "committed", receiptId: id, decision: body.operation === "ACCESS_EVALUATE" ? "GRANTED" : body.operation === "CONSENT_REVOKE" ? "REVOKED" : "CREATED", receipt: { patientPseudoId: "browser-patient", policyVersion: String(policyVersion) } };
        if (loseNext) { loseNext = false; return respond({ detail: { code: "outcome_unknown", receiptId: id } }, 503); }
        return respond(lastReceipt);
      }
      return respond({ detail: "Unexpected fixture route " + path }, 404);
    } catch (error) { errors.push(error); return respond({ detail: "Fixture assertion failed" }, 500); }
  });
  async function unlock(wrongFirst = false) {
    await page.getByLabel("Signing key file").setInputFiles({ name: "actor.eal-key.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(pack)) });
    if (wrongFirst) {
      await page.getByLabel("Key password").fill("wrong"); await page.getByRole("button", { name: "Unlock signing key", exact: true }).click();
      await page.getByText("Unable to unlock this account's signing key.", { exact: false }).waitFor();
    }
    await page.getByLabel("Key password").fill(password); await page.getByRole("button", { name: "Unlock signing key", exact: true }).click();
    await page.getByRole("heading", { name: "Signing ready" }).waitFor();
  }
  try {
    await page.goto(base + "/login"); await page.getByTestId("login-username").fill(actor); await page.getByTestId("login-password").fill(password);
    await page.getByTestId("login-submit").click(); await page.waitForURL("**/publish"); assert.equal(await page.getByRole("link", { name: /benchmark/i }).count(), 0);
    await run({ page, unlock, submissions, pack, actor, password, loseReply: () => { loseNext = true; } }); assert.deepEqual(errors, []);
    const storage = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
    assert.equal(storage.includes("ciphertext"), paired);
    assert.ok(!storage.includes(password), "Plaintext password must not persist in browser storage");
  } finally { await browser.close(); }
}

test("browser signs selected publication and reconciles a lost reply after reload", { timeout: 90000 }, () => fixture(async ({ page, unlock, submissions, loseReply }) => {
  await page.goto(base + "/access"); await page.getByLabel("Published record").selectOption("pub-file");
  await page.getByText("Requesting as").waitFor(); await unlock(true); loseReply();
  await page.getByRole("button", { name: "Request access" }).click(); await page.getByText("Outcome unknown. Existing receipt:", { exact: false }).waitFor();
  assert.deepEqual(submissions[0].parameters, { publishReceiptId: "pub-file", targetPart: "file", purpose: "treatment" });
  await page.reload(); await page.getByRole("button", { name: "Check existing request" }).click(); await page.getByRole("heading", { name: "Access granted" }).waitFor();
  assert.equal(submissions.length, 1);
}));
test("browser signs policy version and advances it before revocation", { timeout: 90000 }, () => fixture(async ({ page, unlock, submissions }) => {
  await page.goto(base + "/consent"); await page.getByText("No rule saved · version 0", { exact: true }).waitFor(); await unlock();
  await page.getByRole("checkbox", { name: "org-A", exact: true }).check();
  await page.getByRole("button", { name: "Save sharing rule" }).click(); await page.getByText("Rule saved · version 1", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Revoke sharing", exact: true }).click(); await page.getByText("Sharing revoked · version 2", { exact: true }).waitFor();
  assert.equal(submissions[0].parameters.expectedVersion, 0); assert.deepEqual(submissions[1].parameters, { expectedVersion: 1 });
}));
test("async publication is pending until a queried commitment", { timeout: 90000 }, () => fixture(async ({ page }) => {
  await page.getByTestId("publish-observation-mode").selectOption("async"); await page.getByTestId("publish-observation-submit").click();
  await page.getByText("Receipt pending", { exact: true }).waitFor(); assert.equal(await page.getByText("Publication committed", { exact: true }).count(), 0);
  await page.getByRole("button", { name: "Check receipt status" }).click(); await page.getByText("Publication committed", { exact: true }).waitFor();
}));

test("activation lets a returning user sign without a key file on the same device", { timeout: 90000 }, () => fixture(async ({ page, pack, actor, password }) => {
  async function login() {
    await page.getByTestId("login-username").fill(actor);
    await page.getByTestId("login-password").fill(password);
    await page.getByTestId("login-submit").click();
    await page.waitForURL("**/publish");
  }
  const fragment = Buffer.from(JSON.stringify(pack)).toString("base64url");
  await page.goto(base + "/login?activate=1#eal-activate=" + fragment);
  await page.getByRole("heading", { name: "Activate this device" }).waitFor();
  await page.getByRole("checkbox", { name: "Remember this device for future sign-ins" }).check();
  await login();
  await page.getByRole("link", { name: /^Consent\b/ }).click();
  await page.getByRole("heading", { name: "Signing ready" }).waitFor();
  await page.getByRole("button", { name: "Log out" }).click();
  await page.waitForURL("**/login");
  await login();
  await page.getByRole("link", { name: /^Consent\b/ }).click();
  await page.getByRole("heading", { name: "Signing ready" }).waitFor();
  assert.equal(await page.getByLabel("Signing key file").count(), 0);
}, { paired: true }));
