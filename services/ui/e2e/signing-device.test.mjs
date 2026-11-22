import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createCipheriv, generateKeyPairSync, pbkdf2Sync, randomBytes, webcrypto } from "node:crypto";
import ts from "typescript";

const source = readFileSync(new URL("../lib/signing.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, { compilerOptions: {
  module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
} }).outputText;

test("activation verifies the enrolled key and pairs it under the current login password", async () => {
  const oldPassword = "initial-signing-password", loginPassword = "rotated-account-password";
  const actorId = "test-actor";
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const publicKeySPKI = publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const salt = randomBytes(16), iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", pbkdf2Sync(oldPassword, salt, 600000, 32, "sha256"), iv);
  cipher.setAAD(Buffer.from(actorId));
  const unwrapped = privateKey.export({ type: "pkcs8", format: "der" });
  const ciphertext = Buffer.concat([cipher.update(unwrapped), cipher.final(), cipher.getAuthTag()]);
  const packageRaw = JSON.stringify({ schema: "EAL_CLIENT_KEY_V1", actorId, publicKeySPKI, iterations: 600000,
    salt: salt.toString("base64url"), iv: iv.toString("base64url"), ciphertext: ciphertext.toString("base64url") });
  const user = { actorId, publicKeySPKI };
  const storage = new Map();
  let currentActor = user, replaced;
  const win = { location: { hash: "#eal-activate=" + Buffer.from(packageRaw).toString("base64url"),
    pathname: "/login", search: "?activate=1" },
    history: { replaceState: (_state, _unused, url) => { replaced = url; } },
    localStorage: {
      getItem: key => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: key => storage.delete(key),
    },
    dispatchEvent() { },
  };
  const mod = { exports: {} };
  new Function("require", "module", "exports", "window", "crypto", compiled)(
    name => name === "./session" ? { getStoredSession: () => ({ user: currentActor }) } : {},
    mod, mod.exports, win, webcrypto,
  );
  const signing = mod.exports;
  const activation = signing.takeActivationPackage();
  assert.equal(activation, packageRaw);
  assert.equal(replaced, "/login?activate=1");
  currentActor = { ...user, actorId: "wrong-actor" };
  await assert.rejects(signing.unlockSigningKey(activation, oldPassword, currentActor, loginPassword), /does not match/);
  assert.equal(storage.size, 0);
  currentActor = user;
  await signing.unlockSigningKey(activation, oldPassword, user, loginPassword);
  assert.equal(signing.signingStatus(user), true);
  const remembered = signing.rememberedSigningPackage(user);
  assert.ok(remembered);
  assert.notEqual(remembered, packageRaw);
  assert.doesNotMatch(remembered, /initial-signing-password|rotated-account-password/);
  assert.ok(!remembered.includes(unwrapped.toString("base64url")));
  signing.clearSigningKey();
  assert.equal(signing.signingStatus(user), false);
  await assert.rejects(signing.unlockSigningKey(remembered, oldPassword, user));
  await signing.unlockSigningKey(remembered, loginPassword, user);
  assert.equal(signing.signingStatus(user), true);
  assert.equal(signing.signingStatus({ ...user, publicKeySPKI: "rotated-key" }), false);
  signing.forgetSigningDevice(user);
  assert.equal(signing.signingStatus(user), false);
  assert.equal(signing.rememberedSigningPackage(user), null);
});
