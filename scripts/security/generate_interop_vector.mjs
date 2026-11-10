// Public test vector only. The ephemeral WebCrypto private key is not exported.
import { webcrypto } from "node:crypto";
import { writeFile } from "node:fs/promises";
const key = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const body = JSON.stringify({ schema: "EAL_SIGNED_REQUEST_V1", actorId: "browser-user", operation: "ACCESS_EVALUATE",
  requestId: "webcrypto-vector-1", issuedAt: "2026-11-10T12:00:00.000Z", expiresAt: "2026-11-10T12:04:00.000Z",
  patientPseudoId: "p-interop-é", profileVersion: "eal-ig-lite-1.0.0",
  parameters: { publishReceiptId: "published", targetPart: "bundle", purpose: "treatment" } });
const publicKeySPKI = Buffer.from(await webcrypto.subtle.exportKey("spki", key.publicKey)).toString("base64url");
const signature = Buffer.from(await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey,
  new TextEncoder().encode("EAL_SIGNED_REQUEST_V1\n" + body))).toString("base64url");
if (!process.argv[2]) throw new Error("Supply a new public vector path");
await writeFile(process.argv[2], JSON.stringify({ origin: "Node WebCrypto P-256/SHA-256, raw P1363 signature", publicKeySPKI, body, signature }, null, 2) + "\n", { flag: "wx" });
