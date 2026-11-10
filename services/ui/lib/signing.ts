import { apiGet, apiPost, ApiError, AuthenticationError } from "./api";
import { getStoredSession, type SessionUser } from "./session";
let signingKey: CryptoKey | null = null;
let signingActor = "";
function decode(value: string): ArrayBuffer {
  const raw = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0)).buffer as ArrayBuffer;
}
function encode(value: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(value))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
export function clearSigningKey() { signingKey = null; signingActor = ""; }
export async function unlockSigningKey(raw: string, password: string, user: SessionUser) {
  clearSigningKey();
  const pack = JSON.parse(raw);
  if (pack.schema !== "EAL_CLIENT_KEY_V1" || pack.iterations !== 600000 || pack.actorId !== user.actorId || pack.publicKeySPKI !== user.publicKeySPKI) throw new Error("Signing key package does not match this account.");
  const passwordKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const wrappingKey = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: decode(pack.salt), iterations: 600000 }, passwordKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decode(pack.iv), additionalData: new TextEncoder().encode(pack.actorId) }, wrappingKey, decode(pack.ciphertext));
  const key = await crypto.subtle.importKey("pkcs8", bytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const publicKey = await crypto.subtle.importKey("spki", decode(user.publicKeySPKI), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, challenge);
  if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signature, challenge)) throw new Error("Private key mismatch.");
  signingKey = key; signingActor = user.actorId;
}
function pendingKey() { return "eal_pending_" + (getStoredSession()?.user.actorId ?? ""); }
export function getPendingReceipt() { return typeof window === "undefined" ? null : sessionStorage.getItem(pendingKey()); }
export class UnknownCommitError extends Error {
  constructor(public receiptId: string) { super("Commit outcome is unknown. Check the existing receipt before starting another request."); }
}
export async function submitSignedAction(route: string, operation: string, patient: string, parameters: Record<string, unknown>) {
  const user = getStoredSession()?.user;
  if (!user || !signingKey || signingActor !== user.actorId) throw new Error("Unlock your signing key first.");
  const unresolved = getPendingReceipt(); if (unresolved) throw new UnknownCommitError(unresolved);
  const now = Date.now() - 5000;
  const request = { schema: "EAL_SIGNED_REQUEST_V1", actorId: user.actorId, operation, requestId: crypto.randomUUID(),
    issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 240000).toISOString(), patientPseudoId: patient, profileVersion: user.profileVersion, parameters };
  const body = JSON.stringify(request);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingKey, new TextEncoder().encode("EAL_SIGNED_REQUEST_V1\n" + body));
  if (signature.byteLength !== 64) throw new Error("Unsupported ECDSA encoding.");
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(user.actorId + "\0" + request.requestId));
  const id = "signed-" + [...new Uint8Array(hash)].map(v => v.toString(16).padStart(2, "0")).join("");
  const storageKey = pendingKey(); sessionStorage.setItem(storageKey, id);
  try {
    const result = await apiPost<Record<string, unknown>>(route, { body, signature: encode(signature) });
    if (result.status !== "committed" || result.receiptId !== id) throw new UnknownCommitError(id);
    sessionStorage.removeItem(storageKey); return result;
  } catch (error) {
    const detail = error instanceof ApiError ? (error.data as { detail?: { requestSent?: boolean } })?.detail : undefined;
    if (error instanceof AuthenticationError || (error instanceof ApiError && ([400, 403, 404, 409, 422].includes(error.status) || detail?.requestSent === false))) {
      sessionStorage.removeItem(storageKey); throw error;
    }
    throw new UnknownCommitError(id);
  }
}
export async function reconcilePending() {
  const id = getPendingReceipt(); if (!id) throw new Error("No unresolved request.");
  const result = await apiGet<Record<string, unknown>>("/requests/" + encodeURIComponent(id));
  if (result.status === "committed" && result.receiptId === id) sessionStorage.removeItem(pendingKey());
  return result;
}
