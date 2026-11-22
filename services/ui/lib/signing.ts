import { apiGet, apiPost, ApiError, AuthenticationError } from "./api";
import { getStoredSession, type SessionUser } from "./session";
let signingKey: CryptoKey | null = null;
let signingActor = "";
let signingPublic = "";
let keyEpoch = 0;
export const SIGNING_CHANGED = "eal-signing-changed";
const KEY_LIMIT = 65536;
const ITERATIONS = 600000;
type KeyPackage = {
  schema: "EAL_CLIENT_KEY_V1"; actorId: string; iterations: number;
  publicKeySPKI: string; salt: string; iv: string; ciphertext: string;
};
function decode(value: string): ArrayBuffer {
  const raw = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0)).buffer as ArrayBuffer;
}
function encode(value: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(value))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function notify() { if (typeof window !== "undefined") window.dispatchEvent(new Event(SIGNING_CHANGED)); }
export function clearSigningKey() { ++keyEpoch; signingKey = null; signingActor = ""; signingPublic = ""; notify(); }
export function signingStatus(user?: SessionUser) {
  return !!user && !!signingKey && user.actorId === signingActor && user.publicKeySPKI === signingPublic;
}
function parsePackage(raw: string, user: SessionUser): KeyPackage {
  if (raw.length > KEY_LIMIT) throw new Error("Signing package is too large.");
  const pack = JSON.parse(raw) as KeyPackage;
  if (pack.schema !== "EAL_CLIENT_KEY_V1" || pack.iterations !== ITERATIONS || pack.actorId !== user.actorId || pack.publicKeySPKI !== user.publicKeySPKI) throw new Error("Signing key package does not match this account.");
  return pack;
}
function rememberedName(user: SessionUser) { return "eal_encrypted_signer:" + user.actorId; }
export function rememberedSigningPackage(user: SessionUser): string | null {
  try {
    const raw = window.localStorage.getItem(rememberedName(user));
    if (raw) parsePackage(raw, user);
    return raw;
  } catch { return null; }
}
export function forgetSigningDevice(user: SessionUser) {
  window.localStorage.removeItem(rememberedName(user));
  clearSigningKey();
}
export function takeActivationPackage(): string | null {
  const match = /^#eal-activate=([A-Za-z0-9_-]+)$/.exec(window.location.hash);
  if (!match) return null;
  const fragment = match[1];
  window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  if (fragment.length >= KEY_LIMIT) throw new Error("Invalid activation package.");
  return new TextDecoder("utf-8", { fatal: true }).decode(decode(fragment));
}
async function wrappingKey(password: string, salt: ArrayBuffer, usage: "encrypt" | "decrypt") {
  const passwordKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS }, passwordKey, { name: "AES-GCM", length: 256 }, false, [usage]);
}
export async function unlockSigningKey(raw: string, password: string, user: SessionUser, rememberWith?: string) {
  clearSigningKey();
  const turn = keyEpoch;
  const pack = parsePackage(raw, user);
  const aad = new TextEncoder().encode(pack.actorId);
  const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decode(pack.iv), additionalData: aad },
    await wrappingKey(password, decode(pack.salt), "decrypt"), decode(pack.ciphertext));
  try {
    const key = await crypto.subtle.importKey("pkcs8", bytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey("spki", decode(user.publicKeySPKI), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, challenge);
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signature, challenge)) throw new Error("Private key mismatch.");
    if (rememberWith) {
      const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad },
        await wrappingKey(rememberWith, salt.buffer, "encrypt"), bytes);
      if (turn !== keyEpoch) throw new Error("Device activation was interrupted.");
      window.localStorage.setItem(rememberedName(user), JSON.stringify({
        schema: pack.schema, actorId: pack.actorId, publicKeySPKI: pack.publicKeySPKI, iterations: ITERATIONS,
        salt: encode(salt.buffer), iv: encode(iv.buffer), ciphertext: encode(ciphertext),
      }));
    }
    if (turn !== keyEpoch) throw new Error("Device activation was interrupted.");
    signingKey = key; signingActor = user.actorId; signingPublic = user.publicKeySPKI; notify();
  } finally { new Uint8Array(bytes).fill(0); }
}
function pendingKey() { return "eal_pending_" + (getStoredSession()?.user.actorId ?? ""); }
export function getPendingReceipt() { return typeof window === "undefined" ? null : sessionStorage.getItem(pendingKey()); }
export class UnknownCommitError extends Error {
  constructor(public receiptId: string) { super("Commit outcome is unknown. Check the existing receipt before starting another request."); }
}
export async function submitSignedAction(route: string, operation: string, patient: string, parameters: Record<string, unknown>) {
  const user = getStoredSession()?.user;
  if (!user || !signingKey || !signingStatus(user)) throw new Error("Enable signing on this device first.");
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
