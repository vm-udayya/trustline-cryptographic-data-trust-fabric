/**
 * TRUSTLINE cryptographic core.
 *
 * Browser-native Web Crypto only — no server trust required to verify.
 *  - Hashing:    SHA-256
 *  - Signing:    ECDSA P-256 with SHA-256
 *  - Private key: non-extractable, persisted as a CryptoKey in IndexedDB
 *  - Manifest:   canonical JSON (recursively sorted keys, no whitespace)
 *  - Provenance: hash-linked, individually signed events
 *  - Checkpoint: Merkle root over event hashes, signed
 *
 * Honest limitation: a non-extractable browser key is not automatically
 * hardware-backed. A compromised browser origin can still ask the key to
 * sign. TRUSTLINE proves integrity and signer-key possession; it does not
 * claim hardware-level key protection.
 */

export type AssetKind = "document" | "image" | "json" | "software" | "ai-output" | "other";

export interface Manifest {
  schema: "trustline.manifest/1";
  assetId: string;
  name: string;
  kind: AssetKind;
  mediaType: string;
  sizeBytes: number;
  sha256: string;
  registeredAt: string;
  signerKeyId: string;
}

export interface ProvenanceEvent {
  schema: "trustline.event/1";
  assetId: string;
  seq: number;
  type: "registered" | "transferred" | "verified" | "exported" | "note";
  detail: string;
  at: string;
  prevEventHash: string | null;
  signerKeyId: string;
}

export interface Signed<T> {
  payload: T;
  /** base64url ECDSA signature over canonical JSON of payload */
  signature: string;
}

export interface Checkpoint {
  schema: "trustline.checkpoint/1";
  assetId: string;
  eventCount: number;
  merkleRoot: string;
  at: string;
  signerKeyId: string;
}

export interface Evidence {
  schema: "trustline.evidence/1";
  exportedAt: string;
  manifest: Signed<Manifest>;
  events: Signed<ProvenanceEvent>[];
  checkpoint: Signed<Checkpoint>;
  signer: {
    keyId: string;
    algorithm: "ECDSA-P256-SHA256";
    /** SPKI public key, base64url */
    publicKeySpki: string;
  };
}

export interface CheckResult {
  name: string;
  ok: boolean;
  detail: string;
}

/* ---------------- encoding helpers ---------------- */

const enc = new TextEncoder();

export function bytesToHex(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return [...view].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function bytesToBase64Url(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const b of view) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/** Canonical JSON: sorted keys at every depth, no insignificant whitespace. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export async function sha256Hex(data: ArrayBuffer | Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return bytesToHex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

export function newId(prefix: string): string {
  return `${prefix}_${bytesToHex(crypto.getRandomValues(new Uint8Array(9)))}`;
}

export function detectKind(name: string, mediaType: string): AssetKind {
  const lower = name.toLowerCase();
  if (mediaType.startsWith("image/")) return "image";
  if (mediaType === "application/json" || lower.endsWith(".json")) return "json";
  if (/\.(zip|tar|gz|tgz|whl|jar|bin|exe|dmg|deb|rpm|wasm)$/.test(lower)) return "software";
  if (/\.(pdf|docx?|xlsx?|pptx?|txt|md|csv)$/.test(lower) || mediaType.startsWith("text/")) return "document";
  return "other";
}

/* ---------------- signing identity (IndexedDB) ---------------- */

const DB_NAME = "trustline";
const STORE = "keys";
const KEY_RECORD = "signing-identity-v1";

interface StoredIdentity {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  keyId: string;
  publicKeySpki: string;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function idbGet<T>(key: string): Promise<T | undefined> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, "readonly").objectStore(STORE).get(key);
    request.onsuccess = () => resolve(request.result as T | undefined);
    request.onerror = () => reject(request.error);
  });
}

async function idbPut(key: string, value: unknown): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, "readwrite").objectStore(STORE).put(value, key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

/**
 * Load the browser signing identity, creating it on first use.
 * The private key is generated non-extractable: JavaScript in this origin
 * can ask it to sign, but can never read the key material out.
 */
export async function getSigningIdentity(): Promise<StoredIdentity> {
  const existing = await idbGet<StoredIdentity>(KEY_RECORD);
  if (existing?.privateKey && existing?.publicKey) return existing;

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // non-extractable private key
    ["sign", "verify"],
  );
  const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
  const identity: StoredIdentity = {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeySpki: bytesToBase64Url(spki),
    keyId: `key_${(await sha256Hex(spki)).slice(0, 24)}`,
  };
  await idbPut(KEY_RECORD, identity);
  return identity;
}

export async function signPayload<T>(payload: T): Promise<Signed<T>> {
  const identity = await getSigningIdentity();
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    identity.privateKey,
    enc.encode(canonicalJson(payload)),
  );
  return { payload, signature: bytesToBase64Url(signature) };
}

export async function importPublicKey(spkiBase64Url: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    base64UrlToBytes(spkiBase64Url) as BufferSource,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
}

export async function verifySigned<T>(signed: Signed<T>, publicKey: CryptoKey): Promise<boolean> {
  try {
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      base64UrlToBytes(signed.signature) as BufferSource,
      enc.encode(canonicalJson(signed.payload)),
    );
  } catch {
    return false;
  }
}

/* ---------------- Merkle tree over event hashes ---------------- */

async function hashPair(leftHex: string, rightHex: string): Promise<string> {
  return sha256Hex(`${leftHex}:${rightHex}`);
}

/** Merkle root; an odd leaf is promoted unchanged (documented, deterministic). */
export async function merkleRoot(leavesHex: string[]): Promise<string> {
  if (leavesHex.length === 0) return sha256Hex("");
  let level = [...leavesHex];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? await hashPair(level[i], level[i + 1]) : level[i]);
    }
    level = next;
  }
  return level[0];
}

export async function eventHash(event: ProvenanceEvent): Promise<string> {
  return sha256Hex(canonicalJson(event));
}

/* ---------------- register / provenance / checkpoint ---------------- */

export async function registerFile(file: File, kindOverride?: AssetKind): Promise<Evidence> {
  const identity = await getSigningIdentity();
  const bytes = await file.arrayBuffer();
  const manifest: Manifest = {
    schema: "trustline.manifest/1",
    assetId: newId("asset"),
    name: file.name,
    kind: kindOverride ?? detectKind(file.name, file.type),
    mediaType: file.type || "application/octet-stream",
    sizeBytes: file.size,
    sha256: await sha256Hex(bytes),
    registeredAt: new Date().toISOString(),
    signerKeyId: identity.keyId,
  };
  const event: ProvenanceEvent = {
    schema: "trustline.event/1",
    assetId: manifest.assetId,
    seq: 0,
    type: "registered",
    detail: `Registered ${manifest.name} (${manifest.kind}, ${manifest.sizeBytes} bytes)`,
    at: manifest.registeredAt,
    prevEventHash: null,
    signerKeyId: identity.keyId,
  };
  const events = [await signPayload(event)];
  return buildEvidence(manifest, events, identity);
}

export async function appendEvent(
  evidence: Evidence,
  type: ProvenanceEvent["type"],
  detail: string,
): Promise<Evidence> {
  const identity = await getSigningIdentity();
  const last = evidence.events[evidence.events.length - 1]?.payload;
  const event: ProvenanceEvent = {
    schema: "trustline.event/1",
    assetId: evidence.manifest.payload.assetId,
    seq: evidence.events.length,
    type,
    detail,
    at: new Date().toISOString(),
    prevEventHash: last ? await eventHash(last) : null,
    signerKeyId: identity.keyId,
  };
  const events = [...evidence.events, await signPayload(event)];
  return buildEvidence(evidence.manifest.payload, events, identity, evidence.manifest);
}

async function buildEvidence(
  manifest: Manifest,
  events: Signed<ProvenanceEvent>[],
  identity: StoredIdentity,
  signedManifest?: Signed<Manifest>,
): Promise<Evidence> {
  const leaves = await Promise.all(events.map((e) => eventHash(e.payload)));
  const checkpoint: Checkpoint = {
    schema: "trustline.checkpoint/1",
    assetId: manifest.assetId,
    eventCount: events.length,
    merkleRoot: await merkleRoot(leaves),
    at: new Date().toISOString(),
    signerKeyId: identity.keyId,
  };
  return {
    schema: "trustline.evidence/1",
    exportedAt: new Date().toISOString(),
    manifest: signedManifest ?? (await signPayload(manifest)),
    events,
    checkpoint: await signPayload(checkpoint),
    signer: {
      keyId: identity.keyId,
      algorithm: "ECDSA-P256-SHA256",
      publicKeySpki: identity.publicKeySpki,
    },
  };
}

/* ---------------- independent verification ---------------- */

/**
 * Verify exported evidence without trusting any TRUSTLINE server.
 * Optionally also checks the original file bytes against the manifest.
 * This is the same logic the offline CLI in scripts/verify-evidence.mjs runs.
 */
export async function verifyEvidence(
  evidence: Evidence,
  originalFile?: ArrayBuffer,
): Promise<CheckResult[]> {
  const checks: CheckResult[] = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });

  let publicKey: CryptoKey;
  try {
    publicKey = await importPublicKey(evidence.signer.publicKeySpki);
    const derivedKeyId = `key_${(await sha256Hex(base64UrlToBytes(evidence.signer.publicKeySpki))).slice(0, 24)}`;
    add("Signer identity", derivedKeyId === evidence.signer.keyId, `key id ${evidence.signer.keyId}`);
  } catch {
    add("Signer identity", false, "public key could not be imported");
    return checks;
  }

  add(
    "Manifest signature",
    await verifySigned(evidence.manifest, publicKey),
    "ECDSA P-256 over canonical manifest JSON",
  );

  if (originalFile) {
    const actual = await sha256Hex(originalFile);
    add(
      "File fingerprint",
      actual === evidence.manifest.payload.sha256,
      actual === evidence.manifest.payload.sha256
        ? `SHA-256 matches ${actual.slice(0, 16)}…`
        : `expected ${evidence.manifest.payload.sha256.slice(0, 16)}…, got ${actual.slice(0, 16)}…`,
    );
    add(
      "File size",
      originalFile.byteLength === evidence.manifest.payload.sizeBytes,
      `${originalFile.byteLength} bytes`,
    );
  }

  let chainOk = true;
  let signaturesOk = true;
  let prevHash: string | null = null;
  for (const [index, signed] of evidence.events.entries()) {
    if (signed.payload.seq !== index || signed.payload.prevEventHash !== prevHash) chainOk = false;
    if (signed.payload.assetId !== evidence.manifest.payload.assetId) chainOk = false;
    if (!(await verifySigned(signed, publicKey))) signaturesOk = false;
    prevHash = await eventHash(signed.payload);
  }
  add("Provenance hash chain", chainOk, `${evidence.events.length} linked event(s)`);
  add("Provenance signatures", signaturesOk, "every event individually signed");

  const leaves = await Promise.all(evidence.events.map((e) => eventHash(e.payload)));
  const root = await merkleRoot(leaves);
  add(
    "Merkle root",
    root === evidence.checkpoint.payload.merkleRoot &&
      evidence.checkpoint.payload.eventCount === evidence.events.length,
    `root ${root.slice(0, 16)}…`,
  );
  add(
    "Checkpoint signature",
    await verifySigned(evidence.checkpoint, publicKey),
    "signed Merkle checkpoint",
  );

  return checks;
}
