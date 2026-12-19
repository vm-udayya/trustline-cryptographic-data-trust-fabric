#!/usr/bin/env node
/**
 * TRUSTLINE offline evidence verifier.
 *
 * Usage:
 *   node scripts/verify-evidence.mjs <trustline-evidence.json> [original-file]
 *
 * No network, no TRUSTLINE server, no dependencies — Node's built-in
 * Web Crypto only. Exit code 0 = every check passed, 1 = failure.
 */
import { readFile } from "node:fs/promises";

const [evidencePath, originalPath] = process.argv.slice(2);
if (!evidencePath) {
  console.error("Usage: node scripts/verify-evidence.mjs <evidence.json> [original-file]");
  process.exit(2);
}

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const b64urlToBytes = (v) =>
  Uint8Array.from(Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64"));

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

const sha256Hex = async (data) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));

async function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256Hex("");
  let level = [...leaves];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? await sha256Hex(`${level[i]}:${level[i + 1]}`) : level[i]);
    }
    level = next;
  }
  return level[0];
}

const evidence = JSON.parse(await readFile(evidencePath, "utf8"));
const checks = [];
const add = (name, ok, detail) => checks.push({ name, ok, detail });

const spki = b64urlToBytes(evidence.signer.publicKeySpki);
const derivedKeyId = `key_${(await sha256Hex(spki)).slice(0, 24)}`;
add("Signer identity", derivedKeyId === evidence.signer.keyId, evidence.signer.keyId);

const publicKey = await crypto.subtle.importKey(
  "spki",
  spki,
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["verify"],
);
const verifySigned = async (signed) => {
  try {
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      b64urlToBytes(signed.signature),
      enc.encode(canonicalJson(signed.payload)),
    );
  } catch {
    return false;
  }
};

add("Manifest signature", await verifySigned(evidence.manifest), evidence.manifest.payload.name);

if (originalPath) {
  const bytes = await readFile(originalPath);
  const actual = await sha256Hex(bytes);
  add("File fingerprint", actual === evidence.manifest.payload.sha256, actual);
  add("File size", bytes.byteLength === evidence.manifest.payload.sizeBytes, `${bytes.byteLength} bytes`);
}

let chainOk = true;
let signaturesOk = true;
let prevHash = null;
for (const [index, signed] of evidence.events.entries()) {
  if (signed.payload.seq !== index || signed.payload.prevEventHash !== prevHash) chainOk = false;
  if (signed.payload.assetId !== evidence.manifest.payload.assetId) chainOk = false;
  if (!(await verifySigned(signed))) signaturesOk = false;
  prevHash = await sha256Hex(canonicalJson(signed.payload));
}
add("Provenance hash chain", chainOk, `${evidence.events.length} event(s)`);
add("Provenance signatures", signaturesOk, "every event individually signed");

const leaves = await Promise.all(evidence.events.map((e) => sha256Hex(canonicalJson(e.payload))));
const root = await merkleRoot(leaves);
add(
  "Merkle root",
  root === evidence.checkpoint.payload.merkleRoot &&
    evidence.checkpoint.payload.eventCount === evidence.events.length,
  root,
);
add("Checkpoint signature", await verifySigned(evidence.checkpoint), "signed Merkle checkpoint");

for (const check of checks) {
  console.log(`${check.ok ? "✓" : "✗"} ${check.name} — ${check.detail}`);
}
const allOk = checks.every((c) => c.ok);
console.log(allOk ? "\nTRUSTLINE verification PASSED" : "\nTRUSTLINE verification FAILED — tampering detected");
process.exit(allOk ? 0 : 1);
