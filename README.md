# TRUSTLINE — Cryptographic Data Trust Fabric

**Establish a verifiable identity for digital data and maintain cryptographic
evidence of its lifecycle, allowing any authorised party to independently
verify authenticity and integrity.**

Register → Fingerprint → Sign → Track → Transfer → Verify → Export evidence.

TRUSTLINE is a universal cryptographic data trust platform with no dependency
on a particular industry. The first release supports documents, images, JSON
files, software artifacts, and AI-generated outputs. A synthetic
Pentacam-style image is one demonstration dataset, not a hardcoded product
dependency.

Built for the **AWS Amplify Your Ideas Competition** (#commercial-potential),
due **15 January 2027, 11:59 PM Pacific**. Positioning: cryptographic trust
infrastructure for the AI-driven digital economy.

## Why it is different: verification without server trust

Download `original-document.pdf` and its
`original-document.pdf.trustline-evidence.json`, take them to another
computer, disconnect from TRUSTLINE, and verify — file fingerprint, manifest
signature, public signing identity, provenance chain, Merkle root and signed
checkpoint — with nothing but Node's built-in Web Crypto:

```bash
node scripts/verify-evidence.mjs original-document.pdf.trustline-evidence.json original-document.pdf
```

## Run locally

```bash
npm install
npm run dev
```

Open http://localhost:3000, then try the demo:

1. Upload a PDF or image (or click a demo asset: AI output, software
   artifact, JSON telemetry, synthetic Pentacam-style image).
2. Inspect its SHA-256 fingerprint, signed manifest and Merkle root.
3. Record a transfer — a signed, hash-linked provenance event is appended.
4. Export the evidence JSON and verify it in the **Verify** panel.
5. Open the **Attack Lab** and simulate all four attacks: file tampering,
   history rewriting, manifest forgery, Merkle-root substitution. Every one
   fails verification.

## Cryptographic design

| Function | Implementation |
|---|---|
| Hashing | SHA-256 (browser Web Crypto) |
| Signing | ECDSA P-256 with SHA-256 |
| Private key | Non-extractable Web Crypto key, persisted in IndexedDB |
| Manifest | Canonical JSON (sorted keys, no whitespace) |
| Provenance | Hash-linked, individually signed events |
| Checkpoint | Merkle root over event hashes, signed |
| Verification | Independent — in-browser or offline CLI, no server trust |

Honest limitation: a non-extractable browser key is not automatically
hardware-backed, and a browser-origin compromise can still misuse a key. See
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Architecture and AWS Amplify Gen 3

Two trust boundaries: client-side cryptography (Boundary A) and AWS
application services (Boundary B). Amplify Gen 3 provides hosting, managed
authentication, managed PostgreSQL and a PostgREST-compatible Data API.

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design and current state
- [`migrations/001_trustline.sql`](migrations/001_trustline.sql) — PostgreSQL
  schema with organisation-scoped row-level security (multi-tenancy,
  append-only evidence)
- [`docs/openapi.yaml`](docs/openapi.yaml) — Data API contract
- [`docs/DEPLOY_AMPLIFY.md`](docs/DEPLOY_AMPLIFY.md) — `aws amplifygen3`
  local + deploy workflow, including installing the Amplify skill from the
  AWS Agent Toolkit
- [`docs/COMPETITION_CHECKLIST.md`](docs/COMPETITION_CHECKLIST.md) — submission
  requirements and demo script
- [`docs/COSTS.md`](docs/COSTS.md) — running costs ($0 on the Amplify free
  Basic plan; update with actuals before submitting)

## Status

**Working now (local MVP):** dashboard and asset registry, file hashing and
ECDSA signing, non-extractable browser identity, hash-linked provenance,
Merkle checkpoints, evidence export, independent verification, offline CLI
verifier, and four interactive attack scenarios. Evidence is stored in the
browser; file bytes never leave the device, and the app has not yet been
deployed to AWS.

**Next (Phase 2 — cloud persistence):** connect Amplify Gen 3 authentication
and the PostgreSQL Data API, persist manifests/events/checkpoints, private S3
storage with presigned URLs and checksum verification — so a file registered
on one device can be verified from another authorised device.

**Later (Phase 3):** signing-key rotation and revocation, independent Merkle
checkpoint witnesses, trusted timestamping, AI-model and software provenance
profiles.

One rule for this project: prioritise independently verifiable security over
the number of cryptographic technologies in the feature list.

## Licence

MIT — see [`LICENSE`](LICENSE).
