# TRUSTLINE architecture

TRUSTLINE is a universal cryptographic data trust platform. It has no
dependency on a particular industry: documents, images, JSON files, software
artifacts and AI-generated outputs are all first-class assets. A synthetic
Pentacam-style image is one demonstration dataset, not a hardcoded product
dependency.

## Two trust boundaries

### Boundary A — client-side cryptography

The browser calculates file fingerprints and signs canonical manifests using
Web Crypto (`lib/trustline.ts`). Private keys are generated locally and are
**non-extractable**; the `CryptoKey` is persisted in IndexedDB.

| Function | Implementation |
|---|---|
| Hashing | SHA-256 |
| Signing | ECDSA P-256 |
| Signature digest | SHA-256 |
| Private key | Non-extractable Web Crypto key |
| Key persistence | IndexedDB |
| Manifest | Canonical JSON (sorted keys, no whitespace) |
| Event history | Hash-linked, individually signed events |
| Checkpoint | Merkle root over event hashes + signature |
| Verification | Independent Web Crypto verification (browser or offline CLI) |

ECDSA P-256 was chosen over Ed25519 for the initial implementation because of
its established Web Crypto compatibility.

### Boundary B — AWS application services

AWS Amplify Gen 3 provides hosting, managed authentication, managed
PostgreSQL and a PostgREST-compatible Data API. The backend stores evidence
and can independently validate signatures and hashes. Schema and
organisation-scoped row-level security live in `migrations/001_trustline.sql`;
the API contract is in `docs/openapi.yaml`.

## The centrepiece: verification without server trust

Download two files — `original-document.pdf` and
`original-document.pdf.trustline-evidence.json` — take them to another
computer, disconnect from TRUSTLINE, and run:

```bash
node scripts/verify-evidence.mjs original-document.pdf.trustline-evidence.json original-document.pdf
```

It independently checks the file fingerprint, manifest signature, public
signing identity, provenance hash chain, per-event signatures, Merkle root
and signed checkpoint. TRUSTLINE is portable cryptographic trust
infrastructure, not just a cloud dashboard.

## Current state (honest status)

- **Working now (local MVP):** dashboard, asset registry, file hashing,
  ECDSA signing with a non-extractable browser identity, hash-linked
  provenance, Merkle checkpoints, evidence export, independent in-browser
  verification, offline CLI verifier, and four Attack Lab scenarios.
  Evidence is stored in the browser (`localStorage`); file bytes never leave
  the device.
- **Defined, next to wire (Phase 2):** Amplify Gen 3 auth, PostgreSQL Data
  API persistence of manifests/events/checkpoints, private S3 storage with
  presigned URLs and checksum verification, organisation-scoped policies
  (already expressed as RLS in the migration).
- **Later (Phase 3):** key rotation and revocation, independent Merkle
  checkpoint witnesses, trusted timestamping, AI-model and software
  provenance profiles.

One rule for this project: prioritise independently verifiable security over
the number of cryptographic technologies in the feature list.
