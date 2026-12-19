# TRUSTLINE threat model

## What TRUSTLINE proves

Given an original file and its exported evidence, any verifier can establish,
without trusting a TRUSTLINE server:

1. The file bytes hash to the fingerprint in the signed manifest
   (integrity — one flipped byte fails).
2. The manifest, every provenance event, and the Merkle checkpoint were
   signed by the holder of the private key matching the exported public key.
3. The provenance events form an unbroken hash chain in sequence order, and
   the signed Merkle root commits to exactly that event set.

## What TRUSTLINE does not prove

- **Hardware-backed keys.** A browser-generated non-extractable key is not
  automatically hardware-backed. JavaScript in the origin cannot read the
  key material out, but a browser-origin compromise (XSS, malicious
  extension, compromised device) can still ask the key to sign. We describe
  this accurately rather than claim hardware-level protection.
- **Real-world identity.** A key ID is self-asserted. Binding a key to a
  person or organisation needs an enrolment/attestation process (Phase 3:
  rotation, revocation, witnesses).
- **Trusted time.** Timestamps are signer-asserted until trusted
  timestamping is added.
- **Truth of the content.** TRUSTLINE proves a file is the file that was
  registered, not that its contents are correct or safe.

## Attack Lab coverage

The in-app Attack Lab demonstrates detection of: file tampering, provenance
history rewriting, manifest forgery, and Merkle-root substitution. Each runs
against a copy; registered evidence is never mutated by the demo.

## Backend threats (Phase 2 design)

- **Cross-tenant access:** organisation-scoped RLS on every table; no anon
  grants; owner columns default from `auth.uid()` and are not client-writable.
- **Evidence mutation:** assets, events and checkpoints are append-only —
  no UPDATE/DELETE policies. Corrections are new signed events.
- **Server compromise:** stored evidence is self-verifying; a malicious or
  compromised backend cannot forge signatures for keys it does not hold,
  though it can withhold or delete data (availability is out of scope for
  the cryptographic layer).
- **Public backend URL/key:** Amplify Gen 3's backend URL and publishable
  key are public by design; RLS is the enforcement layer, so policies must
  be tested as user A, user B, and signed out before production.
