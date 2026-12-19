<!--
DRAFT for AWS Builder Center. Before publishing:
1. Replace [LIVE_URL] and [VIDEO_URL] once deployed and recorded.
2. Update the running-cost paragraph with actuals from the AWS console.
3. Confirm the Amplify-skill proof screenshot/recording is attached to the submission.
Category tag: #commercial-potential
-->

# TRUSTLINE: cryptographic trust for every file, verified without trusting the server

#commercial-potential

Every day, organisations exchange files whose authenticity actually matters:
contracts, medical images, software releases, financial records, and now
AI-generated outputs. Yet the moment a file leaves the system that created
it, its identity mostly evaporates. A filename can be changed. A timestamp
can be edited. A PDF can be altered and re-saved, and the recipient has no
practical way to prove what the original looked like, who registered it, or
whose hands it passed through.

TRUSTLINE, my entry for the AWS Amplify Your Ideas Competition, is a
universal cryptographic data trust platform built to close that gap. It has
no dependency on a particular industry: documents, images, JSON files,
software artifacts and AI-generated outputs are all first-class assets. A
synthetic Pentacam-style image is included as one demonstration dataset, but
the product itself is deliberately industry-neutral.

The user journey is simple: **Register → Fingerprint → Sign → Track →
Transfer → Verify → Export evidence.**

## How it works

TRUSTLINE has two trust boundaries. The first is client-side cryptography.
When you register a file, your browser computes its SHA-256 fingerprint and
signs a canonical-JSON manifest using Web Crypto. The signing identity is an
ECDSA P-256 key pair generated in the browser, with the private key marked
non-extractable and persisted in IndexedDB — JavaScript can ask it to sign,
but can never read the key material out. Every lifecycle event (registration,
transfer, verification) becomes an individually signed provenance event,
hash-linked to the event before it, and a signed Merkle checkpoint commits
to the whole history. Change one byte of the file, rewrite one event, forge
the manifest, or substitute the Merkle root, and verification fails loudly.
The app even includes an Attack Lab that demonstrates all four attacks
interactively, against a copy, so you can watch each one get caught.

The second boundary is AWS. TRUSTLINE is built for AWS Amplify Gen 3, which
bundles hosting, managed authentication, a managed PostgreSQL database and a
PostgREST-compatible Data API in one service. The repository contains the
full backend definition: an `amplify.jsonc` configuration and a PostgreSQL
migration that models organisations, members, signing keys, assets,
provenance events and checkpoints, protected by organisation-scoped
row-level security. Evidence tables are append-only — there are no update or
delete policies — because corrections to evidence should be new signed
events, never silent edits. Signed payloads are stored verbatim, so the
backend can re-verify them and clients can export them unchanged.

## The feature I care about most

Most file-integrity tools ask you to trust their dashboard. TRUSTLINE's
centrepiece is the opposite: **independent verification without server
trust**. Export the evidence JSON, take it and the original file to another
computer, disconnect from TRUSTLINE entirely, and run the included offline
verifier. With nothing but Node's built-in Web Crypto — no network, no
account, no TRUSTLINE server — it checks the file fingerprint, the manifest
signature, the public signing identity, the provenance hash chain, every
event signature, the Merkle root and the signed checkpoint. That portability
is what turns a cloud app into trust infrastructure: evidence that outlives
the platform that created it.

## Honest limitations

I have tried to describe the security accurately rather than oversell it. A
non-extractable browser key is not automatically hardware-backed, and a
compromised browser origin can still misuse a key. Timestamps are
signer-asserted until trusted timestamping is added, and a key ID is
self-asserted until an enrolment process binds keys to people and
organisations. Key rotation, revocation, independent checkpoint witnesses
and trusted timestamps are the next phase, along with wiring the Amplify
authentication and Data API so a file registered on one device can be
verified from another authorised device. One rule guided every decision:
prioritise independently verifiable security over the number of
cryptographic technologies in the feature list.

## Why it matters commercially

As AI makes content generation nearly free, proving provenance becomes the
scarce and valuable thing. Regulated industries, software supply chains,
insurers, clinics, law firms and AI platforms all need the same primitive:
a verifiable identity for digital data and cryptographic evidence of its
lifecycle. TRUSTLINE is that primitive, packaged as a product rather than a
research project.

## Running costs

TRUSTLINE is built on the AWS Amplify free tier. The Amplify Basic plan is
$0 per month, and it never bills: a resource that reaches its allowance
pauses instead of charging. The current MVP stores evidence in the browser
and calls no paid AWS services, so the running cost of the application as
submitted is **$0 per month**. If private S3 file storage is enabled in a
later phase, it will bill separately at standard S3 rates and will be
disclosed here with actuals. [Update with observed console figures before
publishing.]

## Try it

- Live app: [LIVE_URL]
- Source (MIT): https://github.com/vm-udayya/trustline-cryptographic-data-trust-fabric
- Demo video: [VIDEO_URL]

Register a file, export its evidence, then try to fool the verifier. That
moment — watching tampering fail, offline, with no server to trust — is the
whole product.
