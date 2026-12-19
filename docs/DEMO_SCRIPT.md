# TRUSTLINE demo video script (target 2:45, hard limit 3:00)

Rules reminders: the video must **verbally mention the AWS Amplify Your
Ideas Competition**, be publicly visible (YouTube/Vimeo/Facebook
Video/Youku), and its description must start with `#AWSAmplifyCompetition`.
Record against the **live Amplify URL**, not localhost. Judges are not
required to watch beyond three minutes.

## Before recording

- [ ] Resume the Amplify backend if the free plan paused it; load the live
      URL once and confirm the signing identity appears.
- [ ] Prepare one real file on the desktop (e.g. a PDF) plus a terminal
      ready in a clone of the repo for the offline verifier shot.
- [ ] Browser zoom ~110%, notifications off, one clean browser profile so
      the registry starts empty.
- [ ] Practise once end-to-end with a timer. Speak at a calm pace; the
      script below is ~260 spoken words ≈ 2:00 of speech, leaving room for
      the on-screen actions inside 2:45.

## Script

### 0:00–0:25 — Hook (live app on screen)

> "This is TRUSTLINE, built for the AWS Amplify Your Ideas Competition.
> Files move between people and systems every day — contracts, medical
> images, software releases, AI outputs — but their identity evaporates.
> Anyone can rename, edit, or re-save a file, and the recipient can't prove
> what the original was. TRUSTLINE gives every file a verifiable identity."

### 0:25–1:00 — Register and sign

*Action: upload the prepared PDF. Point at the fingerprint, asset ID and
Merkle root.*

> "I register this document. In my browser, TRUSTLINE computes its SHA-256
> fingerprint and signs a manifest with an ECDSA key whose private half is
> non-extractable — it never leaves this device. The registration becomes
> the first signed, hash-linked provenance event, committed under a signed
> Merkle root."

### 1:00–1:30 — Track a transfer

*Action: type "Transferred to QA review", click Record transfer. Show the
second event and the changed Merkle root.*

> "Now I record a custody transfer. A second signed event links to the
> first by hash, and the Merkle checkpoint is re-signed. History can grow,
> but it can't be quietly rewritten."

### 1:30–2:05 — Verify without server trust

*Action: Export evidence JSON. In the Verify panel, choose the evidence and
the original file, click Verify. Show all checks passing. Cut to terminal:
run the offline verifier.*

> "Here's the part that matters. I export the evidence, and verify the file
> against it — fingerprint, signatures, provenance chain, Merkle root — all
> locally. And I can take these two files to any computer, disconnect from
> TRUSTLINE, and run the offline verifier. No server to trust. The evidence
> outlives the platform."

```bash
node scripts/verify-evidence.mjs document.pdf.trustline-evidence.json document.pdf
```

### 2:05–2:35 — Attack Lab

*Action: simulate "Tamper with the file", then "Rewrite history". Show the
red failures.*

> "Let's attack it. Flip one byte of the file — verification fails.
> Rewrite a provenance event — that fails too. The Attack Lab includes four
> scenarios, and every one is caught."

### 2:35–2:50 — Close

*Action: back to the hero / registry.*

> "TRUSTLINE is cryptographic trust infrastructure for the AI-driven
> digital economy — documents, images, JSON, software and AI outputs,
> running on AWS Amplify's free tier. Thank you."

## Video description (paste as-is, fill the links)

```text
#AWSAmplifyCompetition
TRUSTLINE — Cryptographic Data Trust Fabric. Register, fingerprint, sign,
track and independently verify any digital file, even offline, without
trusting the server. Built for the AWS Amplify Your Ideas Competition
(#commercial-potential).
Live app: [LIVE_URL]
Source: https://github.com/vm-udayya/trustline-cryptographic-data-trust-fabric
```
