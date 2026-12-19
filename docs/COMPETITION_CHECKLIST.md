# AWS Amplify Your Ideas — submission checklist

Category: **#commercial-potential**
Positioning: cryptographic trust infrastructure for the AI-driven digital economy.
Deadline: **15 January 2027, 11:59 PM Pacific**.

Per the official rules, the submission must include:

- [ ] Live, publicly reachable web application deployed on AWS Amplify,
      built on the Amplify free tier (apps that are not live do not move on
      to judging). Resume the backend if the free plan paused it.
- [x] Public GitHub repository with README and an approved open-source
      licence (MIT — see `LICENSE`).
- [ ] Demo video under 3 minutes, publicly visible (YouTube/Vimeo/Facebook
      Video/Youku), verbally mentioning the AWS Amplify Your Ideas
      Competition, with `#AWSAmplifyCompetition` at the start of the
      description. Record against the live URL.
- [ ] AWS Builder Center article of at least 500 words: build overview, why
      it matters, category tag, and the cost of running the application.
- [ ] Proof of installing and using the AWS Amplify skill in the AWS Agent
      Toolkit (`aws agent-toolkit add-skill --skill-name aws-amplify`) —
      screenshot or recording.
- [ ] Published running-cost information (see `docs/COSTS.md`; update with
      actuals before submitting).

## Demo script (under 3 minutes)

1. (0:00) "Built for the AWS Amplify Your Ideas Competition." Register a
   file — show the SHA-256 fingerprint and signed manifest.
2. (0:40) Record a transfer event; show the hash-linked provenance and the
   Merkle root change.
3. (1:10) Export the evidence JSON. Verify file + evidence in the Verify
   panel — all checks pass, no server trusted.
4. (1:50) Attack Lab: tamper with the file, then rewrite history — both
   fail verification loudly.
5. (2:30) Close on the offline CLI verifier and the commercial story:
   portable trust for documents, software and AI outputs.
