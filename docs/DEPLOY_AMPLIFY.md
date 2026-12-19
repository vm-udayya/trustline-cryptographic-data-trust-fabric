# Deploying TRUSTLINE on AWS Amplify Gen 3

Competition deadline: **15 January 2027, 11:59 PM Pacific**. Do not leave
deployment until 14 January — keep the final days for integration failures,
security testing, and recording the demo.

## Prerequisites

```bash
node --version
npm --version
aws --version
aws sts get-caller-identity
aws amplifygen3 help
docker info
```

Install the required competition skill (keep a screenshot/recording as proof
of installing and using it):

```bash
aws agent-toolkit add-skill --skill-name aws-amplify
```

## Local full-stack backend

Amplify Gen 3 uses managed PostgreSQL, managed authentication, and a
PostgREST-compatible Data API. Use the current `aws amplifygen3` workflow —
not the old Gen 2 `npm create amplify` / `npx ampx` workflow.

```bash
aws amplifygen3 local init --type fullstack
aws amplifygen3 local migration create --description "trustline core schema"
# Copy the SQL from migrations/001_trustline.sql into the migration file
# the CLI just created (applied migrations are immutable — never edit one
# after it has run; create a new migration instead).
aws amplifygen3 local run
```

`local init` only writes files (`amplify.jsonc`, `migrations/`, client SDK
packages); nothing is created in AWS yet. If it rewrites `amplify.jsonc`,
keep the `backend.auth` block: an auth block replaces Amplify's defaults, so
`emailAndPassword.enabled` must stay `true` or sign-up fails on the live site.

## Deploy

The first CLI deploy creates the backend; a Git push alone does not.

```bash
aws amplifygen3 deploy                    # preview environment
aws amplifygen3 db lint --env preview --level error
aws amplifygen3 deploy --env production
```

Before production, test the Data API as user A, user B, and signed out —
`aws amplifygen3 db` commands run as an admin that bypasses RLS, so they do
not test your policies. Try a real sign-up on preview, too.

Note: the free Basic plan pauses a backend that is unused for 7 days until
`aws amplifygen3 backend resume` runs, and pauses (never bills) at its
allowance. Resume the backend before judging and before recording the demo.

## Running costs

See `docs/COSTS.md`. In short: Amplify Basic is $0/month; S3/Bedrock, if
added later, bill separately at standard rates and must be disclosed.
