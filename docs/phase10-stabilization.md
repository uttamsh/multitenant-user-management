# Phase 10 stabilization

Starting checkpoint: `44cef9f5686fe1c2109e915d371c2a1c594c3368` on
`feature/phase-10-platform-admin`. Changes remain uncommitted. Validated locally on 2026-12-26. This report covers
local checks only; no hosted CI, Docker runtime or deployment verification is claimed.

## Fixes

- Tenant login binds session creation to the password/email snapshot actually
  verified, then compares it under existing identity locks. Concurrent credential
  changes return 401 with no usable credentials or persisted refresh session.
- Platform tenant name/status writes and recipient activation advance `updated_at`
  monotonically using the existing microsecond expression. Stale versions now
  conflict; concurrent acceptance cannot leave an unchanged lifecycle version.
- Delivery receipt SQL uses explicit varchar parameter types. Receipt update and
  outcome audit remain atomic; post-commit persistence failure leaves recoverable
  pending metadata and a generic warning, never tokens, credentials or driver detail.
- Platform JWT audience separation follows the configured tenant audience, keeping
  separate keys/issuer/context/session validation and rejecting identical audiences.

No HTTP contract, dependency or migration change is required. Migrations 001–006
and stable `v1.0.0` are preserved. Development flags remain off; migration/session
cutover still requires separate approval.

## Added critical coverage

New unit tests cover capability purpose/encoding, identity verifier failure paths,
private file permissions/exclusive concurrent writes/cancellation, refusal of
production or fabricated recipient assurance, configuration gates and audit metadata
redaction. Existing token tests now cover configured audience separation.

The new mandatory `TestPostgresPlatformOnboarding` exercises the actual guarded
HTTP bundle using an explicitly simulated development delivery adapter. Scenarios:

- Login, refresh replay, logout, live grants/revocations/suspension and realm rejection.
- Provision/reissue idempotency, concurrent duplicates, duplicate tenant code and
  no automatic staff membership, including equal UUIDs across identity contexts.
- New/existing recipient acceptance, immutable profile/credential snapshots, proof
  binding, expiration/revocation, deleted identity collisions and template tampering.
- Concurrent accept/accept, accept/revoke/reissue/suspend and global email creation;
  role/membership/activation consistency and no silent existing-identity attachment.
- Immediate and deferred audit rejection rollback, post-commit delivery/receipt
  failures, stable replay without resend, cancellation and secret-free audit data.
- Optimistic versions, pagination/filter/input validation, 401/403/cross-tenant 404,
  epoch-preserving reactivation, startup guard failures and database failure closure.

`TestPostgresTenantEpoch` additionally exercises tenant login password/email changes
while issuance waits on a tenant lock. Existing nine suites retain their auth/RBAC/
cache/membership/isolation/schema/provisioning coverage. The runner and its Python
contracts now require ten suites and reject required-suite or child skips.

## Commands and actual outcomes

Resource settings: `GOMAXPROCS=2 GOFLAGS=-p=1`; race checks also use `CGO_ENABLED=1`.
Database URLs are configured privately through the existing isolated-schema launcher.

| Check | Result |
| --- | --- |
| Initial source build and focused unit/Swagger checks | PASS |
| Targeted credential epoch + onboarding PostgreSQL suites | PASS |
| Targeted credential epoch + onboarding race suites | PASS |
| Consolidated gofmt / `go build ./...` / `go vet ./...` | PASS |
| Consolidated `go test ./... -count=1`, test URLs unset | PASS; DB suites intentionally skipped |
| Python runner contract tests | PASS, 8 tests |
| `python3 scripts/run-integration-tests.py` (coverage enabled) | PASS, all 10 required suites; no required skips |
| `python3 scripts/run-integration-tests.py -race` | PASS, all Go unit/race tests + all 10 required DB suites; no required skips |
| Swagger generation; default/conditional 30/48-operation contract | PASS, generation + focused and consolidated contract tests |
| `git diff --check` | PASS |

Initial targeted checks exposed the stale-version and receipt SQL defects above;
those were fixed and targeted normal/race suites subsequently passed. Optional DB
suites skipped in unit-only mode are not counted as integration passes.

## Safety and remaining gates

Tests mutate only unique disposable schemas with no public search-path fallback.
Targeted runs preserved all nine public-table row counts and SHA-256 fingerprints,
with zero test schemas remaining. The consolidated normal gate also preserved
these fingerprints and left zero schemas. The consolidated race gate did the same;
platform tables and tenant authentication epochs remain absent from public. No
migration was applied to development, session invalidation executed, container
recreated or Git commit/push/merge/deployment performed.

The bundle remains disabled by default and refused in staging/production. The file
adapter and memory test adapter simulate recipient proof; neither establishes real
mailbox ownership. Production provider/recipient verification, MFA/secure recovery,
operational privilege separation, hosted CI and deployment/cutover approval remain
unresolved gates. No real provider, MFA, recovery or production readiness is claimed.
The stable assignment baseline's CLI-only tenant-creation caveat remains historical.

Implementation/status links: [guide](phase10-implementation.md),
[plan](phase10-implementation-plan.md), [decisions](phase10-architecture-decisions.md).

Changed source: tenant auth models/service/repository; platform token configuration
and API composition; platform tenant repository; invitation activation/receipt/logger
plumbing. New tests: identity-proof, private delivery, config, audit allowlist, tenant
credential-snapshot regression and five platform server test files. Existing token,
epoch and runner contract tests are extended; AGENTS.md requires ten suites. Swagger
artifacts and implementation/design/plan/decision/status documentation are updated.
The successful consolidated pass completed after the targeted fixes; only documentation
status was finalized afterward. No remaining local test failure is known.
