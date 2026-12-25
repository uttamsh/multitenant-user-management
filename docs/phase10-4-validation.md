# Phase 10.4 — Platform authentication and authorization

Implemented for review on `feature/phase-10-platform-admin`; not a production
release. Existing Phase 10.3 changes/design documents are retained. No commit,
push, development bootstrap, public-schema migration or container lifecycle action
was performed. Existing application route count remains **30**.

## Implemented scope

- Platform HS256 JWT codec requires a distinct signing key and issuer, exact sole
  audience, header type, platform context/version, user/session UUIDs, positive
  authentication epoch, iat/exp/jti and bounded lifetime. Tenant selectors in a
  platform JWT are rejected. Tenant JWT validation/format is unchanged.
- Platform login verifies bcrypt outside long-held database locks, performs a
  dummy comparison for unknown users and rechecks credential/status under the
  platform security lock before issuance. Session, refresh hash and successful
  attributed login audit commit atomically. No usable credentials are returned
  after audit/commit failure. Unverified login failures have anonymous actor/target
  fields and no submitted credentials in metadata.
- Platform refresh secrets use 256 random bits with `pr1_` encoding. Only
  domain-separated SHA-256 digests enter PostgreSQL. Rotation locks current staff,
  family and token rows, consumes the old record, inserts one child and audits.
  A recognized consumed-token replay **commits** family revocation and its audit,
  then returns 401. Simultaneous refresh may invalidate the winning response's
  family when the loser is detected as replay; clients must serialize refresh.
- Logout revokes the family and all live refresh records. An existing JWT loses
  access through authoritative DB session checks. Access default is 15m; absolute
  session/refresh lifetime defaults to 24h and never slides. JWT parsing allows
  30s clock skew; DB family expiry/revocation is still checked independently.
- Every protected platform request validates live DB identity/session/epoch.
  Platform policy reads the current explicit permission union without a cache.
  Its write transaction holds the security/session locks, rechecks grants and
  suppresses unauthorized callbacks. No owner-name bypass or tenant identity
  conversion exists. Tenant permissions/cache are unchanged.
- Shared PostgreSQL attempt budgets cover global/IP/account login attempts and
  global/IP refresh/logout attempts. Starting development limits are 120/20/5 per
  minute for login, 240/60 for refresh. Account normalization uses trimmed input
  and PostgreSQL LOWER. Counters commit independently from login outcomes; no raw
  account/IP is stored, only HMAC keys. Replicas must share the same abuse key.
  Advisory transaction serialization, bounded expiry cleanup and a 20,000-row
  ceiling per supported operation prevent unbounded cardinality. DB errors deny
  processing (503); exhausted budgets return 429 with conservative Retry-After.
- Strict JSON handler components, sanitized errors and private typed platform
  context are tested with real Gin requests. Exposure guards allow only explicitly
  configured loopback/private networks in development/test, using RemoteAddr and
  ignoring untrusted forwarding headers.

## Publication gate and configuration

**No new routes are registered by cmd/api.** Handler.RegisterForDevelopment is
deliberately not the server.Registrar interface. Four routes are exercised only
in test-composed routers: platform login, refresh, logout and me. Actual application
Swagger continues to describe its 30 registered operations; no unpublished routes
are added to generated documentation. Publication waits for the complete platform
bundle, onboarding prerequisites and epoch safety gates in the implementation plan.

PLATFORM_ENABLED defaults false; true fails startup explicitly while the bundle
is incomplete. Existing tenant-only startup does not require migration 004 or any
platform secrets. LoadPlatformAuth is an opt-in internal composition loader and
refuses staging/production, placeholder/shared realm keys/issuers, invalid lifetimes
and reused abuse keys. The .env.example additions contain placeholders only;
the real .env was not edited. Optional dotenv non-overwrite behavior is unchanged.

No migrations were added or modified in this stage. The implementation uses the
existing new 004 tables/constraints. Migrations 001–003 and the tenant JWT/session
schema remain unchanged. No tenant authentication epoch is enabled or backfilled.

## Architecture and files

New files:

- internal/platform/auth/token.go and token_test.go
- internal/platform/auth/service.go
- internal/platform/auth/session_repository.go
- internal/platform/auth/lifecycle_repository.go
- internal/platform/auth/profile_repository.go
- internal/platform/auth/middleware.go and handler.go
- internal/platform/auth/authentication_integration_test.go and export_test.go
- internal/platform/policy/policy.go
- internal/platform/abuse/service.go
- internal/config/platform.go and platform_test.go
- this validation report

Updated: platform auth models/comments, abuse model comments, existing config's
reserved feature gate, .env.example, mandatory integration runner and its contract
tests, README and Phase 10 implementation-plan status.

SQL lives in repositories; the service owns validation/bcrypt and supplies a token
issuance callback to transaction-aware repositories; handlers decode and respond.
Policy resides in `internal/platform/policy` rather than the catalog package
`internal/platform/access`: this keeps the existing foundation's catalog-only
dependency independent of authentication and avoids a test import cycle. No
dependencies were added. export_test.go exposes only the existing isolated-schema
harness to external integration tests and is absent from production builds.

## Validation evidence

| Command / gate | Result |
| --- | --- |
| gofmt on affected Go files | PASS |
| `GOMAXPROCS=2 GOFLAGS=-p=1 go build ./...` | PASS |
| `go vet ./...` | PASS after fixing one unkeyed external-struct literal |
| `GOMAXPROCS=2 GOFLAGS=-p=1 go test ./... -count=1` | PASS; DB suites are opt-in and skipped in this unit-only pass |
| `CGO_ENABLED=1 GOMAXPROCS=2 GOFLAGS=-p=1 go test -race ./... -count=1` | PASS |
| Python integration-runner contract tests | PASS: five tests, including mandatory authentication-suite/missing/skip rejection |
| Mandatory PostgreSQL normal gate | PASS: all seven required suites and required children executed; no required-suite skips; all nine public tables unchanged and zero leftover temporary schemas |
| Mandatory PostgreSQL race gate | PASS: all seven required suites/children with CGO race instrumentation; public-table fingerprints matched, temporary schemas zero before/after, migration 004 absent from public |
| Focused final HTTP lifecycle under race detection | PASS: HTTP login 200 → me 200 → refresh 200 → logout 204 → original JWT me 401; seven-suite gate followed by focused final HTTP coverage |
| Final Git/documentation checks | PASS: tracked/untracked whitespace, Go formatting, documentation links/fences, unchanged tenant code/migrations/dependencies and 30-operation source inventory |

The first seven-suite integration pass succeeded before repository extraction.
A later pass exposed a fixed-window test assumption: six attempts may cross a
database minute boundary legitimately. The assertion now checks database window
boundaries and retries only when the window changed, preserving limiter behavior
and testing independent-instance/case/whitespace normalization. An initial package
dependency cycle was resolved by separating policy from the catalog package.
These intermediate failures are not reported as passes.

The added HTTP serialization test was also run as a focused PostgreSQL/race suite
after the complete seven-suite gate. Its first preservation wrapper detected a
concurrent validation schema being removed (inventory 1→0); Go tests passed and
public-table fingerprints matched. The sequential rerun passed both the tests and
the wrapper: schema inventory 0→0, public rows identical and migration 004 absent.
Private ignored logs distinguish the complete gate from this focused check.

The new required suite is TestPostgresPlatformAuthentication, in addition to all
six earlier mandatory suites. It covers generic invalid credentials; login audit
actor/target; replay revocation across two service instances; concurrent refresh;
same-JWT logout; multiple-role permission unions, grant/removal and write-callback
suppression/rollback; staff suspension/reactivation; audit/deferred-commit rejection;
refresh-audit rollback; real HTTP 204/400/401/403/429; shared attempt budgets and
canonicalization; cross-context substitution and DB cancellation failure closure.
JWT unit tests cover missing/invalid claims, algorithm/audience/context/lifetime
failures, invalid refresh formats, realm-key/issuer separation and exposure/context
isolation. Config tests reject insecure/exposed/incomplete configurations.

Mandatory tests use only owned disposable schemas with no public fallback. The
private launcher sets four test URLs without displaying credentials, snapshots
all nine public tables using ordered row-count/SHA-256 comparisons, and verifies
temporary-schema inventory and absence of public platform tables before/after.
The new suite applies only 001–004 in its private schema. No existing administrator
or tenant is used as a fixture. Hosted CI has not run these uncommitted changes.

## Limitations and next approval

MFA/step-up, secure recovery, real recipient verification/delivery and production
deployment controls remain prerequisites before any production platform exposure.
No password-reset, public staff registration, tenant provisioning/lifecycle API,
invitation flow or tenant epoch cutover is implemented. Platform signing-key
rotation/recovery procedures and operational alerting require later review.

An audit failure rolls back its operation, including security-state changes; the
request fails without issuing credentials. Production monitoring must alert on
required audit failures, especially a failed replay-revocation transaction. Database
owners can still alter protections and require separate operational controls.
Already-authorized in-flight reads may finish after revocation; transaction-guarded
writes serialize with the relevant changes. Fixed-window budgets permit boundary
bursts and are basic controlled-development protection, not production DDoS defense.

Hard-ceiling/cleanup SQL has been reviewed, but no throughput benchmark or full
20,000-row stress test is claimed. Real mail delivery, MFA/recovery, hosted CI and
live platform HTTP testing remain unverified/unimplemented. Migration 004 still
needs explicit approval before development application/bootstrap. Stop before
Phase 10.5 or any commit/push until reviewed.
