# Phase 10.6 — Tenant authentication epoch enforcement

## Scope and checkpoint

Branch: `feature/phase-10-platform-admin`; stable `v1.0.0` remains
`98c231280b586b20d730329593c04df5aa37b482`. Focused review approved the Phase 10.5
transaction/idempotency boundaries, required audit persistence, unpublished
platform operation and isolated-test evidence. Phase 10.5 plus root AGENTS.md
were committed locally as `3b3faeb6ffd4a3896db310ee8f834d2bc1c4f68b`
(`feat: share transactional tenant provisioning and idempotency`). Nothing pushed.

The latest operator instruction prioritizes epochs as **10.6**, originally 10.8
in the [plan](phase10-implementation-plan.md). Platform tenant lifecycle APIs
remain deferred; all 30 existing application operations retain their DTOs/paths.
This stage is uncommitted and does not authorize migration execution or deployment.

## Implemented behavior

- Additive `006_tenant_authentication_epoch.sql`, after 001–005: existing tenants
  initialize to positive BIGINT epoch 1. Existing refresh rows remain nullable,
  NULL-bound and permanently legacy; there is deliberately no refresh epoch default.
- Three triggers enforce monotonic transition-managed tenant epochs, immutable
  refresh identity/epoch bindings and active identity/epoch checks on insertion.
  Actual active→suspended transitions increment epoch and revoke every unrevoked
  tenant refresh row in the same transaction. Reactivation/no-op preserves epoch.
  Overflow rejects the transition. Earlier migrations and seven revision triggers
  are preserved; authorization revision and authentication epoch are independent.
- Tenant JWT v2 requires positive epoch, context `tenant`, header type
  `tenant-access+jwt` and exactly `JWT_AUDIENCE` (default `tenant-api`), plus existing
  issuer, HS256, subject/tenant UUID and required time/JTI checks. Missing/malformed
  claims and legacy JWTs are rejected, with no legacy fallback. Epoch is hidden
  from identity response DTOs. Platform audiences must differ from the configured
  tenant audience; platform keys/contexts remain separate.
- Login checks the credential snapshot against locked current tenant state before
  committing its refresh session and required audit. Rotation/logout use only an
  untrusted hash lookup hint, then lock tenant → user/membership → refresh row and
  recheck validity/expiry/revocation. Generated credentials are never returned after
  a transaction error. A changed epoch cannot be rebound by rotation.
- Every protected policy probe/cache fill and transaction callback rechecks the
  authoritative epoch and active identity. Coherent permission snapshots and
  revision-keyed caches remain intact; hits cannot bypass the live DB check.
  Inactive identities retain 403; active identities with stale epochs get 401;
  refresh authentication failures remain 401; cross-tenant resources retain 404.
  Suspended tenant tokens cannot reactivate their tenant through the tenant API.
- New API startup requires the epoch schema and three enabled triggers, including
  nullable/no-default refresh binding. Schema errors fail closed; no auto-migration.

## Validation

Commands use `GOMAXPROCS=2 GOFLAGS=-p=1` to bound resource use; race commands also
set `CGO_ENABLED=1`. Test URLs are loaded privately, never printed.

| Check | Result |
| --- | --- |
| gofmt on modified Go files | PASS |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test ./... -count=1`, test URLs unset | PASS; DB suites intentionally skipped |
| `go test -race ./... -count=1`, test URLs unset | PASS; DB suites intentionally skipped |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | PASS, 7 tests |
| `python3 scripts/run-integration-tests.py -coverprofile=.tmp/phase106-validation/integration.out` | PASS, all 9 suites, no required skips |
| `python3 scripts/run-integration-tests.py -race` | PASS, all 9 suites, no required skips |
| Swagger application-route contract | PASS, 30 operations / 19 paths |
| `git diff --check`, unchanged migrations 001–005 | PASS |

The new required `TestPostgresTenantEpoch` tests upgrading existing 001–005 data,
legacy JWT/refresh rejection, epoch-bound login/rotation, two warm independent
caches, suspension/reactivation, tenant isolation, manually unrevoked stale refresh
rejection, immutable legacy binding, callback suppression, rollback and deferred
commit rejection, concurrent login/refresh blocked behind suspension, tenant-first
refresh lock order, waiting-write rejection, no-op/overflow and schema-guard failures.
Existing suites retain login audit/replay/logout, permission revocation, management,
platform realm isolation, provisioning and idempotency regression coverage.

An initial gate exposed old fixtures assuming epoch 1 after suspension and tenant
self-reactivation. Those fixtures were updated to current epoch semantics; the
complete subsequent normal gate passed. A later interrupted race run left one
owned disposable Phase 3 schema; its exact name, fixture ownership and absence of
live locks were checked before removing only that schema. Public fingerprints
matched and the test-schema inventory returned to zero before rerunning the gate.
The new suite is registered in the shared
runner and Python contracts; existing CI invokes that runner for normal and race
gates, so a missing/skipped new suite fails without changing workflow configuration.
Hosted CI has not run for these uncommitted changes.

## Data safety and controlled deployment

All database mutations use unique disposable schemas with strict search paths.
Before/after both completed normal and race gates, all nine development public-table row counts and
SHA-256 fingerprints matched; test-schema inventory was zero before and after.
Migration 004 remains absent from public; no new migration was applied there.
No development sessions, accounts, containers, routes or existing migrations were
changed. Private fingerprints/logs/coverage remain ignored under `.tmp/`.

Deployment is blocked until a separately approved fresh-login cutover: back up and
rehearse; drain every legacy API instance; apply missing migrations in order; apply
006 using its transaction; explicitly revoke legacy NULL-bound sessions; rotate the
tenant signing key privately; start only epoch-aware validators; verify fresh login
and legacy rejection on every instance. With a privately configured approved DSN,
the migration command is:

```sh
# NOT executed against development. Requires 001–005 and explicit cutover approval.
PGOPTIONS='-c lock_timeout=5s -c statement_timeout=60s' \
  psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -f migrations/006_tenant_authentication_epoch.sql
```

No mixed old/new validators or missing-epoch grace period. Roll forward after
cutover; never restore the old validator, reset epochs or backfill legacy sessions.
The existing development API is deliberately not restarted onto this binary.

## Limits and changed files

In-flight work authorized before a committed suspension may finish; this is not
request cancellation. Tenant-first locking serializes competing issuance/status
operations; parent row locks can delay login/refresh during tenant writes.
PostgreSQL may abort contending transactions (including deadlocks).
Network failure during commit can leave an ambiguous outcome: no credentials are
returned on error, and callers must authenticate afresh rather than assume rollback.
Startup guards cannot defend against a database owner disabling protections later.
Production DB privilege separation, platform MFA/recovery and invitation recipient
verification remain prerequisites. Tenant creation remains CLI-only.

Production changes: migration 006; `internal/auth/{epoch,models,token,repository}.go`;
`internal/access/access.go`; `internal/rbac/{policy,permission_source}.go`;
`internal/database/tenant_epoch_schema.go`; `internal/config/{config,platform}.go`;
`cmd/api/main.go`, `.env.example`, `compose.yaml` (audience wiring only).

Tests: new auth epoch integration and database guard tests; existing auth token,
repository/login-audit tests; access, RBAC policy/cache/adapter/repository tests;
config, platform realm, provisioning, user/tenant service and management HTTP test
fixtures. Gate: `scripts/{run-integration-tests.py,test_integration_runner.py}`.
Documentation: README, AGENTS.md, architecture decisions, implementation plan and
this report. No dependencies, HTTP registrations or earlier migration files change.

Stop here for review. Lifecycle/invitation routes, development cutover and this
stage's commit require further approval.
