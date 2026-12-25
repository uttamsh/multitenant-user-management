# Phase 10.3 — Database and platform identity foundation

Status: implemented for review; **not production-ready**. No new HTTP APIs,
platform JWT/login, invitation acceptance or tenant lifecycle API is implemented.
Migration 004 has not been applied to the development `public` schema. No human
platform account was created outside disposable test schemas. No commit, push,
merge, deployment or container recreation was performed.

## Baseline and design reconciliation

Branch: `feature/phase-10-platform-admin`. HEAD and peeled local `v1.0.0`:
`98c231280b586b20d730329593c04df5aa37b482`. At start, all five Phase 10 design
documents were untracked; none was discarded. Analysis/HLD/LLD are preserved
unchanged. Decisions and implementation plan now record the approved scope/defaults.

The next migration is **004_platform_foundation.sql**, depending on unchanged
001–003. It implements LLD P1–P10 only. Onboarding/invitation/idempotency tables
remain planned for 005; tenant authentication epoch/refresh binding and controlled
legacy-session cutover remain planned for 006/10.8. Applying an enforcement trigger
now would break the required preservation of existing tenant sessions, so no
tenant epoch field or trigger is introduced in 004.

Development defaults are recorded as constants: platform access TTL 15 minutes,
absolute platform session lifetime 24 hours, invitation TTL 24 hours/256-bit entropy,
idempotency retention 24 hours, page size 20/max 100. They do not issue tokens or
configure an existing HTTP service. Runtime configuration/validation is later-stage
work, not a production guarantee. These replace earlier 5m/8h design proposals.
Audited invitation revoke/reissue for blocked onboarding is the updated direction;
precise operator/unblock authorization must be reconciled before implementing that
later workflow. No affected invitation component is implemented in this stage.

## Migration and integrity

| Table | Implemented constraints / purpose |
| --- | --- |
| platform_users | UUID PK; LOWER(email) unique across active/suspended identities; bcrypt-format hash with cost>=10; bounded name/email; active/suspended consistency; positive epoch/version; DB timestamps |
| platform_security_state | Singleton PK=1; nonnegative monotonic revision; deletion/truncation protected; operator/security-statement serialization |
| platform_roles | UUID PK, unique code/name, active flag, positive version and timestamps; owner/operator/auditor templates |
| platform_permissions | UUID PK; exact eight allowed resource/action pairs; unique pair; no wildcard/custom tenant grants |
| platform_role_permissions | Composite PK(role,permission), platform-only FKs and reverse index |
| platform_user_roles | Composite PK(platform user,role), platform-only FKs and reverse index |
| platform_sessions | Independent UUID family, platform user FK, positive epoch, password-only assurance, absolute expiry/order checks, revocation/reason consistency, user lookup index |
| platform_refresh_tokens | Unique 32-byte BYTEA digest, same-family composite parent FK, no self-parent, one child per parent, one current token per family, lifetime/state checks and expiry/family indexes |
| platform_audit_logs | Actor-kind/exclusive-actor constraints; retained actor/tenant FKs; action/target/correlation/time; bounded object metadata; append-only DML/TRUNCATE trigger and retrieval indexes |
| platform_abuse_buckets | Typed operation/kind, 32-byte key hash, composite window PK, nonnegative attempts, expiry index; storage only, no limiter execution yet |

All FKs use NO ACTION, with no cascading deletes. Session bindings/lifetimes,
refresh digests/parents and consumed/revoked state cannot be rewritten or restored
through ordinary UPDATE. Live family/epoch checks guard session insertion; refresh
insertion locks family and caps lifetime to its absolute expiry. Refresh rotation
and replay response logic are **not** implemented yet.

Five security tables have BEFORE-statement singleton locks and AFTER-statement
revision bumps (ten triggers). Credential changes advance the staff epoch and
revoke families/refresh records in the same transaction; identity version and
updated_at advance in the trigger. Session/refresh insertion and immutable-history
guards, monotonic security-state protection and audit/state retention complete
**18 platform triggers**. All seven existing tenant revision triggers remain
unchanged. An aborted transaction rolls back rows, revocations, audit and revisions.

Catalog content is deterministic; UUID identifiers use PostgreSQL defaults, so
IDs need not be identical across databases. Owner has eight explicit grants,
operator seven (tenant/invitation management), auditor two read grants. No role-name
bypass or default platform account/password exists. Separate tables/FKs reject
tenant user/role/permission UUIDs unless they independently exist in the proper
platform table; coincident UUID/email values do not link identities or confer
cross-context authority.

## Go implementation and operator boundary

- `internal/platform/auth`: distinct identity/user/session/hash-record models,
  development defaults, sanitized errors, transaction-aware create/assign/remove/
  status primitives, and a trusted `OperatorService` for initial bootstrap/status.
  Each security primitive takes the singleton lock before security reads/writes.
  The final active owner cannot be removed/suspended through these operations.
- `internal/platform/access`: fresh exact catalog/template slices and supported-pair
  checks. No HTTP permission policy/middleware is claimed yet.
- `internal/platform/audit`: typed operator provenance, transaction-only append,
  fixed relationship metadata for role assignments/removals. No arbitrary request
  body/secret metadata argument.
- `internal/platform/abuse`: storage model only. Future rate budgets are not active.
- `cmd/platform-admin`: explicit `--administrative`, operator reference and action;
  bootstrap requires a private regular password file, rejects symlinks/group/world
  permissions, bounds input and never prints credentials. Suspend/reactivate require
  platform UUID/current version. There is no public reset or account registration.
- `internal/database/platform_schema.go`: opt-in read-only guard for the operator
  command, checking existing 001–003 readiness plus platform column types/nullability,
  all 18 enabled platform triggers, singleton, exact catalog and role templates.
  It is not DDL attestation against a malicious database owner.

Bootstrap hashes before the main transaction and creates user/grant/audits atomically;
any account or historical bootstrap event blocks reinitialization. Audit failure
or deferred commit rejection returns no successful identity and retains no partial
account/grant. Operator labels are provenance, not independently authenticated
human identity. The command uses the existing config loader (including its tenant
JWT configuration requirements); no new HTTP/auth configuration is activated.

## Compatibility and deployment

Existing `cmd/api`, configuration, routes, tenant services/authentication/RBAC,
authorization schema guard, Compose, go.mod/go.sum and migrations 001–003 are
unchanged. Source inventory remains 30 application operations; existing Swagger
contract tests run in the regression suite. Tenant startup does not depend on 004;
the new operator command refuses to run without it. No automatic migration runs.

Future deployment order is 001 → 002 → 003 → **004**, then approved 005 and 006.
004 is additive and is compatible with an unchanged tenant-only binary; isolated
upgrade tests verify existing tenant JWT validity, refresh non-revocation and
authorization revision preservation. New operator features require 004. For 006,
drain all legacy validators, approve migration/session invalidation/key rotation,
and require fresh authentication. Mixed legacy and epoch-aware validators after
cutover are unsafe. Do not deploy v1.0.0 to bypass epoch enforcement after that
future boundary. No such cutover was performed now.

**Not executed:** after review/explicit database approval, the current local
Compose setup could apply 004 with:

```sh
docker exec -i -e PGOPTIONS='-c lock_timeout=5s -c statement_timeout=30s' \
  multitenant-postgres psql -X -U app -d multitenant -v ON_ERROR_STOP=1 \
  < migrations/004_platform_foundation.sql
```

The migration has its own BEGIN/COMMIT; do not remove them or run a database reset.
Rehearse on isolated schema first and retain backups/history. On failure psql stops
and the connection rolls back. Before any platform use, run the read-only readiness
guard and verify expected tables/triggers/catalog; do not initialize staff as an
implicit migration side effect. Rollback strategy is disable operator/new features
and retain additive tables/audits; no automated destructive down migration.

Proposed operator commands (not run on development data):

```sh
go run ./cmd/platform-admin --administrative --action bootstrap \
  --operator-ref '<non-secret-operator-reference>' \
  --email '<selected-platform-email>' --display-name '<selected-display-name>' \
  --password-file '<existing-private-0600-password-file>'

go run ./cmd/platform-admin --administrative --action suspend \
  --operator-ref '<non-secret-operator-reference>' \
  --user-id '<platform-user-uuid>' --expected-version '<current-version>'
```

Bootstrap is not recovery; repeated execution never resets existing credentials.
No platform login/refresh/logout command or endpoint exists at this stage.

## Tests and actual execution

Environment: Go 1.26.8 linux/amd64; local PostgreSQL 16 container, existing instance
and volume retained. Initial sandbox-only build encountered a cache write restriction;
requested checks then used normal existing Go caches with permitted execution.

| Check | Actual result |
| --- | --- |
| gofmt on new/modified Go files | PASS |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test ./... -count=1` | PASS; integration URLs unset in this unit pass, so PostgreSQL suites skipped here only |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | PASS: four runner contract tests |
| Mandatory PostgreSQL integration runner, integration URLs set, `-coverprofile=...` | PASS: all six required top-level suites and their mandatory children, no required-suite skips |
| Full unit race detector | PASS: `CGO_ENABLED=1 GOMAXPROCS=2 GOFLAGS=-p=1 go test -race ./... -count=1`; all packages passed, build/package parallelism bounded after interruption |
| Mandatory PostgreSQL race runner | PASS: `CGO_ENABLED=1 GOMAXPROCS=2 GOFLAGS=-p=1 python3 scripts/run-integration-tests.py -race`, invoked by private DSN/snapshot launcher; all six required suites, no required-suite skips |
| Git whitespace/source-preservation/document checks | PASS: `git diff --check`, individual untracked-file whitespace checks, gofmt check, relative links/fence checks, unchanged 001–003/dependencies/tenant wiring and 30-route source inventory |

The new suite is `internal/platform/auth/TestPostgresPlatformFoundation`. The
five pre-existing mandatory suites remain Authentication, Phase3, RBAC,
PermissionCache and Hardening. Runner now requires PLATFORM_TEST_DATABASE_URL in
addition to the original three URLs; missing configuration, missing pass, skipped
required child or failed Go exit is a failing gate. CI provisions the new variable
against its existing PostgreSQL 16 service and unsets it in the unit job. The
workflow has not been pushed/executed on hosted CI; local results are not hosted
success evidence.

The completed race event log has zero skipped **test cases**. Eight package-level
`skip` events represent `[no test files]` (baseline command/generated/middleware
packages and platform audit/abuse storage packages), not skipped integration
suites. Audit primitives are exercised through the foundation integration suite;
abuse limiter behavior is deliberately not implemented or claimed tested.

The normal runner was invoked by a private Go launcher loading the existing dotenv
configuration without printing the DSN, then setting all four test URLs only for
its child process. The resumed race launcher adds GOMAXPROCS=2/GOFLAGS=-p=1 to
reduce resource pressure, not to omit packages/tests. It runs the same mandatory
Python gate and CGO race instrumentation. The original unbounded race attempts
were interrupted with the tool runtime and are **unverified**, not counted as
successes; the completed bounded reruns above are the passing evidence.

New integration coverage includes fresh 001–004 and seeded 001–003 upgrade;
zero seeded humans; exact Go/SQL permission templates; duplicate identity/status/
password-hash/FK/role-assignment/catalog rejection; same UUID/email independence;
cross-plane user/role/permission FK rejection; 32-byte digest uniqueness, current
token uniqueness, same-family parent FK and absolute-expiry constraints; immutable
session/refresh/revocation and append-only history; concurrent initial bootstrap
and owner-removal races; suspension/reactivation epochs and family invalidation;
stale optimistic version; callback/audit/deferred-commit rollback of all state;
disabled-trigger/wrong-type/missing-grant readiness rejection. The suite contains
eight passing integration test/subtest events in the normal run. Unit tests cover
transaction failure boundaries, sanitized SQLSTATE mapping, validation, catalog,
secret model serialization, private-file input and schema guard failures.

An initial integration run exposed a PostgreSQL parameter-typing error in the new
status UPDATE. Explicit varchar casts fixed it; subsequent full normal integration
gate passed. This is a fixed implementation failure, not a skipped or ignored test.

## Data preservation and cleanup evidence

The private validation launcher uses the existing local database only to create
unique `platform_test_*` schemas (baseline suites use their own auth/rbac/phase3
prefixes), with search_path restricted to the owned schema and no public fallback.
Each test closes its pool, drops only its schema and verifies namespace removal.

Before/after normal integration, a read-only repeatable-read snapshot compared all
nine public tables using exact row counts and SHA-256 of ordered JSON row streams.
All matched; no values/passwords/token hashes were printed. Temporary test-schema
inventory was zero before and zero afterward. `public.platform_users` was absent
before and after. This is evidence for the observed validation interval, not a
claim that concurrent external writers are impossible. No user-selected accounts
or existing administrator grants were used as fixtures.

The tool runtime was replaced during the first race attempts; those incomplete
attempts are not counted as passes. Their private `/tmp` evidence was lost. The
normal integration pass and its preservation result had already been observed.
Resumed evidence is kept privately under ignored `.tmp/phase103-validation/`.
Container lifecycle commands were never issued. Both development containers were
healthy on the later read-only check, but observed uptime changed from hours to
minutes across the infrastructure interruption. The cause and uninterrupted
container identity/uptime are therefore **not verified**, rather than claimed
unchanged. No application or Compose restart was performed by this task.

## Files and remaining scope

New source/migration/test files:

- `migrations/004_platform_foundation.sql`
- `cmd/platform-admin/main.go`, `main_test.go`
- `internal/database/platform_schema.go`, `platform_schema_test.go`
- `internal/platform/access/catalog.go`, `catalog_test.go`
- `internal/platform/audit/repository.go`
- `internal/platform/abuse/models.go`
- `internal/platform/auth/models.go`, `operator.go`, `repository.go`,
  `repository_test.go`, `repository_integration_test.go`

Modified: `README.md` (current four-URL/six-suite instructions while preserving
historical Phase 9 hosted evidence), `.github/workflows/tests.yml`, `scripts/run-integration-tests.py`,
`scripts/test_integration_runner.py`, plus the pre-existing untracked
`docs/phase10-implementation-plan.md` and `docs/phase10-architecture-decisions.md`.
New report: `docs/phase10-3-validation.md`. All five earlier design documents remain.

Deferred: platform JWT/login/rotation/replay/middleware/limiter behavior (10.4),
shared provisioning/idempotency (10.5), lifecycle API exposure (10.6, only after
epoch enforcement), recipient proof/invitation delivery/acceptance (10.7), tenant
epoch/cutover (10.8), audit HTTP retrieval (10.9) and full release review (10.10).

Security limitations: database owners can drop/disable triggers; least-privilege
runtime/operator/migration roles and external audit retention still need deployment
review. Last-owner protection is enforced by locked operator repository operations,
not a guarantee against arbitrary owner SQL. No network abuse protection exists
merely because storage is present. MFA, verified recovery, controlled exposure,
separate platform signing configuration and real recipient verification remain
release prerequisites. No production readiness or later-stage functionality is
claimed. Applying 004 to development still needs explicit approval.

The completed PostgreSQL race run repeated the public-data fingerprint comparison:
all nine tables matched, test schemas were zero before and afterward, and platform
tables remained absent from public. Both normal and race required gates passed.

**Phase 10.4 recommendation:** the code/test foundation is ready for review before
platform authentication work. No implementation-test blocker remains. Applying 004
to development and executing any operator bootstrap still require approval; hosted
CI and the infrastructure-uptime limitation remain unverified as described above.
Do not commit, push or start 10.4 without approval.
