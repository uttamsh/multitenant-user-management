# Phase 10.5 — Shared transactional tenant provisioning

Status: implemented for review; not production-ready. No Phase 10.5 commit or push,
new HTTP registration, development bootstrap/migration, tenant-session invalidation
or container lifecycle operation was performed. Actual application routes remain 30.

## Local checkpoint and preflight

The approved Phase 10.1–10.4 checkpoint is
`e52b6c5a0c4fc0efc6bc9f570ec095cfd6b2ca4e`, with message:

`feat: establish isolated platform identity and authentication foundation`

Branch remains `feature/phase-10-platform-admin`. The local annotated v1.0.0 tag
still peels to `98c231280b586b20d730329593c04df5aa37b482`. The checkpoint contains
only the reviewed 41 intended files (six tracked modifications and 35 new files),
including all architecture/validation documents. Private helpers, logs, coverage,
.env and other ignored artifacts were excluded; nothing was pushed or merged.

Preflight reviewed source, migrations, configuration, routes, tests and all Phase
10 documents. Stored seven-suite race events and focused HTTP/race evidence were
verified: required suite passes, no test-case skips, matched public-table hashes,
cleaned test schemas. Migrations 001–003 matched v1.0.0 byte-for-byte. A fresh
read-only PostgreSQL check confirmed database multitenant, no public platform_users
(004 absent), and no leftover auth/rbac/user/platform test schemas. No blocker was
found before the checkpoint; its working tree was clean afterward.

## Implemented architecture and compatibility

`internal/provisioning` now owns tenant-create validation, common transaction-aware
tenant/role/permission seeding, operator workflows and the internal platform pending
orchestrator. `internal/tenantpermissions` owns the single twenty-permission tenant
catalog. RBAC's public Catalog still returns the same types/keys/order; its generic
permission seeder delegates to the shared Tx primitive. No permission-cache bit
positions, DTOs or tenant permission meanings change.

Existing tenant.NormalizeCreate/Repository.Provision and rbac.Bootstrap are thin
compatibility wrappers. The existing CLI's flags, stdout success shapes and modes
are preserved:

- Create-only produces an active tenant and operator-source tenant audit, without
  automatically creating a user, role, membership or invitation.
- Approved initial bootstrap requires a non-deleted known global user. New-tenant
  mode creates membership/default role/all twenty grants/assignment; existing-tenant
  mode requires active tenant and active non-removed membership. Existing roles,
  assignments or bootstrap history refuse reinitialization. A tenant with onboarding
  state cannot be adopted through this legacy bootstrap path.
- Operator tenant audits keep actor_id NULL and administrative_cli provenance;
  the selected administrator is not falsely attributed as the operator. Original
  per-grant related IDs and audit action names remain.

The legacy wrappers continue to work with 001–003: their onboarding-state check
first tests whether the new table exists. They do not require 004/005 for tenant-only
operation. Existing startup guards/Compose/configuration/tenant JWT logic are not
changed. Code normalization remains trim-only with lowercase ASCII pattern
validation; uppercase new codes remain rejected rather than silently converted.

## Platform and invitation boundary

The exported ProvisionPlatform method always returns
ErrInvitationLifecycleUnavailable before touching the database. No configuration,
handler, CLI flag or exported factory setter enables it. There is no new HTTP route.

An unexported pending preparation path, exercised by tests, accepts a hash-only
invitation fixture boundary and uses Phase 10.4's policy.WithTransaction. It requires
platform_tenant:create AND platform_invitation:create, validates live actor/session/
epoch/grants in the write transaction, then creates a suspended tenant, fixed
unassigned administrator role/grants, pending onboarding and invitation hash,
attributed platform/tenant mirror audits and replay metadata. It returns only
committed pending metadata in internal tests, never an onboarded tenant or token.
There is no production seed factory, delivery, acceptance, verification flow or
post-commit notification. Real invitation integration remains Phase 10.7 review.

No user is created, looked up by invitation email, attached or granted a tenant role
for a platform-originated pending operation. Coincident platform/global-user UUIDs
and an existing recipient email confer no membership. Platform audit actor IDs
refer to platform_users; mirrored tenant audits have NULL actor_id and carry the
platform event/correlation/related IDs. No credentials/request bodies enter audits.

## Migration 005 and dependencies

`migrations/005_tenant_onboarding.sql` is additive and depends on unchanged 001–004.
It is tested only in disposable schemas and is not applied to development public.

| Table | Foundation / integrity |
| --- | --- |
| tenant_onboarding | Tenant PK/FK; canonical recipient; fixed template version/hash; tenant-composite prepared-role FK; pending/active/cancelled state, block flag, completion identity/time and positive version. Historical role UUID retained after releasing live prepared-role FK |
| tenant_invitations | 32-byte unique digest; composite tenant/recipient FK; role identity guard; generation/one-pending uniqueness; expiry/consumption/revocation constraints; historical role UUID has no permanent live-role FK, so history does not block post-completion role deletion |
| invitation_verifications | Schema only for 10.7: invite/recipient composite FK, optional expected user, unique 32-byte challenge hash, purpose/expiry/consumed/revoked checks and one pending challenge |
| invitation_delivery_attempts | Schema only: invite FK plus composite invite/verification FK prevents cross-invitation delivery linkage, bounded enums, attempt uniqueness and completion-state checks; no secret payload |
| platform_idempotency_records | Actor FK; actor/operation/key-hash uniqueness; 32-byte request fingerprint; bounded metadata response; 201/resource/expiry constraints; expiry index; deferred complete/credential-free response validation |

All FKs use NO ACTION, with no cascading deletions. The tenant status/time list
index is added. Deferred guards prevent pending tenants activating/receiving members
or assignments, and prevent committing incomplete replay reservations. Initial
onboarding must start pending; immutable recipient/template/role identity and
consumed/revoked invitation state cannot be rewritten. Completion transition guards
require active membership/role and matching accepted/consumed invitation/proof
records, but no acceptance implementation is exposed. Composite FKs replace the
LLD's proposed delivery-relationship trigger with direct declarative enforcement.

The full O1–O5 schema follows the approved 005 dependency grouping. O3/O4 are storage
only, not premature delivery/verification features. Tenant authentication epochs
remain deferred to 006/10.8; no session compatibility cutover occurs here. New
platform code cannot be published until invitation/epoch/security prerequisites
are implemented. Applying any migration to development still requires approval.

## Transactions, concurrency and idempotency

Each legacy operation begins one transaction, passes that pgx.Tx through every
mutation/audit and returns no result until Commit succeeds. Platform preparation
uses the policy-owned transaction rather than beginning a nested one. Store
primitives never query the pool in place of the supplied transaction.

Lock order: platform security/session authority → actor-scoped replay key → selected
or newly inserted tenant → role/onboarding/invitation resources. Legacy bootstrap
locks an existing tenant first. Global permission seeding follows a consistent
catalog order with unique resource/action constraints. The security SHARE lock is
retained through commit; concurrent role revocation or suspension waits. A write
already authorized under that lock may commit first; requests afterward fail or
cannot replay metadata. This is serialization, not retroactive cancellation.

Idempotency keys are 16–128 visible ASCII bytes. Only SHA-256 hashes persist, scoped
by platform user UUID and operation. Fingerprints include normalized name/code,
PostgreSQL-lowercased recipient, method/path/operation and pinned template version/
hash. JSON property ordering and email case/outer whitespace do not create different
requests. Same key with different canonical input returns conflict.

The unique insertion reserves a transaction-local replay row. Concurrent identical
keys wait and replay the committed metadata without invoking the invitation seed
again. Different keys with the same tenant code resolve through PostgreSQL's tenant
code unique constraint: one wins, the other rolls back completely. The stored 201
metadata is stable pending metadata; future resource changes are read separately.
Replay is reauthorized before any metadata is returned and cannot cross actors.

Retention is 24h from record creation (expiry assigned from DB time during the
transaction). Reuse after expiry may perform a new operation; callers must not
assume infinite idempotency. Lazy cleanup deletes only the current actor/operation/
key's expired metadata, never the tenant, invitation or audit history. The operation
scope is enforced in the schema; reissue workflow remains unimplemented.

This is a 24h replay-eligibility window, not a guaranteed physical purge deadline:
unused expired keys can remain until bounded, explicitly approved metadata
maintenance is added. Current lazy cleanup touches only the retried scope. No
unreviewed global deletion/background job is introduced in this unpublished stage.

Audit, role, permission, context and known deferred-commit failures roll back all
rows, audits and the replay reservation. Retrying a rolled-back key works. A network
failure during COMMIT can leave the outcome unknown; no successful result is
reported. Once connectivity returns, a future enabled platform caller must retry
the same actor/key/canonical payload to reconcile, not invent another key. Legacy
CLI operations have no idempotency key and require operator reconciliation by tenant
code/UUID/audit before retry. No exactly-once client receipt or automatic repair is
claimed. Domain errors are preserved; other storage failures are sanitized.

## Validation

| Command / gate | Actual result |
| --- | --- |
| gofmt on affected Go files | PASS |
| `GOMAXPROCS=2 GOFLAGS=-p=1 go build ./...` | PASS |
| `GOMAXPROCS=2 GOFLAGS=-p=1 go vet ./...` | PASS |
| `GOMAXPROCS=2 GOFLAGS=-p=1 go test ./... -count=1` | PASS; database suites skipped only in this unit-only pass |
| Python integration-runner contract tests | PASS: six tests |
| Mandatory PostgreSQL normal runner | PASS: all eight required suites/children, no required-suite skips |
| Full CGO unit race detector | PASS: `CGO_ENABLED=1 GOMAXPROCS=2 GOFLAGS=-p=1 go test -race ./... -count=1` |
| Integration-enabled CGO race runner | PASS: all eight required suites/children, zero required-suite skips, all public fingerprints matched and no leftover schemas |
| Focused final provisioning suite under race detection | PASS, including additional legacy create/bootstrap deferred-commit rejection checks |
| Final Git/document checks | PASS: formatting, relative links/fences, tracked/untracked whitespace, unchanged 001–004/dependencies/auth/wiring/Compose and 30-route inventory |

The initial database run found a UUID/text cast mismatch in a constraint-test
fixture, not a skipped test. The fixture was corrected and the full eight-suite
normal gate rerun successfully. Resource-limited builds use GOMAXPROCS=2 and
GOFLAGS=-p=1; this changes parallelism, not packages, test count or race instrumentation.

After the complete eight-suite race gate, a focused final provisioning/race run
also verified deferred commit rejection in the separate legacy transaction owner:
no tenant/bootstrap result, membership/grant or audit survived. Full and focused
race snapshots both matched all public rows and had zero temporary schemas before
and after. The GitHub workflow YAML, PostgreSQL 16 service and fifth test URL were
parsed/checked locally; hosted execution remains pending.

TestPostgresProvisioning is mandatory alongside the original seven suites. Runner
and PostgreSQL-16 CI environment require PROVISIONING_TEST_DATABASE_URL in addition
to the original four URLs; missing configuration/result, failed Go exit or skipped
required suite/subtest fails the gate. CI's unit job unsets all five. Hosted CI has
not run these uncommitted changes.

New scenarios: actual CLI subprocess with private-schema DSN; create-only and both
known-user bootstrap modes; twenty grants/actor attribution; duplicate code;
canonical replay/fingerprint conflict; concurrent equal keys and different-key code
collisions; actor/key/operation isolation; denial after revocation/suspension;
database-observed blocking of concurrent revocation/suspension behind an in-flight
write; rollback at tenant/role/permission/grant/both-audit/onboarding/invitation/key
mutations and deferred commit; cancellation; pending-state/cross-tenant invitation
constraints; credential-bearing replay rejection; retention preserving history;
and the hard production invitation gate.

Tests create only unique provision_test_* schemas, restrict search_path with no
public fallback, close pools, drop only owned schemas and verify their removal.
The private validation launcher compares row counts and SHA-256 of ordered JSON
rows for all nine public tables before/after each gate. The normal run matched all
nine fingerprints and had zero temporary schemas before/after; public platform
tables remained absent. No existing administrator/tenant was reused as a fixture.

A final read-only query independently confirmed public.platform_users,
public.tenant_onboarding and public.platform_idempotency_records are all absent:
neither 004 nor 005 was applied to development public. An initial automatic
permission-review timeout on that redundant check was resolved by the permitted
single retry; the SELECT completed successfully with no mutation.

## Files and remaining decisions

New: internal/provisioning/{models,input,store,service,platform_repository}.go,
service_test.go, repository_integration_test.go; internal/tenantpermissions/catalog.go;
migrations/005_tenant_onboarding.sql; this report.

Modified: internal/tenant/{service,repository}.go; internal/rbac/{bootstrap,models,
repository}.go; the foundation integration harness (keeps testing its original first
four migrations while permitting later files); mandatory runner/contracts/CI;
README and implementation-plan status. No dependencies, current HTTP contracts,
tenant auth/session behavior or migrations 001–004 change.

Before Phase 10.6 exposure: implement/review the real invitation factory, post-commit
delivery/recipient proof/acceptance (10.7), tenant epoch/refresh invalidation and
controlled cutover (10.8), plus controlled exposure and MFA/recovery requirements.
The platform operation stays non-callable until those dependencies are ready.
Resolve explicit unblock/reissue authorization for blocked onboarding before that
lifecycle; acceptance cannot silently clear administrative blocks.

No code-level blocker remains after the completed race/final checks. Database owners remain trusted and can
alter protections. No throughput/latency benchmark, real mailbox ownership, public
platform smoke test or production readiness is claimed. Do not commit Phase 10.5,
push, merge, deploy or begin another stage without further approval.
