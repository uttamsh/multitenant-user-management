# Phase 10.2 — Implementation and validation plan

**Original Phase 10.2 plan with subsequent approved implementation notes.**
This document alone does not authorize migration execution or deployment.
See the [HLD](phase10-hld.md), [LLD](phase10-lld.md) and
[decision register](phase10-architecture-decisions.md).

**Approved ordering update:** following the local Phase 10.5 checkpoint, the
operator requested authentication epoch enforcement next as **Phase 10.6**
(originally 10.8 below). Tenant lifecycle APIs, originally numbered 10.6, remain
deferred until invitation and epoch gates pass. This update does not authorize
development migration execution, route publication or further commits.

## Starting evidence and compatibility gates

Local branch is `feature/phase-10-platform-admin`; HEAD and peeled `v1.0.0` are
`98c231280b586b20d730329593c04df5aa37b482`. The Phase 10.1 analysis was already
untracked before 10.2. Baseline has 30 API operations, twenty tenant permissions,
nine tables and migrations 001–003. Existing tenant creation is CLI-only; proposed
platform routes do not retroactively remove that assignment caveat.

All future work preserves handler/service/repository separation, tenant-only JWT
context, cross-tenant 404, current permission checks, atomic required audits and
explicit operator CLI flags. No real existing database is a fixture. Integration
tests use isolated schemas and explicitly configured database URLs; CI must fail
if mandatory suites skip. Retain existing Docker/Swagger/startup support and guard
against accidentally changing tenant DTOs while extracting primitives.

Recommended dependency order:

```mermaid
flowchart LR
  A[10.3 DB and identity] --> B[10.4 platform auth and policy]
  B --> C[10.5 shared provisioning]
  C --> D[10.7 invitations]
  A --> E[10.6 epoch enforcement, formerly 10.8]
  D --> F[10.8 tenant lifecycle implementation, originally 10.6]
  E --> F
  B --> G[10.9 platform audit retrieval]
  F --> H[10.10 full validation]
  G --> H
```

Implement epoch enforcement before exposing platform suspension/reactivation.
Internal services/tests may land with
features disabled; do not publish an incomplete platform API. Keep both platform
and onboarding flags off until complete private-development route bundles pass
their dependency tests. No temporary unauthenticated routes or permissive policy.

## 10.3 — Database and platform identity foundation

**Proposed files:** `migrations/004_platform_foundation.sql`,
`internal/platform/auth/models.go`, `repository.go`, `repository_test.go`,
`repository_integration_test.go`; `internal/platform/access/catalog.go`;
`internal/platform/abuse/{models,repository}.go`; `internal/platform/audit/repository.go`;
`cmd/platform-admin/main.go`; `internal/database/platform_schema.go` and tests.
Modify `internal/config/{config,config_test}.go`, `.env.example` only with safe
placeholders, and schema test harnesses where necessary. No source changes now.

004 depends on unchanged 001–003 and creates LLD P1–P10, singleton, fixed role/
permission seeds and triggers. No human credentials/default administrator. Bootstrap
requires protected password input and explicit CLI consent, one transaction for
user/role/audit, initial-only guard and no password reset on rerun. Staff suspension
must increment epoch/revoke families; last active owner cannot be removed through
operator service. Operator credential compromise remains a trust boundary.

**Acceptance/tests:** UUID/email uniqueness, role/grant reverse FKs, no cross-plane
identity FK; bcrypt policy; concurrent bootstrap exactly one owner initialization;
audit-insert and commit failure rollback; same email in tenant/platform tables
confers no cross-authority; staff suspend/reactivate epoch cannot revive sessions;
security revision transactional rollback; schema guard detects missing/disabled
triggers and wrong column types. Verify all role templates have exact grants and
unknown catalog pairs are rejected. No HTTP registration enabled yet.

**Rollback:** flags remain off, stop using new operator command, retain additive
tables and audits. Do not drop data or change v1.0.0. Bootstrap/grants are privileged
mutations requiring separate execution approval, even after code approval.

### Phase 10.3 implementation scope update

Migration 004 and platform identity/operator repository foundation are implemented;
actual checks are recorded in [Phase 10.3 validation](phase10-3-validation.md).
P1–P10 are included; invitation/idempotency/tenant epoch additions remain 005/006.
The existing API/configuration/wiring are unchanged: platform readiness is an
explicit operator guard, not a new tenant startup dependency. Rate-budget storage
exists, but limiter execution is deferred to 10.4; no HTTP protection is claimed
from a storage model alone. No platform login or JWT implementation is included.

The user-approved development defaults are access TTL 15m, absolute session 24h,
invite 24h/256 bits, idempotency 24h, page 20/max 100; they supersede earlier design
defaults without production guarantees. Auth configuration/delivery adapters and
recipient verification remain later-stage work. Audited revocation/reissue for
blocked onboarding is the updated design direction: review explicit operator
unblock/authorization semantics before implementing 10.7, never implicitly unblock
via acceptance/reactivation. Existing design documents are retained.

## 10.4 — Platform authentication and authorization

**Proposed files:** `internal/platform/auth/{service,token,middleware,handler}.go`,
focused unit/integration tests; `internal/platform/access/{policy,transaction}.go`
and tests; `internal/platform/abuse/{service,middleware}.go` and tests.
Modify server wiring/config/startup tests behind default-off guard. Update Swagger
annotations/generated contracts when coherent bundle is published, not claiming
new paths are currently live. Reuse existing jwt/bcrypt/pgx/crypto-random primitives
without importing tenant Identity into platform context.

**Acceptance/tests:** full cross-context matrix (same/different UUID, wrong key,
issuer/audience/context/version/algorithm, missing sid/epoch, oversized JWT,
expired/future-issued claims). Login/session/audit atomicity; dummy-password unknown
path; malformed body fields; generic 401; current-session validity on every request;
multiple-role permission union, denied rights and ordinary platform staff 403;
security-lock transaction callback suppression after grant removal; family refresh
rotation, concurrent replay revocation, replay audit **commits** despite 401;
logout/suspension invalidates an existing access JWT across two service instances.
DB errors never authorize. Rate counters persist across failed auth transactions,
bound cardinality and share budgets across instances, generic 429/Retry-After;
cleanup/failure fail closed. No password/hash/raw secret in captured logs/audits.

**MFA/recovery design acceptance:** no public staff signup/reset; initial build
refuses production/staging platform enablement. Private CIDR checks cannot trust
unconfigured forwarding headers. Document separate future assurance/enrollment/
step-up/recovery tests before removing that restriction. Auth-only internal tests
may run now; platform registrar remains disabled until the complete route bundle.

**Rollback:** disable feature routing, retain key/session/audit data; invalidation
must not be undone. No fallback accepting tenant credentials on platform endpoints.

### Phase 10.4 implementation status

Platform token/session services, live identity/permission checks, write transaction
guards, shared abuse budgets and private Gin components are implemented; see
[Phase 10.4 validation](phase10-4-validation.md). Policy is a separate
`internal/platform/policy` package to keep the catalog free of an authentication
dependency cycle. SQL remains repository-owned. Actual cmd/api registration and
Swagger publication remain deferred; PLATFORM_ENABLED=true fails startup while
the bundle is incomplete. No migration or development bootstrap was performed.
The mandatory PostgreSQL gate now requires seven suites. MFA/recovery, onboarding,
tenant epochs and public/production exposure remain outside this stage.

## 10.5 — Shared transactional provisioning

**Proposed files:** `internal/provisioning/{models,service,repository,template,idempotency}.go`
and unit/integration tests; `migrations/005_tenant_onboarding.sql` (O1–O5 plus
tenant list index/guards); Tx helpers in existing tenant/RBAC repositories/bootstrap.
Modify `cmd/provision-tenant/main.go` to call explicit legacy modes, maintaining its
flags and output semantics; do not expose invitation REST until 10.7 is complete.

**Acceptance/tests:** legacy create-only stays active/no invitation; legacy selected
existing-user bootstrap still initial-only and refuses pending onboarding; common
template matches exactly current twenty tenant grants. New invitation mode creates
only suspended tenant/pending role/invitation hash, zero membership/assignment;
required platform + tenant mirror audits, actor provenance and target IDs correct.
One Tx owns everything. Duplicate same-key/same-body concurrency replays one 201
metadata result; changed fingerprint 409; different actor cannot replay another's
metadata; duplicate tenant code 409; failed transactions release reservation.
Failure injection at every write/commit leaves no partial tenant/grants/invite/key.
No delivery before commit/after rollback or on replay; no raw token in replay rows.

Test O1 pending constraints and completion-only guards. After completed onboarding,
normal tenant role deletion/initial-user soft deletion must remain permitted:
release prepared_role_id while retaining immutable historical role identifiers.
This prevents history FKs from silently breaking existing RBAC behavior.

**Rollback:** disable new provisioning path; preserve committed resources and
audits. Never delete a tenant to compensate for a post-commit delivery failure.
Retain legacy wrappers/common primitives rather than restoring split commits.

### Phase 10.5 implementation status

The common transaction-aware provisioning core, shared tenant catalog/validation,
legacy CLI compatibility wrappers, 005 O1–O5 storage foundation and scoped
idempotency/concurrency/audit logic are implemented. See
[Phase 10.5 validation](phase10-5-validation.md). The public platform operation
remains unconditionally unavailable; tests alone invoke private pending preparation
through a hash-only invitation fixture. No production invitation factory, delivery,
acceptance, recipient proof or new route is present. Verification/delivery tables
are schema foundations, not implemented lifecycle workflows. Real platform
publication still depends on invitations/epoch enforcement and explicit security/exposure review.
The runner requires eight suites; all five DB URL variables must be set for its
PostgreSQL gate. The Phase 10.1–10.4 checkpoint is local commit
`e52b6c5a0c4fc0efc6bc9f570ec095cfd6b2ca4e`. Phase 10.5 and AGENTS.md were approved
and checkpointed locally as `3b3faeb6ffd4a3896db310ee8f834d2bc1c4f68b`.

## 10.7 — Invitation lifecycle (before publishing tenant lifecycle APIs)

**Proposed files:** `internal/invitation/{models,handler,service,repository}.go`,
`internal/identityproof/{credentials,verification}.go`,
`internal/invitationdelivery/{delivery,development}.go`, test in-memory adapter and
unit/integration/HTTP tests. Extend config/schema guards/Swagger only for completed
contracts. No new migration beyond reviewed 005 unless review discovers a concrete
missing constraint; do not silently expand schema.

**Acceptance/tests:** 256-bit purpose-specific random secrets, hash-only storage,
strict input/expiry boundary and DB time after lock wait. Inspect/challenge responses
do not enumerate global users. Existing identity with no target tenant membership
can prove account+mailbox and join without profile/password overwrite. Password-only,
invitation-only, mismatched mailbox/identity/challenge, deleted-user collision,
concurrent global email creation, replaced password/email snapshots all fail safely.
New registration only through valid invite+proof. Revoked/expired/consumed tokens
never restore memberships. Historical suspended/removed membership/grants conflict.
Race accept/accept and accept/revoke/reissue/suspend: exactly one valid committed
outcome, no privilege leak. Membership+role+proof consumption+activation+audits
rollback together. Template tampering and administrative block deny activation.

Delivery tests observe committed rows only; provider timeout/receipt failure/crash
can leave unknown/manual_required without false mailbox verification. Reissue
invalidates old generation/challenges and idempotency does not resend. Fake/manual
delivery never supplies production assurance; explicit test fixtures are labeled
development-only. No secret in logs, file names, response metadata or audit; private
file adapter uses 0600 and exclusive creation. Real provider is a separate approval
gate and is not required to pretend a development smoke test verifies a mailbox.

**Rollback:** turn onboarding off; revoke only specifically approved unused test
invites in testing, retain real state/history. Never unconsume proofs or undo
accepted memberships automatically. Lost delivery is handled by explicit reissue.

## 10.6 — Authentication epoch enforcement (originally 10.8)

**Implemented files:** `migrations/006_tenant_authentication_epoch.sql`,
`internal/auth/epoch.go` and `epoch_integration_test.go`. Modify
`internal/auth/{models,token,repository,service,middleware}.go`,
`internal/rbac/{policy,permission_source}.go`, `internal/access/access.go`,
tenant status Tx helper, schema guards/startup/config and focused existing tests.
See [Phase 10.6 validation](phase10-6-validation.md). No DTO/URL
changes beyond required JWT/session semantics; current logout behavior otherwise
remains tenant-specific, not a new global family feature.

006 adds E1/E2 and a new epoch/status guard/revocation trigger alongside all seven
003 triggers. Preserve 001–003 verbatim. Runtime guard verifies the required schema
and trigger functionality. Missing epoch schema must not silently disable checks.

**Acceptance/tests:** reject every legacy/missing/malformed v2 epoch/audience/context
claim; do not backfill legacy refresh rows into valid sessions. New login/refresh
bind to locked current epoch. Cold/warm cache fills and hits verify live identity
plus epoch; fills keep revision/permission snapshot coherent. Distinguish inactive
403 from active stale-epoch 401 in query results, rather than converting all absent
rows into the same status. Transaction checks reject stale identity before callback.

Exercise active→suspended→active using same JWT and every pre-suspension refresh:
never valid again, on two independent caches/API instances. Legacy tenant-status
API and platform/internal status paths both advance epoch/revoke rows; status
no-op and reactivation never reset it. Test direct SQL transition, rollback after
audit/commit rejection, revision-trigger coexistence and counter overflow failure.
Concurrent login/refresh/suspension follows tenant-first lock protocol; suspended
state cannot issue usable credentials. Test writes waiting on tenant lock, reads
authorized before commit, and avoid claiming in-flight request cancellation.

**Controlled cutover requiring separate approval:** back up/rehearse without
touching development data; announce reauthentication; stop/drain all old API
instances; apply 006 in reviewed transaction; revoke legacy refresh rows via an
explicit maintenance transaction, record operator evidence; rotate tenant signing
key; start epoch-aware binary with platform flags still off; verify health/readiness,
fresh login and legacy rejection on every instance. Key/credential output stays
private. No mixed old validators, automatic production data updates or online
“accept missing epoch as zero” interval.

**Rollback boundary:** schema addition alone before issuance can leave features
disabled. After cutover, never deploy the old validator or reset epoch/revocations.
Roll forward or use an epoch-aware compatible binary. Emergency key/session
invalidation, if required, needs explicit operator approval; no dropping history.

## 10.8 — Tenant lifecycle APIs (originally 10.6; after invitation/epoch gates)

**Proposed files:** `internal/platform/tenant/{models,handler,service,repository}.go`
and unit/integration/HTTP tests, platform registrar in `internal/server`, wiring
in `cmd/api/main.go`, config, annotations/generated Swagger and doc contract tests.
Uses 004–006; no separate migration expected.

**Acceptance/tests:** exact LLD route/permission mappings, create requires both
tenant-create and invitation-create grants, strict DTOs/no arbitrary role/user
selectors, name/code policy parity, version stale 409, pagination/filter bounds,
list order and no credential/tenant-user data leakage. Platform JWT denied on
tenant APIs; tenant JWT denied on every platform API. Ordinary member 403 and
missing token 401; authorized mismatch invitation/tenant 404. Permission removal
immediately blocks existing staff JWT; transaction recheck catches revocation
between middleware and mutation.

An active-to-suspended transition increments epoch and revokes all tenant refresh.
Suspension also revokes pending invites/proofs, blocks pending onboarding and audits
in one Tx, including a pending tenant already having suspended status (no epoch
increment is needed there because it cannot yet issue tenant sessions). Reactivation of
completed tenant preserves epoch and leaves all old credentials invalid. Pending
onboarding returns 409 rather than activating without consent. An administrative
block is intentionally not cleared by invitation reissue; recovery/unblock of
that pending flow remains an explicit reviewed operator/product decision.

**Exposure:** publish only coherent fully tested private-development platform
auth/lifecycle/invitation bundle; until then default-off. Do not temporarily expose
create without recipient verification or status APIs without epoch. Production
remains refused even when controlled-development validation succeeds.

**Rollback:** disable new route bundle, retain tenant epoch enforcement and
committed state/audits. Do not reactivate tenants or undo grants as deployment
rollback. Legacy tenant CLI and tenant route contracts remain supported.

## 10.9 — Platform audit retrieval

**Proposed files:** `internal/platform/audit/{models,handler,service}.go`, read
repository and tests, platform registration/Swagger contracts. Uses existing new
P9 indexes; no mutation endpoint or deletion migration.

**Acceptance/tests:** platform_audit:read required, stable bounded pages/time ranges,
filter UUID validation, 401/403, zero tenant business audit access, fields actor/
action/target/time/correlation accurate; bigint IDs serialize safely; no sensitive
metadata on any path. Runtime append-only policy blocks UPDATE/DELETE on audit
history; no unauthenticated export. Failure returns sanitized 500. Audit creation
has already been required in earlier stages; retrieval is not a reason to defer
transactional logging.

**Rollback:** unregister retrieval only, retain write/audit enforcement and records.

## 10.10 — Full validation and release review

**Proposed files:** new cross-context HTTP/integration suites under
`internal/server` and relevant domain packages; update schema/test harnesses,
Swagger generation/contract tests, README, design/ER/requirements docs and a new
`docs/phase10-validation.md`. Any CI adjustment must preserve mandatory PostgreSQL
16 suite execution and artifact separation; no passing claim for skipped tests.

Run gofmt, go mod tidy (review any dependency delta), go build ./..., go vet ./...,
go test ./... -count=1, CGO_ENABLED=1 go test -race ./... -count=1, isolated-schema
PostgreSQL tests with mandatory URLs and separate unit/integration coverage.
No new dependency is planned; revisit explicitly if MFA/provider implementation
later requires one. Generate Swagger with existing script; test actual router
method/path/security/DTO/permission parity for baseline and enabled bundles.

Required end-to-end matrix: bootstrap → platform login → idempotent provision →
delivery/proof → existing/new accept → tenant login → ordinary RBAC access →
suspend → old access/refresh denial → reactivate → old tokens still denied →
fresh login. Include parallel requests, two instances, family replay, ordinary
staff denial, tenant cross-isolation, same UUID across contexts and DB failures.
Failure injection checks audits and all-or-nothing state, including deferred
constraint commit rejection. Test role deletion after onboarding completion so
new FKs do not become accidental baseline restrictions.

Validate additive migrations in fresh/upgrade isolated schemas, startup guards,
documented session cutover and rollback rehearsal. Controlled Docker/image/runtime
checks require separate authorization before touching existing containers. Never
reuse development identities/roles/data as disposable fixtures without approval.
Inspect Git diff/secret artifacts and preserve original migrations/tag.

**Acceptance:** actual command outputs/versions/skips recorded, no security-critical
failures, exact implemented routes documented, independent review of recipient
assurance and epoch concurrency, explicit production limitations retained. A
successful private-development test does not approve public exposure or deployment.
No commit/push/merge/release/deploy without later approval.

## Threat-to-test checklist

| Threat | Required mitigation and observable test |
| --- | --- |
| Cross-context substitution | Distinct key/issuer/audience/type/version + typed contexts; full two-way substitution rejected 401, including coincident UUIDs |
| Platform escalation / bootstrap compromise | Finite grants, operator-only initial bootstrap, no bypass, last-owner guard, protected password input; refused unauthorized grants and reruns leave state/audit consistent. Compromised operator remains a risk requiring recovery/MFA controls |
| Tenant business leakage | No platform user/business APIs; target scope bound after permission check; authorized wrong-tenant invitation 404, tenant business resource wrong-tenant 404 |
| Duplicate provisioning | Atomic key/fingerprint/code uniqueness; concurrency creates one resource and one initial delivery effect |
| Invitation theft/replay | Independent mailbox challenge plus existing password where applicable, purpose/hash/expiry/consumption/revocation; stolen invite alone cannot assign membership |
| Pre-registered email identity | Challenge bound to current invite/email/user UUID; password alone insufficient; no overwritten credentials or silent attachment |
| Concurrent acceptance / reissue | Tenant/invite/proof locks, one winner and fixed template; no duplicate assignments, no token resurrection |
| Tenant suspension/reactivation | Epoch+refresh revocation same Tx; old JWT/refresh never valid after reactivation even with warm cache/two instances |
| Stale staff/tenant authorization | Live DB validity/revision/epoch and uncached write rechecks; role revocation suppresses callback, DB error fails closed |
| Audit tampering / transaction failure | Required atomic audit, append-only runtime privilege, retained history; failed audit/commit rolls back grants/session, replay rejection still commits revocation. DB owner remains trusted |
| Delivery failure / secret leakage | Post-commit-only adapter, no durable bearer, explicit reissue after loss; failure/retry/crash tests and log/response assertions |

## Phase 10.2 documentation checks

This phase only inspects source and creates four Markdown design documents.
Record actual static check results in the task report: intended changed paths,
relative links, fenced/Mermaid block balance, proposed schema/route inventory,
`git diff --check` and untracked-document whitespace checks. Do not claim these
checks execute Mermaid rendering, implement SQL constraints or validate the future
authentication protocol. No new Go, PostgreSQL, provider or container behavior is
tested during architecture documentation work.

Actual 10.2 checks on 2026-12-25: relative file links and Markdown fence balance
passed for all four documents; four Mermaid blocks counted (not rendered).
Proposed inventory checks found 18 distinct method/path pairs, fifteen new tables
and two epoch additions; static baseline registrar inspection counted 30 operations.
`git diff --check` passed. Because the documents are untracked, each was also
checked with `git diff --no-index --check /dev/null <document>`: no whitespace
diagnostics. `git diff --exit-code` and `git diff --cached --exit-code` passed:
no tracked/staged production, migration, dependency, test or config changes.
The four new docs and pre-existing 10.1 analysis remain untracked; no commit/push
was performed. No Mermaid renderer, future SQL execution or runtime tests were
used to claim architectural correctness.

## Implementation-only checkpoint 44cef9f (historical)

10.7 invitation capabilities/development delivery and shared provisioning integration,
10.8 platform auth/lifecycle route composition, and 10.9 audit retrieval are now
implemented as an opt-in development/test bundle. 10.10 Swagger/configuration/docs
composition is implemented; **all new changes are untested**. The operator explicitly
excluded new tests, test execution, build/vet/race/CI/Docker validation and validation
reports in this pass. Therefore the validation/release portion of 10.10 remains
pending; previous phase evidence does not establish results for this source tree.

See [implementation guide](phase10-implementation.md) for actual contracts and
limitations. Default routes remain the baseline thirty. Platform/onboarding flags
must be enabled together; staging/production are refused. Development proof is
explicitly simulated; no real mailbox provider, MFA or secure recovery is claimed.
No migration, development data/container, test, dependency, commit or CI change was
made by this implementation. A separate future review/validation is required before
enabling the bundle. Existing CLI provisioning and v1.0.0 are preserved.

## Stabilization from checkpoint 44cef9f

The operator subsequently authorized build/vet/unit/PostgreSQL/race validation and
critical regression tests. The new mandatory `TestPostgresPlatformOnboarding`
suite covers actual guarded HTTP flows and isolated-schema lifecycle transactions;
the shared runner now requires ten suites and rejects missing/skipped children.
See [current stabilization evidence](phase10-stabilization.md) for actual outcomes.
Production provider/recipient verification, MFA/recovery, hosted CI, container
validation and deployment approval remain separate gates. Default flags stay off.
No existing migration or development data/container is changed, and no commit is
authorized by this stabilization instruction.
