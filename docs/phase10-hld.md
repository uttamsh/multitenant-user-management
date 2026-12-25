# Phase 10.2 — Platform administration HLD

**Proposed design; not implemented or production-ready.** Scope is a control plane
inside the existing Go/Gin/pgx modular monolith and PostgreSQL database. No Redis,
message broker, microservice or deployment change is required by this design.
See [decisions](phase10-architecture-decisions.md), [LLD](phase10-lld.md) and
[implementation plan](phase10-implementation-plan.md).

## Baseline findings and reuse

Verified local baseline: branch `feature/phase-10-platform-admin`, HEAD and peeled
`v1.0.0` commit `98c231280b586b20d730329593c04df5aa37b482`. The Phase 10.1 analysis
was already untracked at task start. Baseline application routes and production
code are not changed by these documents.

| Source | Existing behavior | Intended reuse / boundary |
| --- | --- | --- |
| [CLI](../cmd/provision-tenant/main.go), [tenant service](../internal/tenant/service.go), [bootstrap](../internal/rbac/bootstrap.go) | Opt-in create-only or explicit initial existing-user bootstrap; own transactions | Keep flags and semantics; extract shared Tx primitives and validators. REST uses invitation mode only |
| [Users](../internal/user/repository.go), [001](../migrations/001_init.sql), [002](../migrations/002_membership_lifecycle.sql) | Global identity, lower-email uniqueness including deleted rows, multi-tenant memberships, retained removals; shared-user mutation restrictions | Reuse constraints, password policy and membership safeguards. No automatic attachment by email or credential/profile overwrite |
| [Authentication](../internal/auth/service.go), [sessions](../internal/auth/repository.go), [JWT](../internal/auth/token.go) | Tenant-bound login, bcrypt, HS256, atomic login audit/session, rotating hash-only refresh; no audience/epoch/session-family claims | Reuse algorithms and failure discipline, not tenant credential lookup, table or security context for platform staff |
| [Policy](../internal/rbac/policy.go), [permission source](../internal/rbac/permission_source.go), [cache](../internal/rbac/cache.go), [003](../migrations/003_authorization_revision.sql) | Every check validates DB identity/revision; bounded revision-keyed cache; write rechecks uncached | Preserve tenant cache. Add authoritative epoch checks before hits and inside fills/transactions. Platform policy remains DB-only initially |
| [Scoped transactions](../internal/access/access.go), [tenant status](../internal/tenant/repository.go) | Tenant-row locks, membership/recheck/audit/commit; suspension revokes refresh | Extract narrow transaction-aware operations; epoch trigger must cover this legacy status path as well as platform lifecycle |
| [Router](../internal/server/router.go), [HTTP helpers](../internal/httpapi/http.go), [config](../internal/config/config.go) | Independent registrars, strict DTO decoding, safe errors, no trusted proxy by default | Add separate platform registrar/context/config; reuse validation/response mechanics without tenant principal conversion |
| [Swagger tests](../internal/server/docs_test.go), [auth audit tests](../internal/auth/login_audit_integration_test.go), [RBAC integration](../internal/rbac/hardening_integration_test.go) | Contract comparison and isolated-schema failure/rollback tests | Extend rather than replace baseline 30-operation and isolation coverage |

## Logical architecture

```mermaid
flowchart TD
  Operator[Trusted operator CLI] --> Staff[Platform bootstrap and staff administration]
  PC[Controlled platform client] --> Guard[Private exposure guard]
  Guard --> PA[Platform JWT and DB session validator]
  PA --> PP[Platform permission policy]
  PP --> CP[Control-plane handlers and services]
  TC[Tenant client] --> TA[Tenant JWT v2 validator]
  TA --> TP[Active identity and epoch plus revision cache]
  TP --> DP[Existing tenant handlers and services]
  CLI[Existing tenant provisioning CLI] --> Provision[Shared provisioning service]
  CP --> Provision
  CP --> Lifecycle[Tenant lifecycle service]
  Recipient[Invited recipient] --> Onboard[Invitation and independent identity verification]
  Provision --> PG[(PostgreSQL: separate security tables)]
  Staff --> PG
  Lifecycle --> PG
  DP --> PG
  Onboard --> PG
  Provision --> Commit[Successful commit]
  Commit --> Delivery[Post-commit delivery interface]
  Delivery --> Dev[Controlled dev/test sink: no mailbox assurance]
  Delivery -. Future reviewed provider .-> Mail[Mailbox challenge and invitation delivery]
```

Handlers decode DTOs, services enforce domain policy and repositories execute
tenant-bound queries. An application transaction coordinator owns each multi-table
operation and its required audits. No repository commits a caller-owned Tx.
PostgreSQL remains the source of truth; no notification, TTL or process-local
invalidation is used for security correctness.

## Control-plane authority

Platform identities are independent of global tenant users, including when email
or UUID values coincide. A platform token contains no tenant identity. A target
tenant UUID in a platform route is a resource selector authorized by platform
permissions, never a trusted tenant principal. Tenant route IDs remain derived
only from validated tenant JWTs; cross-tenant resource lookups remain 404.

The control plane can list/update tenant metadata, suspend/reactivate eligible
tenants, initiate a fresh tenant's initial invitation and retrieve **platform**
audit events. It cannot inspect tenant users, reset tenant passwords, assign roles
inside an established tenant or read tenant business/audit data. Initial role
creation is a fixed provisioning capability, not arbitrary tenant delegation.

Platform roles use eight explicit permissions (LLD contract). Multiple roles form
a union; no special role-name bypass. Trusted operator workflows own staff grants,
suspension and recovery in this phase. Live staff validity, session revocation,
epoch and permission checks use the primary DB on every platform request, with
uncached transaction rechecks for writes. PostgreSQL failure fails closed.

## Authentication boundaries

Tenant and platform JWTs use different signing keys, issuer, audience, context and
typed middleware. Require the expected algorithm and all mandatory claims. Reject
missing/multiple or wrong audiences rather than accepting a token merely because
its signature is valid. Do not include password/email/permission snapshots in JWTs.

Platform access tokens bind to a stable session family and staff authentication
epoch; per-request checks invalidate an existing access token after logout,
suspension or refresh replay. Rotation retains consumed hashes to detect family
replay. Successful login audit and refresh session creation commit atomically.
Abuse budgets are DB-backed across API instances and committed independently of
login success/failure. Password comparisons occur outside long-held locks, with
credential snapshot revalidation before session creation.

Platform APIs default off and are limited to explicitly approved local/controlled
development networks. They cannot be enabled in production/staging in the initial
implementation. Swagger gating alone does not protect API routes. Staff MFA,
step-up/recovery, TLS/edge controls and secure audit retention are production
prerequisites; see the decision register. Future MFA must bind assurance to the
server-side session, not an unchecked JWT boolean.

## Tenant authentication epoch and controlled upgrade

`tenants.authentication_epoch` is a monotonic authentication generation independent
of `authorization_revision`. Access tokens and new refresh rows bind to the epoch.
Every protected read, cache fill and write recheck validates it from PostgreSQL.
The existing authorization revision still invalidates effective-permission cache
entries; an epoch is never accepted from a client other than a verified claim.

A new additive trigger increments epoch and revokes refresh rows on a real
`active → suspended` transition, in the status-update transaction. Reactivation
leaves the new epoch intact. A pre-suspension JWT cannot authenticate after
reactivation, even if its permissions remain cached. Legacy refresh rows have
NULL binding and are always rejected by the new service; no default or backfill
silently upgrades them. New rows must have a valid epoch binding.

Cutover drains **all** old validators, applies the reviewed schema/legacy refresh
revocation procedure, rotates the tenant signing key and starts only epoch-aware
instances. Existing users log in afresh. Required v2/audience/context/epoch claims
reject legacy tokens; there is no implicit epoch-zero compatibility period. API
DTOs/URLs remain unchanged, but the intentional session break requires operator
approval and announcement. Rolling back to a validator that ignores epoch is
unsafe after reactivation. Disable features/roll forward instead.

An inactive tenant/member continues to produce 403 for an otherwise valid JWT,
as in the baseline; once active again, a stale epoch produces 401. Invalid JWTs
always produce 401. Reads already authorized before a suspension commits may
finish. Write transactions holding the tenant lock serialize with suspension:
they either finish before it or recheck and fail afterward. This is not a promise
of instantaneous cancellation of in-flight work or retroactive result erasure.

Epoch scope here is tenant suspension. It does not claim per-user JWT family
revocation for baseline tenant logout or solve every future membership-reactivation
session policy. Those remain distinct design concerns; platform logout has its
own server-side session-family semantics.

## Provisioning and invitation sequence

```mermaid
sequenceDiagram
  participant C as Platform client
  participant S as Provisioning service
  participant DB as PostgreSQL
  participant D as Delivery adapter
  participant R as Recipient
  C->>S: Create tenant + initial email + idempotency key
  S->>DB: Begin; lock platform authority; reauthorize
  S->>DB: Reserve key; validate request fingerprint
  S->>DB: Insert suspended tenant + pending onboarding
  S->>DB: Create fixed tenant-admin role and grants
  S->>DB: Insert invitation hash + audit + replay metadata
  S->>DB: Commit
  S->>D: Deliver in-memory secret only after commit
  S-->>C: 201 stable IDs and delivery metadata, no bearer secret
  R->>S: Present invitation, request independent mailbox challenge
  S->>DB: Store hash bound to invitation, email and identity snapshot
  S->>D: Post-commit recipient-verification delivery
  R->>S: Accept with invitation + challenge + existing password OR new registration
  S->>DB: Lock tenant/onboarding/invitation/proof/identity
  S->>DB: Revalidate; create membership + role; consume proofs; activate; audit
  S->>DB: Commit
  S-->>R: 204; recipient uses normal tenant login separately
```

Unknown/non-member existing accounts can prove global identity through a narrow
invitation-specific credential verifier. They do not need a target membership,
and do not receive a general global access token. Both existing and new paths
need independent recipient proof. Existing identity data/password are never
overwritten; soft-deleted or historical removed memberships are not restored.

Onboarding state is separate from tenant active/suspended status. Only newly
provisioned, pending and not administratively blocked tenants can activate through
acceptance. A platform suspension sets the block even when an onboarding tenant
was already suspended. Invitation acceptance can never undo that administrative
block. Established tenants cannot receive this initial-admin invitation again.

Idempotent retries reauthorize and return the committed metadata response without
creating a new invitation/delivery. Different request fingerprint returns 409.
Delivery failure does not roll back an already committed tenant. Hash-only storage
cannot recover a lost raw token; explicit reissue revokes the old generation and
creates a new one. Production delivery assurance remains unimplemented; manual
handoff never counts as mailbox verification.

## Data, concurrency and operations

The [LLD](phase10-lld.md) defines fifteen new tables: platform identity/RBAC,
security serialization, session families/refresh history, audits, idempotency,
onboarding/invitations/recipient proof/delivery metadata and abuse budgets. Existing
nine tables remain; only tenant/refresh epoch fields are added. There are no
cascading deletes or cross-plane identity FKs. Audit FK targets are retained.

Transactions lock platform authority before selected tenants; ordinary tenant
transactions never acquire platform locks. Single-tenant locks precede invitation,
identity and refresh locks. Multi-tenant fan-out uses UUID order. PostgreSQL can
still abort a deadlock; bounded retries restart the entire transaction with fresh
authorization, and do not repeat delivery or emit credentials before commit.

This design adds DB reads and serializes low-volume control-plane writes to make
revocation reliable across instances. Existing tenant permission caching remains
bounded and revision-aware. No new throughput/latency measurement is claimed.
Global identity uniqueness, non-cascading history, transaction rollback and same-JWT
revocation need isolated-schema integration coverage before route publication.

## Release gates and limitations

Only complete platform route bundles may be enabled. Order implementation as
10.3 → 10.4 → 10.5 → 10.7 → 10.8 → 10.6 → 10.9 → 10.10. Internal service tests can
precede exposure; suspension/reactivation cannot be published before epoch and
refresh invalidation enforcement. The plan defines acceptance/rollback gates.

Unresolved production choices are the real delivery/verifier, staff MFA/recovery,
edge/rate tuning, operator attribution, key management and audit retention. The
monolith/DB owner can compromise both planes; logical separation is not protection
against process or database-owner compromise. No production readiness is claimed.
