# Phase 10.2 — Architecture decisions

Status: design for approval before Phase 10.3; **nothing here is implemented**.
The user accepted the design directions below subject to compatibility/security
review. Concrete schema, defaults and rollout mechanics are recommendations for
that review, not authorization to execute DDL or enable routes.

Read with the [HLD](phase10-hld.md), [LLD](phase10-lld.md) and
[implementation plan](phase10-implementation-plan.md). The
[Phase 10.1 analysis](phase10-architecture-analysis.md) remains historical analysis;
this decision register supersedes its conflicting preliminary alternatives.

## Repository verification

Inspection date: 2026-12-25. Branch `feature/phase-10-platform-admin`; HEAD
`98c231280b586b20d730329593c04df5aa37b482`. The annotated local `v1.0.0` tag peels
to that same commit. Before this task, `git status --short` contained only
`?? docs/phase10-architecture-analysis.md`; therefore the starting working tree
was **not clean**. That existing file is preserved. Remote state and installed
database state were not queried. No new application tests were executed for this
documentation-only task.

The baseline still has 30 application operations, nine tables and CLI-only tenant
creation. New API paths in these documents are proposed contracts. They are not
part of current Swagger or evidence of assignment API completeness.

## Decision register

| ID | Direction and recommended decision | Reason / compatibility impact |
| --- | --- | --- |
| ADR-01 | Accepted: separate platform identities, credentials, roles, permissions, sessions, signing key, issuer, audience and typed context in the modular monolith. Final proposed table name is `platform_users`, replacing preliminary `platform_admins`. | Tenant `users` are global and tenant administrators can change an exclusively owned user's password. Sharing that credential with staff creates a takeover bridge. No user-table FK, email auto-link or UUID equality conveys platform authority. |
| ADR-02 | Accepted: control plane manages tenant metadata/lifecycle and fresh-tenant onboarding only. No tenant user/role CRUD, impersonation or business-data read through platform credentials. | Reuse transaction-aware primitives, never manufacture `auth.Identity` from platform claims or use `access.Scoped` as a platform authorization bypass. |
| ADR-03 | Accepted: trusted operator CLI bootstrap, bcrypt, no staff signup. Recommend immutable initial owner/operator/auditor role templates with eight exact permissions; staff assignment/suspension/recovery administration stays operator-only in this phase. | This replaces 10.1's speculative platform role/user-management HTTP APIs. Database relationships support multiple roles; adding remote delegation later needs its own permissions, containment tests and review. Owner has eight grants, no super-admin conditional. |
| ADR-04 | Accepted: separate platform validators reject tenant tokens and vice versa. Recommend HS256 using existing library, separate random keys, exact different issuers/audiences, `context`, token version and session claims; no algorithm negotiation. | Baseline tenant validator does not enforce audience/type. A different key **and issuer** must reject platform JWTs even before the tenant validator upgrade. Compare keys at startup; equality or incomplete realm config prevents platform enablement. |
| ADR-05 | Accepted: staff suspension/session invalidation and refresh replay protection. Recommend stable platform session family, consumed-token history, auth epoch and authoritative DB checks on every platform request; no platform permission cache initially. | Revoking a family invalidates its access JWTs. Consumed refresh reuse commits family revocation plus audit before returning 401. Do not roll back that security effect merely because HTTP outcome is rejection. |
| ADR-06 | Accepted: invitation secret is 256 random bits, hash-only storage, 24h proposed default, single use, transactional acceptance and post-commit delivery. Recommend immutable recipient and fresh-tenant initial-admin scope only. | Invitation creation/reissue never resets an established tenant administrator. No membership or user-role assignment until recipient consent and proof. An active tenant without onboarding state is not invitation-eligible. |
| ADR-07 | Accepted: explicit recipient verification for both existing and new identities. Recommend an independent, invite-bound mailbox challenge, plus password proof for an existing global user. | Baseline email is mutable/unverified. Password alone authenticates an account, not the invited mailbox. Do not use tenant login to prove global identity: it requires target membership. Dev delivery/proof fixtures are not verified mailbox ownership. |
| ADR-08 | Accepted: post-commit delivery interface. Recommend hash-only persistence with bounded in-process retries and explicit reissue after a lost secret. No recoverable plaintext in idempotency/outbox/audit rows. | A crash after commit can lose delivery. Metadata-only retry cannot reconstruct a hash preimage; provisioning replay returns IDs, never a token. An encrypted durable delivery outbox is a future security decision, not silently included. |
| ADR-09 | Accepted: tenant authentication epoch independent of authorization revision. Recommend default epoch 1, required tenant token version 2/epoch/audience/context, and controlled upgrade requiring fresh login for **all legacy sessions**. | Supersedes 10.1's tentative missing-claim-as-zero compatibility. Never backfill legacy refresh rows as valid epoch-1 sessions. Existing HTTP requests/responses remain compatible, but existing bearer credentials intentionally become invalid at cutover. |
| ADR-10 | Recommend a new tenant status trigger that increments epoch on `active → suspended` and revokes tenant refresh rows in the same transaction; retain all seven migration-003 triggers. Reactivation never reduces/resets epoch or unrevokes rows. | Covers legacy tenant-status API, future platform APIs and ordinary SQL status writers. Old JWTs fail epoch checks after reactivation. Runtime cannot disable triggers/reset epochs; a database owner remains trusted. Trigger rollback and contention tests are mandatory. |
| ADR-11 | Accepted: one transaction-aware provisioning service for CLI and REST. Recommend explicit modes: legacy create-only, legacy selected-user bootstrap, and invitation onboarding. | Preserve existing CLI flags/active-tenant/known-user semantics. REST may invoke only invitation mode. Extract `...Tx` operations rather than composing independently committing `tenant.Provision`, `rbac.Bootstrap` and `access.Scoped`. |
| ADR-12 | Accepted: idempotency and request fingerprints. Recommend actor/operation/key-hash uniqueness, atomic metadata response, 24h retention minimum, repeat authorization before replay and mismatch 409. | Same key cannot create/deliver again. Different keys with duplicate tenant code resolve via existing unique constraint. Expired keys may be reused after documented retention; code uniqueness still prevents duplicate tenants. |
| ADR-13 | Recommend `platform_tenant:{create,read,update,suspend,reactivate}`, `platform_invitation:{create,revoke}`, `platform_audit:read`. Internal forms replace `:` with `.`. | The user's `platform.tenants.create` examples are conceptual mappings, not literal permission IDs. Baseline splits at the first dot, and catalogs use singular/underscore resources. These eight separate catalog entries avoid modifying tenant parsing or the twenty-permission bitset. |
| ADR-14 | Accepted: basic abuse protection. Recommend PostgreSQL-backed short-window, global/IP/account attempt budgets shared across instances, independent of login transaction; bounded local work, generic errors, no account existence dependence. | In-memory limits alone do not enforce a multi-instance budget. Adds one proposed limiter table beyond 10.1's fourteen tables; see LLD for retention and cardinality limits. This is a controlled-development safeguard, not production DDoS protection. |
| ADR-15 | Accepted: platform APIs restricted to local/controlled development until MFA, recovery and deployment controls exist. Recommend feature flags default off, production/staging startup refusal if enabled, and explicit source-network restriction on control-plane routes. | `APP_ENV=development` alone is insufficient, especially with a public listener. Docker loopback publishing and proxy trust require independent deployment validation. No configurable flag claiming “MFA complete” bypasses this restriction. |
| ADR-16 | Accepted: additive migrations only. Recommend three new migrations, 004 platform foundation, 005 onboarding, 006 authentication epoch. Execute 10.8 before publishing 10.6 lifecycle routes. | Number proposals are not files. Upgrade 006 is an authentication compatibility boundary; after new epochs are in use, deploying baseline v1.0.0 would bypass epoch enforcement. Prefer roll-forward and retain all data/audits. |

## Security and operational choices requiring explicit approval

1. **Legacy-session cutover:** approve downtime/draining all old API instances,
   fresh tenant authentication, legacy refresh revocation and tenant signing-key
   rotation. Migration/schema design approval does not authorize executing that
   maintenance operation. No mixed old/new validators after cutover.
2. **Delivery and mailbox verification provider:** choose a real authenticated
   mail channel, fixed application origin, provider credential handling, privacy
   policy and verification assurance before production acceptance. Development
   adapters cannot satisfy this prerequisite.
3. **Production staff assurance:** approve phishing-resistant MFA or federated
   staff SSO policy, step-up, secure credential recovery, independent break-glass
   controls, monitoring and deployment restrictions. Password-only controlled
   development is explicitly not production readiness.
4. **Operational defaults:** the Phase 10.3 instruction supersedes earlier 5m/8h
   proposals: development access TTL is 15m, absolute platform session lifetime
   24h, invitation TTL 24h, invitation entropy 256 bits, idempotency retention
   24h, page size 20/max 100. These are foundation constants/design defaults;
   future authentication configuration must expose/validate them. Verification
   TTL 15m remains proposed. Rate/retention tuning still needs review; no
   production assurance or performance guarantee is implied.
5. **CLI identity and audit retention:** an operator-provided label records
   provenance, not independently authenticated human identity. Decide OS/SSO
   operator attribution, least-privilege database roles and append-only external
   audit retention before production.
6. **Blocked pending onboarding:** the Phase 10.3 instruction supersedes blanket
   refusal with audited invitation revocation/reissuance for blocked onboarding.
   Exact operator authorization/unblock semantics must be reconciled before 10.7;
   neither acceptance nor generic reactivation may silently clear the block.
   No invitation table or recovery flow is implemented in 10.3.

## Phase 10.3 scope reconciliation

The ten foundation tables P1–P10 are implemented by the new migration 004, along
with explicit catalog/templates, platform-only operator models/transactions,
bootstrap/status CLI and an opt-in schema guard. No platform routes or tokens
exist yet. Existing tenant startup remains dependent only on 001–003. Invitation,
idempotency and tenant epoch tables/fields remain deferred to 005/006; no tenant
sessions are invalidated now. Schema history is immutable for session bindings,
hashes/consumption/revocation and platform audit DML. Database owners can still
disable/drop protections; production privilege separation remains necessary.

The original analysis/HLD/LLD are preserved as design history. The updated defaults
and blocked-onboarding direction above take precedence over their earlier 5m/8h
and refusal wording; later-stage contracts need that reconciliation before code.
See [actual Phase 10.3 validation](phase10-3-validation.md) for execution evidence.

These are implementation/release prerequisites. No unknown is resolved by giving
platform staff implicit tenant access, weakening recipient proof, accepting legacy
JWTs indefinitely or exposing partially implemented route bundles.

## Phase 10.6 implementation reconciliation

The operator approved epoch enforcement next, renumbering the original 10.8
scope to 10.6. Platform tenant lifecycle routes remain deferred. Epoch logic lives
in the existing tenant `internal/auth` boundary rather than an extra `tenantauth`
package; platform identities and contexts remain distinct. Migration 006 adds
tenant epoch default 1, nullable/no-default immutable refresh bindings and three
transition/session triggers, preserving all earlier migrations and seven revision
triggers. PostgreSQL remains authoritative on each protected check and write.

The new binary refuses startup without the epoch schema. Deployment is a strict
fresh-login cutover, not an online mixed-validator upgrade; legacy NULL sessions
are never backfilled. No development cutover, key rotation or container restart is
authorized by implementation. Database owners can disable protections; runtime
privilege separation and controlled migration ownership remain prerequisites.
See [validation/cutover](phase10-6-validation.md) for actual test evidence and limits.

## Remaining-stage implementation reconciliation (checkpoint 44cef9f; historical)

Stage order is now 10.7 invitation lifecycle, 10.8 tenant lifecycle HTTP composition
(originally 10.6), 10.9 audit retrieval, 10.10 documentation/wiring with validation
explicitly deferred. The source implementation uses the existing 004–006 schema;
no new migration is required. See [implementation guide](phase10-implementation.md).

The low-level platform audit writer is imported by platform authentication. Audit
HTTP reads therefore live in `internal/platform/audit/readapi` to avoid an
`auth -> audit -> policy -> auth` dependency cycle. Shared provisioning receives
an invitation lifecycle interface; it never imports invitation handlers or repeats
the default role/catalog logic. Its existing PendingResult replay shape is retained.

Swaggo generates a separate platform extension and the runtime merges it only for
the explicitly enabled development bundle. The default 30-operation documentation
is preserved. All new code remains untested; conditional wiring is not authorization
to enable production or skip recipient assurance, MFA/recovery, epoch cutover or
release validation. The only implemented delivery/proof adapter is controlled
private-file development simulation; it cannot claim real mailbox ownership.

## Stabilization decisions

Preserve application-owned optimistic timestamps: platform name/status writes and
recipient activation use the same strictly increasing microsecond expression as
the existing tenant repository, rather than assuming a nonexistent SQL trigger.
Bind tenant login session creation to verified password/email snapshots while
holding identity locks. Compare platform audience against the configured tenant
audience, preserving separate context/key/issuer checks. Delivery receipt updates
use explicit SQL parameter types; post-commit receipt/audit failures leave pending
metadata for reconciliation and emit a generic secret-free warning. No new schema
or dependency is required. Actual local evidence and remaining production gates
are in [stabilization status](phase10-stabilization.md).
