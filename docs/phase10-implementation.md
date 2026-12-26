# Phase 10 development implementation

This guide describes the default-off development bundle. Checkpoint `44cef9f`
was intentionally committed untested. The subsequent stabilization fixes and test
evidence are tracked in [stabilization status](phase10-stabilization.md); earlier
checkpoint warnings are historical, not a production readiness assertion.

## Stage reconciliation and scope

The operator prioritized tenant epochs as 10.6 (originally 10.8). The remaining
source work follows 10.7 invitations, 10.8 platform tenant lifecycle/publication
(originally 10.6), 10.9 platform audit retrieval, and 10.10 composition/Swagger/docs.
Local stabilization addresses the test portion of 10.10; deployment and production
release gates remain separate and unapproved.
The [approved plan](phase10-implementation-plan.md), [LLD](phase10-lld.md) and
[decisions](phase10-architecture-decisions.md) retain the security prerequisites.

No migration is added or applied by this implementation. The bundle requires
004 platform foundation, 005 onboarding, and 006 tenant epoch enforcement, after
001–003. Existing migrations, development records, containers and Git history
are untouched. No platform staff or default credentials are created.

## Disabled-by-default composition

The baseline tenant/probe/auth/RBAC router is preserved. Platform and onboarding
routes are omitted unless both `PLATFORM_ENABLED` and `ONBOARDING_ENABLED` are
explicitly true. Enabling only one fails configuration. The complete bundle is
refused outside `APP_ENV=development` or `test`, regardless of other settings.
Its CIDR guard uses the socket peer address and ignores forwarding headers.

Only a **simulated development recipient proof** adapter is implemented. Enabling
that adapter additionally requires `ONBOARDING_DEVELOPMENT_PROOFS=true`, distinct
platform signing/abuse keys and issuer/audience, and an explicit pre-created
absolute `ONBOARDING_DELIVERY_DIRECTORY` outside the application working tree,
with private directory permissions. Directory symlinks/changes during opening
are refused; resolved paths cannot point back inside the working tree.
Files are exclusively created with mode 0600 under an opened directory root.
Neither file possession, manual delivery nor a delivery receipt proves real
mailbox ownership. There is no public mark-verified or staff acceptance bypass.
The bundle stays disabled by default. Enabling it still requires operator review
of the current stabilization evidence and separate development setup approval.

Defaults: platform access 15m; absolute session lifetime 24h; invitations 24h;
recipient challenges 15m (bounded by invitation expiry); idempotency 24h;
pages 1/20 with size at most 100. Baseline Compose remains unchanged and does not
supply a writable private delivery mount or enable the new bundle. New delivery
configuration is for explicit host development composition, not a production image.

Platform authentication reuses the separate existing session family, rotation,
replay revocation, live identity/epoch checks and shared DB attempt budgets.
Platform permissions remain the eight explicit `platform_tenant:*`,
`platform_invitation:*` and `platform_audit:read` catalog entries; role names never
bypass checks. Staff administration remains the trusted operator CLI. Tenant and
platform JWT security contexts remain incompatible. No staff membership or access
to tenant users, roles, business records or tenant audit logs is synthesized.

## Conditional API inventory

All paths below are source implementations, not live verification evidence.
JWT routes use the separate `PlatformBearer` Authorize entry.

| Method/path | Authority |
| --- | --- |
| POST `/api/platform/v1/auth/login` | Credentials + controlled exposure/budgets |
| POST `/api/platform/v1/auth/refresh` | Platform refresh capability + budgets |
| POST `/api/platform/v1/auth/logout` | Platform refresh capability; whole family revoked |
| GET `/api/platform/v1/me` | Live platform identity/session |
| POST `/api/platform/v1/tenants` | `platform_tenant:create` + `platform_invitation:create` |
| GET `/api/platform/v1/tenants` | `platform_tenant:read` |
| GET `/api/platform/v1/tenants/{tenant_id}` | `platform_tenant:read` |
| PATCH `/api/platform/v1/tenants/{tenant_id}` | `platform_tenant:update` |
| POST `/api/platform/v1/tenants/{tenant_id}/suspend` | `platform_tenant:suspend` |
| POST `/api/platform/v1/tenants/{tenant_id}/reactivate` | `platform_tenant:reactivate` |
| GET `/api/platform/v1/tenants/{tenant_id}/invitations` | `platform_tenant:read` |
| POST `/api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}/reissue` | `platform_invitation:create` |
| DELETE `/api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}` | `platform_invitation:revoke` |
| GET `/api/platform/v1/audit-logs` | `platform_audit:read` |
| POST `/api/v1/onboarding/invitations/inspect` | Invitation capability + budgets |
| POST `/api/v1/onboarding/invitations/verification-requests` | Invitation capability + budgets |
| POST `/api/v1/onboarding/invitations/accept-existing` | Invitation + independent development challenge + password |
| POST `/api/v1/onboarding/invitations/accept-new` | Invitation + independent development challenge + new credentials |

Platform login body: `email`, `password`; platform refresh/logout body:
`refresh_token` (the independent `pr1_` capability). Staff identity bootstrap and
suspension remain the existing trusted `cmd/platform-admin` operator workflow;
there is no HTTP administrator registration or default account.

Provisioning body: `name`, `code`, `initial_admin_email`; no password or grant
selectors. Reissue body: `expected_version`. Both require a single
`Idempotency-Key` of 16–128 printable ASCII bytes. The provisioning response uses
the existing stable `PendingResult` shape: `tenant`, `role_id`, `invitation_id`,
`onboarding_state=pending_admin`, `delivery_state=pending`; it is not completed
onboarding. Replays are reauthorized, compare canonical fingerprints, preserve
that exact preparation response, and never deliver or return a secret again.

Tenant update body: `name`, `expected_updated_at`; lifecycle body:
`expected_updated_at`, `reason_code` (administrative/security/contract). Copy the
latest top-level GET timestamp exactly, including microseconds. Invitation revoke
body: `expected_version`, `reason_code` (administrative/security). DELETE is 204.
Unknown/duplicate query keys, unknown body fields, extra JSON values and invalid
UUIDs/versions/pages are rejected. Existing shared 16KiB body bounds apply.

Tenant list filters: `page`, `page_size`, `status`, `code`, `q` (literal substring).
Invitation filters: `page`, `page_size`, `status`. Audit filters: `page`, `page_size`,
`tenant_id`, `actor_platform_user_id`, `action`, `from`, `to`. Audit time range is
from-inclusive/to-exclusive, at most 31 days, default latest seven days. Bigint
IDs are strings; metadata keys and values are allowlisted. No audit mutation exists.

For future approved manual use, keep authentication headers and JSON secrets in
private files; avoid shell history/argv or terminal output containing credentials:

```sh
# Examples only; not executed. Files must be privately prepared with mode 0600.
curl -sS -H @/private/platform-headers \
  'http://localhost:8080/api/platform/v1/tenants?page=1&page_size=20'
curl -sS -H @/private/platform-headers -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: operator-request-0001' \
  --data-binary @/private/provision-request.json \
  http://localhost:8080/api/platform/v1/tenants
```

Never print the login/refresh response to a terminal; capture it into a restrictive
private file. Invitation inspection/challenge JSON contains `invitation_token`.
Existing acceptance additionally needs `verification_token`, `password`; new
acceptance adds `full_name`. Email/user/tenant selectors are never accepted.
Do not send capabilities in URLs or substitute a JWT for a recipient challenge.

## Transaction and delivery behavior

Provisioning reuses the shared transaction-aware service and pinned twenty-grant
administrator template. Tenant, fixed role/grants, pending onboarding, hash-only
invitation, delivery reservation, audits and replay metadata commit together.
The legacy CLI constructor retains its active create/explicit known-user bootstrap
behavior and keeps platform provisioning unavailable without lifecycle injection.

Independent 256-bit random invitation/challenge capabilities have distinct purpose
prefixes and domain-separated SHA-256 hashes. Acceptance locks tenant, onboarding,
invitation, proof, global identity and membership/role resources. Bcrypt runs before
the main transaction; existing identity/hash/email/deletion snapshots are rechecked
under lock. New registration refuses every existing or soft-deleted email collision.
Proof bindings cannot silently attach to an identity created after challenge issue.
Historical memberships/roles conflict; they are never restored. Fixed role/profile
and permission-template checks precede assignment. Expiry is rechecked after lock
waits and on conditional single-use consumption. Membership, role assignment,
activation, capability consumption and explicit recipient/tenant audits commit
atomically. No JWT is returned by acceptance.

Suspension uses the existing epoch trigger, revokes pending capabilities, blocks
pending onboarding and requires audits in one authorized transaction. An already
suspended pending tenant is still blocked. Reactivation cannot finish or unblock
pending/cancelled onboarding and never resets the epoch. Staff authority is checked
again inside the transaction under the existing platform security locks.

Secrets reach the adapter only after successful commit. Delivery/receipt errors
cannot roll back a committed tenant or turn its 201 into a false provisioning
failure. No plaintext secret is stored in normal DB/idempotency/audit rows. Receipt
persistence errors produce a generic warning without credentials or driver details. A lost
secret requires explicit reissue; old generations/proofs are revoked. Pending
receipts older than ten minutes are displayed as `manual_required` without
mutating history on GET. There is no automatic resend, recoverable plaintext
outbox, exactly-once delivery guarantee or production mail provider. Local file I/O
and ambiguous commit outcomes still require operational reconciliation.

## Swagger and remaining gates

`sh scripts/generate-swagger.sh` now generates the baseline and a separate
[platform extension](platformswagger/platform_swagger.yaml) using pinned Swaggo.
Default Swagger keeps the existing 30 operations. With the bundle explicitly
enabled, the same UI merges the 18 extension operations and namespaces their
models to keep platform/tenant credential DTOs separate. Swagger remains governed
by the existing development-default exposure configuration.

Production mailbox delivery/verification, MFA/recovery and deployment controls
remain unresolved release prerequisites, not implemented guarantees. The local security/regression/HTTP/schema/race checks are recorded separately;
hosted CI and Docker validation are not implied. Stabilization adds critical tests
and extends the existing mandatory runner to ten suites. No dependency, migration
or CI workflow configuration is changed. No commits, pushes,
merges, deployment, running-container changes or development DB operations occurred.
The stable assignment baseline's CLI-only tenant-creation caveat remains historical;
this opt-in development API does not retroactively remove that caveat.

## Source locations

- Capability verification: `internal/identityproof/`.
- Invitations, acceptance, staff operations, delivery reservations: `internal/invitation/`.
- Private development adapter: `internal/invitationdelivery/`.
- Shared provisioning: existing `internal/provisioning/`, transaction/lifecycle injection.
- Control-plane tenant handlers/services/repository: `internal/platform/tenant/`.
- Audit writer: `internal/platform/audit/events.go`; guarded retrieval:
  `internal/platform/audit/readapi/` (keeps auth dependency acyclic).
- Composition/configuration: `cmd/api/platform.go`, `internal/server/platform.go`,
  `internal/config/`, new onboarding schema guard, `.env.example`; existing platform
  auth HTTP/error/budget adapters extended without altering token/session primitives.
- Swagger: `cmd/api/platform_docs.go`, `scripts/generate-swagger.sh`,
  `internal/server/swagger.go`, generated `docs/swagger/` and `docs/platformswagger/`.
- Documentation: README, design, Phase 10 decisions/plan and this implementation guide.
