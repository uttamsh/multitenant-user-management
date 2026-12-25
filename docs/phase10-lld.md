# Phase 10.2 — Platform administration LLD

**Proposed definitions and contracts, not executable migrations or implemented
endpoints.** The [decisions](phase10-architecture-decisions.md) distinguish accepted
directions from recommended details and unresolved release prerequisites. Read
with the [HLD](phase10-hld.md) and [implementation plan](phase10-implementation-plan.md).

## 1. Package and interface boundaries

Proposed packages follow handler → service → repository, with one application
transaction owner for each operation:

| Package / command | Responsibility |
| --- | --- |
| `internal/platform/auth` | Staff login, JWT codec, refresh families, private typed platform principal/context, per-request DB validity |
| `internal/platform/access` | Exact eight-permission catalog, DB policy, transaction rechecks and platform security-state locks; no tenant policy reuse |
| `internal/platform/tenant` | Metadata/lifecycle HTTP handlers, DTOs, service/repository; never tenant user data |
| `internal/platform/audit` | Required Tx audit append and restricted platform audit retrieval |
| `internal/platform/abuse` | DB-backed bounded attempt budgets, no credential payload storage |
| `internal/provisioning` | Common transaction coordinator, explicit legacy/new modes, idempotency and default-role template |
| `internal/invitation` | Inspect, recipient challenge, existing/new acceptance, revoke/reissue; no global public registration |
| `internal/invitationdelivery` | Post-commit secret delivery interface and controlled dev/test adapter |
| `internal/identityproof` | Invite-bound global credential/mailbox proof primitives; no general global access token |
| `internal/tenantauth` | Epoch validation and shared tenant issuance/status/refresh transaction protocol |
| `cmd/platform-admin` | Explicit trusted-operator bootstrap, staff suspend/reactivate/grants/session invalidation; password via protected input, never flags/logs |

Repository `...Tx(ctx, pgx.Tx, ...)` functions neither begin nor commit. A narrow
`DBTX` query interface supports pool reads/Tx operations without weakening types.
The existing public CLI entrypoints can wrap a common coordinator, but must not
invoke an independently committing repository inside another transaction.

Principals are distinct types and private context keys. A platform principal has
`PlatformUserID, SessionID, AuthEpoch, Assurance`; a tenant principal gains
`AuthEpoch, TokenVersion` in addition to `UserID, TenantID`. Neither converts to
the other. An onboarding proof is a short-lived capability for one invitation,
not either JWT identity. Actor context is a tagged union validated by constructors,
not arbitrary IDs supplied in DTOs.

Proposed service interfaces, not Go code to compile yet:

- `Provision(ctx, actor, mode, request, idempotencyKey) -> ProvisionMetadata`:
  commits once; invokes a post-commit effect with an in-memory secret if newly
  created. Persisted/replayed metadata never contains that secret.
- `Deliver(ctx, invitationID, purpose, recipient, rawSecret) -> DeliveryResult`:
  only a trusted adapter sees the secret; never format it in returned errors.
- `AcceptExisting(ctx, invitationToken, verificationToken, password)` and
  `AcceptNew(ctx, invitationToken, verificationToken, fullName, password)`:
  explicit flows; never fall back from existing to new after a conflict.
- `CheckPlatformTx(ctx, tx, principal, requiredPermissions)` revalidates DB
  identity/session/epoch/grants under the security-state lock.
- `ValidateTenantTx(ctx, tx, tenantPrincipal)` checks authoritative tenant epoch
  and active identity before permission checks or mutation callbacks.

## 2. Schema conventions and migration boundaries

Definitions below specify the intended DDL contract without creating SQL files.
Every field listed is NOT NULL unless marked `?`. UUID entity IDs default to
`gen_random_uuid()` using existing pgcrypto. `ts` means `timestamptz`; creation
times default to DB `clock_timestamp()`. No client timestamp supplies audit time.
`version bigint` defaults 1, checks >=1 and increases on semantic updates; use an
atomic version predicate, not read-then-write comparison. `hash` means `bytea`
with CHECK octet_length=32. Hashes have no response serialization. FK deletion
and updates are **NO ACTION**, never CASCADE/SET NULL, unless explicitly stated
otherwise (none are proposed). UUID target references in audit metadata have no
polymorphic FK. Controlled metadata is a JSON object of bounded, allowlisted
fields, not arbitrary request bodies.

Proposed migration sequence, numbers subject to final repository check:

| Migration | Contents / dependencies |
| --- | --- |
| 004 platform foundation | Tables P1–P10 below, constraints/indexes/guard functions and security triggers. Requires unchanged 001–003. No default human account or password |
| 005 tenant onboarding | Tables O1–O5; fixed default tenant-admin template references existing roles; requires 004 |
| 006 tenant authentication epoch | E1/E2 fields and status/epoch guard/revocation trigger; requires 005 and reviewed service rollout. No changes to files 001–003 |

There are **15 new tables**, in addition to the existing nine. A DB-backed abuse
budget is the one addition to 10.1's preliminary fourteen-table maximum. MFA/SSO
credential tables and encrypted delivery payloads are intentionally not proposed
as complete implementations in this phase.

### Platform tables

| ID / table | Complete column contract | Keys, checks and indexes |
| --- | --- | --- |
| P1 `platform_users` | `id uuid`; `email varchar(255)`; `password_hash text`; `display_name varchar(200)`; `status varchar(20)` default active; `authentication_epoch bigint` default 1; `version bigint`; `created_at ts`; `updated_at ts` default DB time; `suspended_at ts?` | PK id; UNIQUE index LOWER(email), including suspended users; nonblank bounded email/name/hash; status active/suspended; epoch>=1; suspended_at present iff suspended. Index `(status,id)`. No FK to tenant users. Disable instead of delete |
| P2 `platform_security_state` | `id smallint` fixed 1; `revision bigint` default 0; `updated_at ts` | PK id CHECK id=1, revision>=0; seed singleton in 004. No human principal is seeded. All platform security writers acquire this row exclusively before mutations |
| P3 `platform_roles` | `id uuid`; `code varchar(50)`; `name varchar(100)`; `description text?`; `active boolean` default true; `version bigint`; `created_at ts`; `updated_at ts` | PK id; UNIQUE code, UNIQUE name; bounded nonblank code/name. Seed stable owner/operator/auditor templates without any assignments. Code/template immutability enforced by service/DB role policy; role names do not authorize |
| P4 `platform_permissions` | `id uuid`; `resource varchar(100)`; `action varchar(100)` | PK id; UNIQUE(resource,action); resource/action restricted to the eight catalog pairs below. Migration seeds catalog only. Unknown grants fail closed; no tenant permission IDs |
| P5 `platform_role_permissions` | `role_id uuid` FK P3; `permission_id uuid` FK P4; `created_at ts` | PK(role_id,permission_id); reverse index `(permission_id,role_id)` for dependency checks |
| P6 `platform_user_roles` | `platform_user_id uuid` FK P1; `role_id uuid` FK P3; `created_at ts` | PK(platform_user_id,role_id); reverse index `(role_id,platform_user_id)` |
| P7 `platform_sessions` | `id uuid`; `platform_user_id uuid` FK P1; `authentication_epoch bigint`; `assurance varchar(20)` default password; `authenticated_at ts`; `absolute_expires_at ts`; `revoked_at ts?`; `revocation_reason varchar(50)?`; `created_at ts` | PK id; UNIQUE(id,platform_user_id); epoch>=1; expiry>authenticated_at>=created_at is enforced by supplying the same DB time at login; revoked reason present iff revoked. Initial assurance only password; future verified MFA values require a separate reviewed implementation. Index `(platform_user_id,revoked_at,absolute_expires_at)` |
| P8 `platform_refresh_tokens` | `id uuid`; `session_id uuid` FK P7; `token_hash hash`; `parent_id uuid?`; `created_at ts`; `expires_at ts`; `consumed_at ts?`; `revoked_at ts?` | PK id; UNIQUE token_hash; UNIQUE(session_id,id); composite self FK `(session_id,parent_id)` → `(session_id,id)`; UNIQUE(parent_id) where nonnull prevents branching; partial UNIQUE(session_id) WHERE consumed_at IS NULL AND revoked_at IS NULL; parent_id!=id; expiry>created_at, consumed/revoked timestamps>=created_at. Index `(session_id,created_at,id)`, `(expires_at,id)`. Service locks family and caps expiry to family expiry; retains consumed hashes for replay detection |
| P9 `platform_audit_logs` | `id bigserial`; `actor_kind varchar(20)`; `actor_platform_user_id uuid?` FK P1; `actor_user_id uuid?` FK existing users; `operator_ref varchar(100)?`; `action varchar(100)`; `target_type varchar(100)`; `target_id uuid?`; `target_tenant_id uuid?` FK tenants; `correlation_id uuid`; `metadata jsonb` default {}; `created_at ts` | PK id; actor_kind platform_user/recipient/operator/anonymous/system. CHECK exactly matching actor field: platform_user has staff FK only, recipient has tenant-user FK only, operator has operator_ref only, anonymous/system have none; action/target_type nonblank; JSON object with encoded size<=4096 bytes. Index `(created_at DESC,id DESC)`, `(target_tenant_id,created_at DESC,id DESC)`, `(actor_platform_user_id,created_at DESC,id DESC)`, `(correlation_id,id)` |
| P10 `platform_abuse_buckets` | `operation varchar(30)`; `kind varchar(20)`; `key_hash hash`; `window_start ts`; `attempts integer`; `expires_at ts` | PK(operation,kind,key_hash,window_start); kind global/ip/account, operation platform_login/platform_refresh/invitation_proof; attempts>=0, expiry>window_start; index `(expires_at)`. No raw email/IP/password/token; keys are domain-separated HMACs under a separate abuse key. Service controls allowed budget/window and saturates counters |

P2 security revision is not a tenant revision. Triggers on platform grant/role/catalog
and staff credential/status changes bump it transactionally. Platform policy does
not cache it: the singleton provides lock serialization and audit observability.
For status/password changes, a P1 trigger advances authentication_epoch from OLD,
revokes all live P7 families and validates suspended_at consistency in the same Tx.
Direct epoch decreases are rejected. A redundant service increment must not double
count a trigger increment; the trigger owns it. Controlled catalog/role writers
lock P2 exclusively before changing P1/P3/P4/P5/P6 and append audits. Ordinary
platform transactions hold P2 FOR SHARE, then check current session and grants.
No implicit shared-to-exclusive upgrade is permitted in a transaction.

The active last-owner invariant is checked under exclusive P2 lock: trusted CLI
cannot suspend/remove the final active principal holding the immutable owner
template. A database owner can bypass application policy and is outside this
boundary; a runtime role must not disable triggers or rewrite catalog/security
state. Bootstrap recovery is not “rerun bootstrap to regain ownership.”

Initial role templates are exact: owner receives all eight platform permissions;
operator receives the five platform_tenant actions and two platform_invitation
actions (seven total); auditor receives platform_tenant:read and
platform_audit:read (two total). These are explicit rows, not name-based grants.
Catalog/role changes are operator-only, audited and serialized; future HTTP role
delegation is outside this contract. No template receives a tenant permission.

### Onboarding, invitation and idempotency tables

| ID / table | Complete column contract | Keys, checks and indexes |
| --- | --- | --- |
| O1 `tenant_onboarding` | `tenant_id uuid` FK tenants; `admin_role_id uuid` immutable historical identifier; `prepared_role_id uuid?`; `recipient_email varchar(255)`; `template_version integer`; `template_hash hash`; `state varchar(20)` default pending_admin; `administratively_blocked boolean` default false; `completed_by_user_id uuid?` FK users; `completed_at ts?`; `version bigint`; `created_at ts`; `updated_at ts` | PK tenant_id; composite FK `(tenant_id,prepared_role_id)` → existing roles(tenant_id,id); UNIQUE(tenant_id,recipient_email); template_version>=1; state pending_admin/active/cancelled; complete fields both present iff active; prepared_role_id equals admin_role_id iff pending, otherwise NULL; nonblank canonical email; immutability guard freezes tenant/historical-role/recipient/template, terminal states cannot revert. Index `(state,created_at,tenant_id)` |
| O2 `tenant_invitations` | `id uuid`; `tenant_id uuid`; `role_id uuid` immutable historical identifier; `recipient_email varchar(255)`; `purpose varchar(30)` fixed initial_admin; `generation bigint`; `token_hash hash`; `created_by_platform_user_id uuid` FK P1; `created_at ts`; `expires_at ts`; `accepted_at ts?`; `accepted_by_user_id uuid?` FK users; `revoked_at ts?`; `revocation_reason varchar(50)?`; `version bigint` | PK id; UNIQUE token_hash; UNIQUE(tenant_id,purpose,generation); composite FK `(tenant_id,recipient_email)` → O1 corresponding unique tuple; role matches immutable O1.admin_role_id via guard; UNIQUE(id,recipient_email); generation>=1; expiry>created_at; accepted timestamp iff accepted user; accepted and revoked mutually exclusive; reason iff revoked. Partial UNIQUE(tenant_id,purpose) WHERE accepted_at IS NULL AND revoked_at IS NULL; **no volatile expiry predicate**. Index `(tenant_id,created_at DESC,id)`, `(expires_at,id)` |
| O3 `invitation_verifications` | `id uuid`; `invitation_id uuid`; `recipient_email varchar(255)`; `expected_user_id uuid?` FK users; `purpose varchar(30)` fixed initial_admin_mailbox; `token_hash hash`; `verifier_kind varchar(30)`; `provider_ref varchar(200)?`; `created_at ts`; `expires_at ts`; `consumed_at ts?`; `revoked_at ts?` | PK id; composite FK `(invitation_id,recipient_email)` → O2(id,recipient_email); UNIQUE token_hash; expiry>created_at; consumed/revoked mutually exclusive. Partial UNIQUE(invitation_id) WHERE consumed_at IS NULL AND revoked_at IS NULL; expire/revoke old challenge before reissue. Index `(expires_at,id)`, `(expected_user_id)`. Nullable expected user means identity did not exist when challenge was created, not permission to attach to any later user |
| O4 `invitation_delivery_attempts` | `id uuid`; `invitation_id uuid` FK O2; `verification_id uuid?` FK O3; `attempt_number integer`; `purpose varchar(30)`; `adapter varchar(30)`; `state varchar(30)` default pending; `error_code varchar(50)?`; `provider_ref varchar(200)?`; `created_at ts`; `finished_at ts?` | PK id; UNIQUE(invitation_id,attempt_number); purpose invitation/mailbox_challenge; state pending/sent/failed/unknown/manual_required; attempt_number>=1; pending has no finished_at, terminal has one; verification_id iff mailbox_challenge. Tx validates verification belongs to same invitation (constraint trigger required). Index `(invitation_id,created_at,id)`, partial `(created_at,id)` WHERE state=pending. No URLs, payloads, hashes or raw tokens in metadata |
| O5 `platform_idempotency_records` | `id uuid`; `platform_user_id uuid` FK P1; `operation varchar(50)`; `key_hash hash`; `request_fingerprint hash`; `response_status smallint`; `response_body jsonb`; `resource_type varchar(30)`; `resource_id uuid`; `created_at ts`; `expires_at ts` | PK id; UNIQUE(platform_user_id,operation,key_hash); operation provision/reissue; response_status=201; JSON object size<=8192 bytes with allowlisted response metadata; expiry>created_at; index `(expires_at,id)`. Resource ID validated/inserted with its resource in same Tx; not a polymorphic FK. No in-progress record is committed |

Canonical email uses the same PostgreSQL LOWER semantics as existing lookups,
with shared bare-address/length/UTF-8 validation. Do not silently introduce a
different Unicode canonicalizer or strip dots/plus tags. Enforce canonical values
on onboarding rows through a CHECK `recipient_email=LOWER(recipient_email)` and
trim policy; mailbox proof is for that exact address, not a guessed alias.

Cross-table eligibility (pending onboarding, correct frozen role template, active
session, allowed recipient state) is revalidated inside the locked transaction.
FKs alone do not establish authorization. Template grants are pinned to the twenty
current supported tenant permissions; template hash is of sorted resource/action
pairs plus version, never of mutable role name. Acceptance verifies the actual
role grants still match the pinned template and refuses unexpected assignments.
No membership/role assignment may exist in a pending onboarding tenant; shared
provisioning/management eligibility checks and a constraint trigger guard these
invariants. Acceptance makes O1 active inside the same Tx before inserting its
first membership; rollback restores every intermediate change. At the completion
transition only, a deferred guard requires the recorded completing membership/role
and active tenant. Clear prepared_role_id at that transition; retain historical
role UUIDs without a live role FK. Otherwise invitation history would prevent
normal tenant role deletion forever. Subsequent tenant suspension or changes to
the initial administrator/role must remain possible through normal tenant RBAC.
Pending onboarding cannot have tenant active. Established legacy tenants without
O1 retain current behavior. No physical deletion of invitation/audit history is
required to release the prepared-role FK.

### Existing-table epoch additions

| ID | Definition and compatibility |
| --- | --- |
| E1 `tenants.authentication_epoch` | bigint NOT NULL DEFAULT 1 CHECK >=1. Existing rows receive initial 1. A guard rejects decrements/direct arbitrary increases; status trigger derives OLD+1 on active→suspended. No status change leaves epoch unchanged; reactivation retains it. Any overflow aborts, never wraps. A future explicit “invalidate tenant sessions” operation needs separately reviewed authority |
| E2 `refresh_tokens.authentication_epoch` | bigint nullable, CHECK NULL or >=1; **no default**: existing rows remain NULL. New insert trigger requires supplied epoch equal to current locked tenant epoch, active tenant/membership, non-removed membership and non-deleted user; legacy NULL rows cannot acquire a binding later (immutable). Existing revoked/expiry updates may retain NULL. Index `(tenant_id,authentication_epoch)` supports scoped inspection/revocation; preserve current unique hash and membership FK |

New status/epoch functions coexist with migration-003's tenant status revision
function and do not overwrite each other's fields. On active→suspended, the epoch
trigger updates NEW.authentication_epoch and revokes all existing tenant refresh
rows (including legacy NULL rows). The same transaction advances existing
authorization_revision through its unchanged trigger. If status update or audit
fails, epoch, refresh revocations and revision all roll back. Trigger tests must
exercise coexistence/order and direct SQL writers; trigger names alone are not
sufficient startup evidence. No CASCADE removes session/audit history.

Applying DDL is not the cutover: operators must separately approve maintenance,
legacy refresh revocation and new key deployment. Never attach valid epoch values
to pre-upgrade refresh credentials. A new startup schema guard is required for
epoch-enabled tenant APIs; platform enabled mode also verifies P/O schema and
security triggers. No server auto-migration or silent fallback to old validation.

### ER overview

The existing `role_permissions` and `user_roles` remain tenant-composite; arrows
below abbreviate composite keys described above. No platform-to-tenant identity
relationship exists merely because emails match.

```mermaid
erDiagram
  platform_users ||--o{ platform_user_roles : receives
  platform_roles ||--o{ platform_user_roles : grants
  platform_roles ||--o{ platform_role_permissions : contains
  platform_permissions ||--o{ platform_role_permissions : defines
  platform_users ||--o{ platform_sessions : authenticates
  platform_sessions ||--o{ platform_refresh_tokens : rotates
  platform_refresh_tokens o|--o| platform_refresh_tokens : replaces
  platform_users o|--o{ platform_audit_logs : acts
  users o|--o{ platform_audit_logs : accepts
  tenants o|--o{ platform_audit_logs : targets
  platform_users ||--o{ platform_idempotency_records : scopes
  tenants ||--o| tenant_onboarding : optionally_tracks
  roles o|--o| tenant_onboarding : pending_prepared_role
  tenant_onboarding ||--o{ tenant_invitations : generations
  platform_users ||--o{ tenant_invitations : provisions
  tenant_invitations ||--o{ invitation_verifications : verifies
  users o|--o{ invitation_verifications : expected_identity
  tenant_invitations ||--o{ invitation_delivery_attempts : delivery
  invitation_verifications o|--o{ invitation_delivery_attempts : challenge_delivery
  users o|--o{ tenant_invitations : accepts
  users o|--o{ tenant_onboarding : completes
  tenants ||--o{ tenant_users : scopes
  users ||--o{ tenant_users : joins
  tenants ||--o{ roles : owns
  roles ||--o{ role_permissions : contains
  permissions ||--o{ role_permissions : grants
  tenant_users ||--o{ user_roles : receives
  roles ||--o{ user_roles : assigns
  tenant_users ||--o{ refresh_tokens : authenticates
  tenants o|--o{ audit_logs : scopes
  users o|--o{ audit_logs : acts
  platform_security_state {
    smallint id PK
    bigint revision
  }
  platform_abuse_buckets {
    string operation PK
    string kind PK
    bytes key_hash PK
    timestamp window_start PK
  }
```

## 3. JWT, sessions and bootstrap

| Rule | Tenant v2 | Platform v1 |
| --- | --- | --- |
| Signing | Existing tenant realm key rotated at controlled cutover; expected HS256 only | Separate random >=32-byte secret, HS256 only; not equal to tenant/abuse key |
| Required claims | sub=user UUID, tenant_id UUID, token_version=2, context=tenant, iss, exact aud, iat, exp, jti, authentication_epoch>=1 | sub=platform user UUID, token_version=1, context=platform, iss, exact aud, iat, exp, jti, sid UUID, authentication_epoch>=1 |
| Issuer/audience | Configured tenant issuer; proposed audience tenant-api | Distinct configured platform issuer; proposed audience platform-control-api; issuer also must differ |
| Validation | Strict expected alg/key/issuer/audience/context/version; no missing-claim defaults; active identity + DB epoch every check | Same strict realm rules plus DB active user/current epoch/session-not-revoked/not-expired, matching session owner/epoch and assurance |
| Lifetimes | Retain configured baseline access/refresh TTL; refresh expires no later than its own lifetime | Proposed access 5m, refresh 24h capped by family absolute 8h; access expiry also capped by family expiry; no sliding extension of absolute session |

Validate issued-at/expiry ordering, maximum lifetime and permitted clock skew
(proposed <=30s); maximum JWT size remains bounded. Do not accept a mixed audience
array containing another realm. Tokens/secrets are never present in examples,
URLs, request logs, audit metadata, provider errors or durable response metadata.
Use `Cache-Control: no-store`; bearer responses only from successful authentication,
with TLS required outside loopback. No browser cookies are introduced; a later
cookie client needs explicit CSRF/SameSite design.

Bootstrap requires explicit operator approval, no existing initialized staff
owner, protected password input and bcrypt creation policy (12–72 UTF-8 bytes,
existing default cost). Acquire P2 exclusively; create staff user and owner role
assignment plus operator audit atomically. Catalog/templates have no default
account/password. Re-running bootstrap cannot reset an existing password or repair
arbitrary grants. Staff suspension/password reset advances staff epoch and revokes
all families transactionally; reactivation never revives old epochs/families.

Login verifies bcrypt outside long locks using a dummy comparison for unknown
accounts, then rechecks current credential hash/status under locks before creating
P7/P8 and attributed `platform.auth.login.success` audit in one transaction. No
credentials leave the service if audit/commit fails. Unknown/incorrect/suspended
credentials get generic 401; failed audit actors/targets remain anonymous unless
independently authenticated. Failure audit is best effort and contains no submitted
email/password, token or guessed actor ID.

Platform refresh first uses the hash as an **untrusted routing hint**, then locks
and rereads user/family/token. Mark old token consumed and insert one successor
atomically. If a known consumed token is replayed, revoke family and append replay
audit, commit, return 401 with no new credentials. Unknown/revoked/expired tokens
return 401. Strict rotation means simultaneous refresh calls may revoke the family
when the loser is recognized as replay; clients must serialize refresh. A lost
response can require fresh login; no grace window with reusable bearer tokens.
Logout revokes the family and records its audit; existing family JWTs become 401.

Platform refresh encoding is `pr1_` followed by 32 random bytes encoded as 43
unpadded base64url characters. Hash a domain-separated complete secret with
SHA-256. Reject a tenant refresh credential's unprefixed format before lookup;
tenant refresh wire format remains the baseline format. Refresh hash history is
retained through the family's absolute expiry plus an approved incident-retention
period; until then, consumed-token replay can revoke an otherwise live family.

### MFA and secure recovery design prerequisite

Recommended production factor is WebAuthn/security-key authentication (or a reviewed
staff IdP enforcing equivalent assurance), not a self-asserted `mfa=true` claim.
Enrollment requires recent password authentication plus an existing factor if
already enrolled. Server challenges bind user, session, operation, fixed RP/origin,
nonce and expiry; consume once. Verify signature/origin/user-verification and
credential ownership with an established library selected in a later review.
Never write custom cryptography or treat a callback boolean as factor proof.
Store public credential material/issuer-subject mapping separately from tenant
credentials; new MFA/SSO tables and dependencies require additive design approval.

Initial enrollment needs controlled operator identity verification, not possession
of a platform session alone after credential theft. Once a verified factor is
complete, create/upgrade the DB session's assurance and authenticated_at under
locks with audit. Suspend/reactivate, staff grants/recovery and other high-risk
operations must require recent step-up (proposed <=5m); after that window, return
an explicit step-up-required 403 rather than silently accepting a password session.
That production contract is not part of the initial private-development endpoints.

Issue high-entropy one-use recovery codes to the staff member once, store only
hashes, require password plus code and rate limiting, consume atomically and revoke
other sessions/increment epoch on factor replacement. Do not send replacement
credentials or reset links based only on email control. Lost-password-plus-factor
recovery requires independently verified, audited dual-operator approval using a
protected offline procedure, with notification and forced new factor enrollment;
break-glass access is time-limited and cannot bypass audit or tenant isolation.
Account recovery must not become unrestricted rerun of the bootstrap CLI. Exact
provider/library, credential schema and dual-control operational custody remain
production release decisions; initial code must refuse public/production exposure
until those controls are actually implemented and reviewed.

### Abuse budgets and controlled exposure

Proposed platform login budgets per fixed minute: global 120, source IP 20,
canonical submitted account 5. Numbers are starting development limits, not
measured production capacity. Consume global/IP before expensive work; only admit
account buckets within global budget. Atomic upsert/increment counters saturate
at limit+1. Budget transaction commits even on failed login/audit rollback. HMAC
keys use a separate configured abuse secret; source IP is RemoteAddr unless an
explicit trusted proxy configuration is reviewed. Account budgets depend only on
submitted normalized address, not presence in P1. Use generic 429 plus Retry-After;
DB failure is fail-closed 503, never skip throttling.

Bucket expiry is one hour; bounded scheduled cleanup plus per-request bounded
cleanup removes expired buckets. Global admission limits new key cardinality;
never insert per-account/IP buckets once global admission is denied. Separate
fixed operations have independent finite budgets (refresh/proof values require
approval), not unbounded user-defined bucket names. Cleanup/capacity failures must
deny new work rather than allow unlimited table growth. No Redis dependency.

Proposed config: PLATFORM_ENABLED=false, ONBOARDING_ENABLED=false, distinct
PLATFORM_JWT_SECRET/ISSUER/AUDIENCE, PLATFORM_ACCESS_TOKEN_TTL,
PLATFORM_REFRESH_TOKEN_TTL, PLATFORM_SESSION_TTL, PLATFORM_ABUSE_KEY,
PLATFORM_ALLOWED_CIDRS, INVITATION_TTL and VERIFICATION_TTL. Tenant audience/version
cutover settings are explicit and mandatory once enabled. Optional dotenv keeps
the existing non-overwrite behavior. No real value is specified here.

Initial platform/onboarding enablement refuses production/staging. Exposure checks
apply to every platform route, including login; allowed network config is explicit
and loopback-only by default. Do not infer security from APP_ENV or trust arbitrary
Forwarded headers. Docker bridge addresses require a reviewed controlled-development
allowlist and loopback-published host port, not an allow-all workaround. General
health/readiness and baseline tenant routes retain their separate behavior.

Future MFA/recovery requires phishing-resistant enrollment/step-up tied to P7,
short-lived one-use challenges, independently protected recovery credentials,
reauthentication, session revocation and audit; no platform email-only password
reset or bootstrap-as-recovery. Production controls need a separate review and
cannot be declared complete by an environment boolean.

## 4. Transactions, concurrency and delivery

### Lock order and authorization linearization

1. Platform privileged write: P2 FOR SHARE, current staff user FOR SHARE, session
   FOR SHARE; revalidate epoch/session/permission union. Security administration
   instead takes P2 FOR UPDATE **first**, then user/session/grants. Do not upgrade
   a shared P2 lock to exclusive after doing work.
2. Provision/reissue: after platform authority, reserve/lock idempotency key, then
   tenant FOR UPDATE (UUID ascending for any multi-tenant operation), onboarding,
   invitation, verification; global user rows then membership/role rows as needed.
3. Tenant data transactions: tenant row first, then global user, membership,
   role/assignment and refresh rows. Existing access.Scoped keeps its tenant lock
   and gains epoch validation **before** policy callback/mutation.
4. Tenant login/refresh: an unlocked hash/credential lookup may route the request,
   but decides nothing. Lock tenant FOR SHARE first, user/membership validity rows,
   then refresh row FOR UPDATE; recheck expiry/revocation/epoch/credential snapshot.
   Signing uses that authoritative epoch. Suspension takes tenant FOR UPDATE then
   revokes refresh rows. This replaces the baseline refresh-first joint locking
   query rather than assuming its lock order composes safely.
5. Invitation acceptance: rate budget separately committed; tenant FOR UPDATE,
   onboarding, invitation, verification, global user, membership/role. Never acquire
   P2 after tenant locks. It uses recipient authority and fixed template, not the
   original creator's continuing staff permissions. Administrative block/revocation
   remains authoritative. Invitation validity does not depend on creator staying
   employed; revocation is explicit and suspension is checked.

Uncached checks inside writes and security/tenant locks serialize conflicting
revocations. Reads authorize at their DB snapshot and may finish if suspension
commits later. A deadlock/serialization abort rolls back everything; retry at most
twice within request deadline with fresh checks, only for safely replayable
transactions. Do not retry ambiguous commit as a new operation: reconcile via
idempotency/session state without returning an unconfirmed token. No network
delivery or unbounded bcrypt/provider call occurs while holding the main locks.

### Provisioning and idempotency

REST mode validates name/code with tenant.NormalizeCreate and initial email with
the shared validator. Require `platform_tenant:create` AND
`platform_invitation:create`. Key is bounded ASCII 16–128 bytes; SHA-256 key hash
is scoped by actor and operation. Fingerprint canonicalizes the validated body,
method/operation, target (where applicable) and pinned template version; raw
password/token fields are not accepted in these requests. Hash equality is checked
after normalization, not using arbitrary JSON property ordering.

Reserve O5 using unique insertion in the same transaction. Concurrent equal keys
wait on the unique constraint: after the winner commits, verify fingerprint and
reauthorize before returning its stored 201 body. Loser rollback releases its
uncommitted reservation. Mismatch returns 409; duplicate tenant code under a
different key returns 409 from the existing unique constraint. Validate supported
response metadata before O5 persistence. Never commit a placeholder/in-progress
record; final response and resource/audits commit together.

Create tenant **suspended**, fixed role and twenty catalog grants, O1 pending,
O2 generation 1 hash, O4 pending delivery metadata and required audits. No user,
membership or assigned tenant role exists yet. Return stable resource IDs and
logical delivery state `pending`; current delivery progress is a separate GET.
Idempotent replay returns the same response, including pending even if delivery
has since completed. Retention >=24h advertised; purge metadata only after its
period, never a tenant or audit. Keys of a different actor do not share replay
data. Error transactions do not persist a misleading successful replay.

Legacy CLI modes retain active create-only and explicitly selected known-user
initial bootstrap. They do not create invitations or demand mailbox proof as a
silent CLI compatibility change. Shared template/validators/audit/Tx primitives
prevent divergent permission grants; a legacy bootstrap must refuse a tenant
having O1 pending state. New invitation mode is opt-in and never accepts a client
admin user UUID or arbitrary permission list.

### Invitation and recipient verification

Invitation and verification secrets independently use 32 random bytes from
crypto/rand, with purpose prefixes `ti1_` and `tv1_` plus unpadded base64url encoding.
Store SHA-256 of domain-separated complete secret, never plain secret or URL.
Enforce strict prefix/length/encoding before DB work. TTL defaults proposed 24h
and 15m respectively; verification expiry never exceeds invitation expiry.
Use DB clock after acquiring locks so waiting cannot bypass expiration.

Verification request presents an invitation, looks up the **fixed recipient** and
current global identity snapshot internally, stores a challenge hash bound to
that invite/email and expected existing user UUID (or NULL if absent), and delivers
the second challenge only to that mailbox after commit. No caller-specified email,
redirect origin, global user ID or delivery destination overrides the frozen row.
For existing identities, acceptance also verifies the password with a narrow
global verifier that does not require membership. Bcrypt runs before the main
Tx; under the user lock recheck hash/email/deleted_at against that snapshot.

New acceptance needs current proof with expected_user_id NULL, validated full name
and new password hash. Lock/recheck uniqueness and insert global user only if the
address is still absent, including soft-deleted rows. If a user appeared, return
generic conflict after proof; require a new challenge plus explicit existing-user
flow, never silently attach. Existing acceptance never changes existing password,
email or name, and requires proof bound to that exact existing UUID and email.
Wrong credentials/proof give generic 401, without exposing account existence.

Under the tenant lock check: O1 pending/unblocked, tenant suspended, fixed role
grants unchanged, O2 unrevoked/unaccepted/unexpired, O3 correct and unconsumed,
no existing membership/roles. Create user if needed, set completing O1 state,
create active membership and user-role link, consume O3/O2, activate tenant and record
platform recipient plus tenant actor audits, all in one transaction. Final guards
validate consistency. Concurrent acceptance has one winner; valid already-consumed
credential returns generic 401, not a repeat side effect. Expired/revoked/unknown
invitation responses are indistinguishable. Do not return a JWT automatically.

Revoke/reissue locks tenant→O1→O2→O3. Revoke challenges with their invitation.
Reissue only pending/unblocked onboarding, old generation revoked, generation+1,
fresh hash and audit/idempotency metadata atomically. Expired unaccepted rows must
be marked revoked before insertion because active uniqueness has no time predicate.
Recipient changes require cancellation and a separately reviewed workflow; they
are not part of reissue. Administrative tenant suspension blocks onboarding and
revokes pending invitations/challenges, even if tenant status was already suspended.
Reactivation of incomplete onboarding is 409; use reviewed unblock-and-reissue
workflow in a future scope rather than implicit administrator restoration.

The dev adapter writes only to a deliberately selected private directory (0600
files, exclusive creation, no shared stdout/logs); the test adapter keeps secrets
in memory. Neither grants production mailbox assurance. Acceptance routes require
an explicitly configured verification capability; a development-only proof source
must be impossible to enable in production/staging and clearly marked in tests.
There is no public “mark email verified” or platform-staff bypass endpoint.

Production strategy: trusted mail provider over authenticated transport, fixed
allowlisted application origin, second one-use challenge delivered to the exact
mailbox, bounded resend/expiry and authenticated provider receipts. Provider
acceptance is **delivery metadata**, not proof of mailbox ownership: only correct
challenge redemption supplies recipient proof. Evaluate SSO verified-email claims
only through a reviewed provider/issuer/subject binding, not matching email text.
Provider choice and its operational credentials remain unresolved release gates.
Messages can carry the fixed HTTPS application link and a separate one-use code
for entry into the form; do not put bearer secrets in path/query URLs. Configure
Referrer-Policy: no-referrer and no third-party scripts/analytics on the future
acceptance page. The Go API contract takes secrets only in POST bodies; a recipient
browser/front-end is not part of the current implementation claim.

### Delivery failure semantics

Only after commit may the service pass a raw secret to the adapter. Bounded
in-process retries can reuse it while retained in memory; first confirm invitation
generation is still current. Revocation racing delivery may send an unusable link,
which is safe because acceptance rechecks DB state. Never claim exactly-once
delivery. No adapter call after rollback, and provider exceptions must not leak URLs.

Record sent/failed/unknown/manual_required in a separate short transaction. Failure
to save a receipt cannot undo provisioning. An ambiguous provider timeout gives
unknown, not mailbox verified. A crashed process leaves pending; reconciliation
marks it manual_required because hashes cannot recover a secret. Explicit reissue
with a new idempotency key creates a fresh generation, invalidating old links.
Provisioning replay never resends or returns bearer secrets. Same rules apply to
mailbox challenges; explicit challenge retry invalidates the prior challenge.
An encrypted outbox could improve durability later but needs reviewed key custody,
decryption scope/rotation/retention; it is not silently required in this version.

## 5. Final proposed API contracts

All paths here are **new proposed paths**, not baseline registrations. Base prefix
`/api/platform/v1` uses only PlatformBearer; `/api/v1/onboarding` uses invitation
capabilities, no tenant/platform JWT conversion. Existing 30 operations remain
unchanged except the approved tenant credential cutover. Platform docs will use
a distinct Swagger security definition; the existing BearerAuth cannot silently
authorize platform endpoints. UI enablement never substitutes for server security.

### DTO definitions

| DTO | Exact JSON fields / validation |
| --- | --- |
| PlatformLogin | `email` bare address <=255 bytes; `password` nonempty <=72 bytes; no tenant_code or tenant_id |
| RefreshBody | `refresh_token` required nonempty secret, strict platform-specific prefix/format; tenant refresh format remains unchanged |
| TokenPair | `access_token`, `refresh_token`, `token_type`="Bearer", `expires_in` positive seconds; sensitive, no-store, never stored in replay/audit responses |
| PlatformMe | `id`, `email`, `display_name`, `permissions` exact catalog strings; no tenant data/hash/session secret |
| ProvisionTenant | `name`, `code`, `initial_admin_email`; tenant validation from baseline; no password, user_id, role_id or arbitrary grants |
| TenantMetadata | `id`, `name`, `code`, `status`, `created_at`, `updated_at`, `onboarding_state` (pending_admin/active/cancelled/null). Epoch/revision omitted from external control responses |
| ProvisionResult | `tenant` TenantMetadata, `invitation` InvitationMetadata with delivery_state="pending"; no token/hash/URL |
| UpdateTenant | `name`, `expected_updated_at` RFC3339Nano exact latest top-level tenant updated_at, preserving microseconds; code immutable |
| LifecycleBody | `expected_updated_at` exact latest value, `reason_code` bounded enum administrative/security/contract; no free-text secret-bearing reason |
| InvitationMetadata | `id`, `tenant_id`, `purpose`, `recipient_hint` masked address, `generation`, `status` pending/expired/revoked/accepted, `expires_at`, `version`, `delivery_state` pending/sent/failed/unknown/manual_required; no user lookup disclosures |
| ReissueBody | `expected_version` >=1, no recipient/role override; Idempotency-Key header required |
| RevokeBody | `expected_version` >=1, `reason_code` administrative/security; no token in path/query |
| InspectBody / VerificationBody | `invitation_token` required; no destination override; no JWT needed |
| InspectResult | `tenant_name`, `tenant_code`, `recipient_hint`, `expires_at`; no account-exists indicator, role IDs or tenant business data |
| AcceptExisting | `invitation_token`, `verification_token`, `password`; email/user ID derived from immutable proof binding |
| AcceptNew | `invitation_token`, `verification_token`, `full_name`, `password`; baseline creation policy, no caller-specified email/user ID/tenant ID |
| AuditEvent | `id` decimal string (avoid JS precision loss), `actor_kind`, relevant authenticated actor ID or operator_ref, `action`, `target_type`, `target_id`, `target_tenant_id`, `correlation_id`, `metadata` allowlisted, `created_at`; no credentials or personal request payload |
| Page<T> | `items` array, `page`, `page_size`, `total` nonnegative count. Empty list 200. Stable ordering newest created_at then ID descending |

All request bodies require JSON, <=16KiB, no unknown fields, one JSON value,
valid UUID path IDs. No DTO accepts tenant_id as tenant authorization context;
platform paths select target resources only after platform permission checks.
Timestamps use UTC RFC3339Nano. Successful DELETE/revoke 204 has no response body.

### Route matrix

Permissions below use canonical `resource:action`. Authentication/authorization
occurs before resource lookup. `COMMON` = 400 malformed input/UUID/query, 401
missing/invalid required credential, 403 valid principal lacking permission or
blocked active identity, 404 authorized resource absent, 409 conflict/stale state
where applicable, 500 persistence/audit/unexpected failure. Do not return 404 for
every permission denial: baseline 401/403 ordering is retained.

| Method / full path | Authority | Request → success | Errors in addition to applicable COMMON |
| --- | --- | --- | --- |
| POST `/api/platform/v1/auth/login` | Controlled exposure, abuse budgets; no JWT | PlatformLogin → 200 TokenPair | 400, generic 401, 429, 500, 503 limiter/required infrastructure unavailable; no 404 enumeration |
| POST `/api/platform/v1/auth/refresh` | Platform refresh capability + abuse budgets; no access JWT required | RefreshBody → 200 TokenPair | 400, 401 including replay, 429, 500/503; no tenant token accepted |
| POST `/api/platform/v1/auth/logout` | Valid platform refresh capability | RefreshBody → 204, revoke entire family | 400, 401, 500/503; no permission required to revoke own valid session |
| GET `/api/platform/v1/me` | PlatformBearer + live session, no extra grant | No body → 200 PlatformMe | 401/403/500 |
| POST `/api/platform/v1/tenants` | PlatformBearer + platform_tenant:create AND platform_invitation:create | ProvisionTenant + Idempotency-Key → 201 ProvisionResult; Location tenant URL | 400 missing key, 409 code/key conflict, 500 rollback; **post-commit delivery failure remains 201** |
| GET `/api/platform/v1/tenants` | platform_tenant:read | page/page_size/status/code/q → 200 Page<TenantMetadata> | 400 query, 401/403/500 |
| GET `/api/platform/v1/tenants/{tenant_id}` | platform_tenant:read | UUID → 200 TenantMetadata | COMMON except 409 |
| PATCH `/api/platform/v1/tenants/{tenant_id}` | platform_tenant:update | UpdateTenant → 200 TenantMetadata | COMMON; stale timestamp 409 |
| POST `/api/platform/v1/tenants/{tenant_id}/suspend` | platform_tenant:suspend | LifecycleBody → 200 TenantMetadata, epoch/revocation/audit atomic | COMMON; epoch enforcement prerequisite |
| POST `/api/platform/v1/tenants/{tenant_id}/reactivate` | platform_tenant:reactivate | LifecycleBody → 200 TenantMetadata | COMMON; pending/cancelled onboarding 409; epoch never reset |
| GET `/api/platform/v1/tenants/{tenant_id}/invitations` | platform_tenant:read | page/page_size/status → 200 Page<InvitationMetadata> | COMMON except 409; legacy tenant without onboarding returns empty list |
| POST `/api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}/reissue` | platform_invitation:create | ReissueBody + Idempotency-Key → 201 InvitationMetadata (pending) | COMMON; only pending/unblocked initial onboarding; mismatched tenant/invite 404 |
| DELETE `/api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}` | platform_invitation:revoke | RevokeBody → 204 | COMMON; accepted/terminal/stale 409; mismatch 404 |
| GET `/api/platform/v1/audit-logs` | platform_audit:read | page/page_size/tenant_id/actor_platform_user_id/action/from/to → 200 Page<AuditEvent> | 400 invalid UUID/time/range/unsupported action; 401/403/500 |
| POST `/api/v1/onboarding/invitations/inspect` | Invitation bearer in body, controlled onboarding exposure, abuse budgets | InspectBody → 200 InspectResult | 400, generic 401 inactive/expired/unknown, 429/500/503 |
| POST `/api/v1/onboarding/invitations/verification-requests` | Valid invitation, abuse budgets and trusted verifier configured | VerificationBody → 202 `{ "status": "accepted" }` | 400/401/429/500/503; 202 never asserts delivery or account existence |
| POST `/api/v1/onboarding/invitations/accept-existing` | Invitation + independent recipient challenge + existing password | AcceptExisting → 204; normal tenant login afterward | 400, generic 401, 409 proven identity/state conflict, 429/500/503 |
| POST `/api/v1/onboarding/invitations/accept-new` | Invitation + independent recipient challenge, new validated credentials | AcceptNew → 204; no public standalone registration | 400, generic 401, 409 after valid proof for identity/state conflict, 429/500/503 |

This is a proposed bundle of **18 operations**, additional to baseline 30. There
is no generic invitation-create endpoint: tenant provisioning creates generation
1; the existing invitation's reissue endpoint creates a replacement generation.
No staff CRUD, arbitrary tenant-role assignment, tenant-delete or tenant audit-read
endpoint is proposed. Trusted staff administration remains CLI-only.

Filters: pagination defaults 1/20, page_size 1..100, page 1..1,000,000 consistent
with baseline. Tenant status active/suspended; code exact normalized match; q
trimmed <=200 characters, literal case-insensitive substring of name/code (parameterized,
not interpolated wildcard SQL). Invitation status finite enum above. Audit from/to
RFC3339, inclusive from/exclusive to, from<to and range <=31 days; absent endpoints
default to latest 7 days; actor/target filters do not supply an authorization tenant
context. All list queries/counts are scoped to the corresponding control data;
optional future cursor pagination is not claimed implemented.

Error body matches baseline: `{ "error": { "code": "conflict", "message":
"Resource conflict or stale version" } }`. New bounded conditions use `rate_limited`
(429) and `service_unavailable` (503); all other codes preserve shared conventions.
401 uses WWW-Authenticate: Bearer on JWT routes; capability endpoints return generic
401 without suggesting a tenant token would authorize them. Required audit failure
is 500 and rolls back the operation. No SQLSTATE, bcrypt detail, email existence,
provider secret or raw request enters the message.

## 6. Audit, indexes, failures and rollback

Successful mutations require platform audit in the same transaction: staff
bootstrap/status/grants, platform login/refresh/logout/replay, tenant provision/name/
status, invitation issue/revoke/reissue, verification consumption and acceptance.
Platform actions use `platform.*` event namespaces independent of permission IDs;
recipient events use actor_kind=recipient and the proven/newly created user FK.
Operator events have operator_ref and NULL user actor, never pretend the target
administrator was the operator. Tenant-side provisioning mirrors use actor NULL
with allowlisted source/correlation/platform-event ID metadata; acceptance tenant
events use the authenticated recipient actor. Record targets and DB time, not
passwords, emails, token hashes, links or request bodies.

Failed credential/invalid invite events cannot assert actor/target IDs from
unverified input. Metadata-only delivery outcomes are distinct follow-up system
events. No successful login/session is committed if required audit insertion or
commit fails. Replay revocation is an intentionally committed rejection outcome.
Runtime should have append/select-only audit privileges (retrieval policy restricts
select); no route updates/deletes history. Runtime/migration/operator privilege
separation and external tamper-resistant retention remain production requirements,
not properties magically supplied by a table FK or application convention.

Indexes use existing tenant composites and new FK/reverse indexes listed above.
Tenant list code lookup uses existing unique code, status/created ordering merits
additive `(status,created_at DESC,id DESC)` index in 005. Substring q filters may
scan and OFFSET degrades at high pages: no invented performance guarantee or
unapproved pg_trgm/dependency. Measure before adding specialized indexes/cursors.
Keep permission queries primary-DB backed. Snapshot cache fills must include epoch
validation and authoritative revision together; never attach an earlier revision
or bypass validity/epoch on a warm hit. Keys stay tenant/user/revision, because
epoch is checked on every access and fill; optional including epoch is defense in
depth, never a replacement for that check. Rollback restores triggers/revisions.

Preflight DDL against a copy/isolated schema, catalog/FK consistency and expected
old columns/triggers. Migrations are operator-run transactions with lock/statement
timeouts and version checks, never automatic startup DDL. Test schema trigger
search_path handling for the real test/runtime schemas. No production migration
command is being executed or authorized by this document.

Before 006 cutover, disabling unreleased features leaves baseline tenant behavior
intact with additive data retained. After epoch-aware authentication is enabled,
keep enforcing it even if platform routes are disabled. Do not drop columns/tables,
reset counters or redeploy v1.0.0 to “rollback.” Safe rollback is routing/features
off plus an epoch-aware binary, or a separately approved all-session invalidation
and compatibility plan. Retain onboarding, session and audit history. Baseline tag
and migrations stay unchanged throughout.
