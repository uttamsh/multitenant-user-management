# Phase 10.1 — Platform Administration Architecture Analysis

**Status: proposed architecture for review, not an implementation or approval.**
Only this document is created. No production code, tests, configuration, dependency,
migration, database record or container is changed. No migration SQL is generated.
No commit, push, merge or deployment is performed.

## 1. Verified baseline and scope

Repository: `~/goprojects/multitenant-user-management`.

| Check | Observed result before this document |
| --- | --- |
| Branch | `feature/phase-10-platform-admin` |
| Working tree | Clean; `git status --short` returned no entries |
| HEAD | `98c231280b586b20d730329593c04df5aa37b482` |
| Stable tag | Local `v1.0.0` exists and resolves to the same commit |
| Baseline schema | Migrations 001–003; nine tables; tenant authorization revision |
| Existing API inventory | 30 documented application operations / 19 paths; Swagger wildcard excluded |
| Existing design | [Detailed design](design.md), [submission design](submission-design.md), [ERD](erd.md), [requirements](requirements-checklist.md), [Phase 9 review](final-submission-review.md) |

Git/tag verification is local; remote tag publication and database installation
state were not queried. Source/tests/docs were inspected directly. Tests were
read, not executed in this analysis: existing validation reports are historical
execution evidence, not new Phase 10 test passes.

The stable assignment's **tenant creation remains CLI-only**. This proposal would
add an explicitly authorized platform API in a future phase; it does not add
public tenant registration or retroactively claim that endpoint exists in v1.0.0.
The baseline tag, original migrations and existing tenant API contracts remain
compatibility anchors.

## 2. Existing architecture and exact reuse opportunities

References below identify inspected baseline files and function-start lines.

| Existing capability and evidence | Reuse / required boundary |
| --- | --- |
| [Provision CLI](../cmd/provision-tenant/main.go#L19): explicit `--administrative`, optional `--bootstrap-admin`, `--existing`, selected existing user UUID | Retain flag/initial-only semantics. CLI has no remote authentication context and must never become an HTTP bypass |
| [Tenant NormalizeCreate](../internal/tenant/service.go#L39): trimmed name, 1–200 valid Unicode characters, lowercase ASCII code pattern up to 50 characters | Extract/reuse the same validator; do not create a second code policy in platform handlers |
| [Tenant Provision repository](../internal/tenant/repository.go#L24): starts and commits its own transaction; tenant plus operator-source audit | Reuse SQL/domain behavior through transaction-aware primitives. Cannot compose this public method into a larger atomic provisioning transaction unchanged |
| [Bootstrap](../internal/rbac/bootstrap.go#L25): creates/locks tenant, validates non-deleted existing administrator, creates initial role, grants Catalog, membership/assignment/audits; refuses prior initialization | Reuse initial-only guards and seed operations. It owns its transaction and requires a known user; it cannot directly implement an invitation that assigns no user yet |
| [User service](../internal/user/service.go#L30) and [repository](../internal/user/repository.go#L35): email/password validation, bcrypt, global uniqueness and transactional membership creation | Reuse credential validation/hash primitives after extraction. Do not invoke tenant-authorized Create/AddMembership using a fabricated platform tenant identity |
| [Global user scope](../internal/user/repository.go#L19), [exclusive ownership](../internal/user/repository.go#L88), [Update](../internal/user/repository.go#L104) | Global users are not tenant-local accounts. Other tenants' live memberships block global edits/deletion; invitation acceptance must not overwrite an existing password/profile |
| [Membership lifecycle](../internal/user/repository.go#L166): logical removal, refresh revocation, conflict when reattaching historical grants | Preserve rules. An onboarding path must not silently reactivate removed/suspended historical membership or dormant roles |
| [Auth service](../internal/auth/service.go#L33), [FindCredentials](../internal/auth/repository.go#L20) | Existing login requires an active tenant/membership. It is unsuitable for platform login or proving ownership of a global user with no active membership |
| [JWT utilities](../internal/auth/token.go#L21), [Validate](../internal/auth/token.go#L71) | Reuse existing JWT dependency and algorithm/claim-validation patterns. Baseline requires tenant UUID, issuer, iat/exp/jti and HS256, but does **not require audience, token type, session ID or an authentication epoch** |
| [Refresh transaction](../internal/auth/repository.go#L53) | Reuse single-use row-lock/expiry/rollback pattern, not the table/repository: existing refresh rows require tenant membership and have no session-family model |
| [JWT context](../internal/auth/middleware.go#L15), [Require](../internal/httpapi/http.go#L58), [Scoped](../internal/access/access.go#L104) | Keep tenant-only identity private and typed. Scoped assumes tenant membership and cannot authorize a platform principal without redesign |
| [RBAC service](../internal/rbac/service.go), [catalog](../internal/rbac/models.go#L83), [delegation](../internal/rbac/repository.go#L192), [target guard](../internal/rbac/policy.go#L58) | Reuse exact permission and containment concepts. Keep the twenty tenant permissions and platform catalog physically/logically separate |
| [Permission source](../internal/rbac/permission_source.go#L25), [bounded LRU](../internal/rbac/cache.go#L54), [003](../migrations/003_authorization_revision.sql) | Preserve authoritative per-check DB validation and coherent fills. Platform permissions must not be appended to the tenant bitset or cached under its tenant/user keys |
| [Audit](../internal/access/access.go#L150), [login session/audit](../internal/auth/repository.go#L29) | Reuse atomic audit discipline. Existing actor FK points to users, so it cannot hold a platform administrator ID |
| [Tenant status](../internal/tenant/repository.go#L64) | Reuse revocation/version-update semantics in a transaction-aware component. Current tenant policy rejects suspended tenants before this method, so it cannot supply platform reactivation |
| [Router](../internal/server/router.go), [startup](../cmd/api/main.go#L48), [config](../internal/config/config.go), [schema guard](../internal/database/schema.go#L17) | Add separately wired registrars/config/guards behind disabled-by-default feature configuration; no automatic migrations |
| [HTTP helpers](../internal/httpapi/http.go), [Swagger registrar](../internal/server/swagger.go) | Reuse strict JSON/body limits, sanitized errors, pagination and development-gated UI; not tenant identity extraction or tenant permission middleware |

**Important refactoring constraint:** `tenant.Provision`, `rbac.Bootstrap` and
`access.Scoped` each begin/commit transactions. Calling them sequentially creates
partial provisioning; nesting calls does not produce one PostgreSQL transaction.
A common application-level transaction owner and explicit transaction-aware
repository operations are necessary before exposing automated provisioning.

### Existing test and documentation anchors

- `internal/auth/token_test.go`: algorithm/issuer/claim failures; add cross-context
  substitution cases without weakening these tests.
- `internal/auth/repository_integration_test.go` and
  `login_audit_integration_test.go`: single-use rotation, rollback, attributed login
  audits and deferred commit rejection; reuse isolated-schema harness patterns.
- `internal/rbac/repository_integration_test.go`: explicit bootstrap, delegation,
  old-JWT revocation, all eleven management routes and cross-tenant targets.
- `internal/rbac/cache*_test.go`, `permission_source_test.go`: same-user/tenant
  separation, stale fills, authoritative revision, independent instances and DB errors.
- `internal/rbac/hardening_integration_test.go`: FK failures, callback suppression,
  schema guards and audit rollback; `internal/user/repository_integration_test.go`
  covers shared identities, retained membership history and concurrent changes.
- [Swagger contracts](../internal/server/docs_test.go#L259) compare real registrations,
  security, permission catalog and DTOs with generated artifacts. The current
  `docs/swagger` files describe only the baseline routes. No proposed endpoint in
  this document is currently registered or generated.

## 3. Platform identity alternatives and recommendation

| Dimension | A: users + super-admin flag | B: users + separate platform membership | C: separate platform identities/authentication |
| --- | --- | --- | --- |
| Escalation risk | Highest: special flag tempts policy bypass; tenant user-management actions can affect the shared credentials | Better explicit entitlement, but tenant credential/profile lifecycle still reaches a platform login identity | Lowest coupling: tenant user writes cannot reset/delete a platform identity |
| Lifecycle | Tenant soft deletion and platform suspension become entangled | Must add global cross-context guards on every user/password/removal path | Separate suspension, recovery, password policy and staff offboarding |
| Authentication | Existing tenant login requires membership; flag alone solves neither login nor session separation | Distinct validators possible, but one password remains a takeover bridge | Separate subject table, validators, keys, issuer, sessions and context |
| Token substitution | Easy to accidentally accept one context's JWT elsewhere | Requires explicit mutually exclusive validation despite shared subject | Separate keys/issuers plus audience/type and DB principal checks provide independent barriers |
| Password/sessions | Tenant password reset may transfer platform control; existing tenant refresh schema is unsuitable | Requires major changes to protect shared platform members and all sessions | Separate password hashes/session families; no tenant refresh/membership FK |
| Operations | Superficially small, long-term implicit exceptions | Moderate schema complexity, highest lifecycle coordination | More tables/config/bootstrap and two credential realms to operate |
| SSO/MFA | Difficult to enforce staff assurance independently | Possible with context-specific enrollment and claims | Natural realm-specific SSO mapping and staff MFA/step-up policy |
| Compatibility | Broad tenant-service changes required to protect platform staff | Many tenant paths must learn about platform membership | Existing tenant APIs remain independent; explicit new control-plane packages |

**Recommendation for approval: C, separate platform identities and authentication
within the same modular monolith and PostgreSQL deployment.** The reason is the
actual global-user mutation model, not just a preference for more tables. A tenant
manager with user:update can reset an exclusively owned user's password; its
containment guard sees tenant roles, not a hypothetical platform entitlement.
Options A/B would need new, pervasive guards before sharing those credentials.

No automatic link, credential sharing or membership is created when a platform
administrator and tenant user have the same email. Even an identical UUID in both
tables must confer no shared authority. Platform administrators may separately
be tenant users only through the normal tenant identity/consent workflow; that
is a second identity and authentication, not impersonation.

This is logical separation, not isolation from a compromised application process
or database owner: the monolith holds both contexts' capabilities. Future SSO
would map `(realm, provider issuer, external subject)` explicitly. Matching an
email must never auto-enroll staff or merge accounts. Implementing MFA/SSO protocols
or choosing extra libraries requires separate approval; no dependency is added now.

## 4. Proposed HLD: one monolith, separate authority planes

```mermaid
flowchart TB
    Staff[Platform operator] --> PA[Platform auth and permission middleware]
    Customer[Tenant user] --> TA[Existing tenant JWT and tenant RBAC]
    Recipient[Invited recipient] --> IA[Invitation capability plus identity proof]
    subgraph Monolith[Existing Go and Gin process]
      PA --> CP[Platform tenant lifecycle and platform audit services]
      CP --> PR[Common provisioning transaction owner]
      TA --> DP[Existing tenant services and repositories]
      IA --> AC[Invitation acceptance service]
      AC --> PR
      CLI[Explicit operator CLI] --> PR
      PR --> Delivery[Post-commit delivery adapter]
    end
    CP --> PS[(Platform identity, session and audit tables)]
    PR --> TS[(Tenant, onboarding and invitation tables)]
    DP --> TS
    Delivery --> Channel[Approved recipient channel or private development handoff]
```

- Control plane: tenant metadata/lifecycle, initial onboarding invitations,
  platform staff permissions/sessions and platform audit retrieval.
- Data plane: existing users, memberships, tenant roles/permissions and business
  audit records under validated tenant context. No platform “all tenants” bypass.
- A platform path tenant ID is an authorized **target identifier**, never a tenant
  authentication context. The rule “tenant identity only from JWT” remains intact
  for every data-plane route; platform JWTs do not contain a tenant selection.
- No platform endpoint lists tenant users, reads their profiles/password hashes,
  issues tenant JWTs, resets tenant passwords, assigns arbitrary tenant roles or
  exports existing tenant audit history. Support impersonation is out of scope.
- Initial invitation authority is restricted to a newly provisioned, empty tenant
  with pending onboarding. It cannot be used to appoint a new administrator of an
  existing customer tenant. Reissue keeps the recipient fixed and closes once
  onboarding is accepted; recovery of existing tenants needs another approved design.
- PostgreSQL is shared for atomicity. Database permissions should be separated for
  migrations/runtime and adapters narrowed, but ordinary application packages
  are not a hard DB security sandbox. Existing lack of RLS remains a limitation.

## 5. Preliminary LLD and common provisioning boundary

Proposed packages, not files created by this task:

| Component | Responsibility / allowed inputs |
| --- | --- |
| `internal/platformauth` | PlatformPrincipal, strict platform token codec, staff login/session repository, private context key; no auth.Identity conversion |
| `internal/platformaccess` | Platform permission catalog/policy, current session/administrator checks, platform write transaction authorization |
| `internal/platformadmin` | Staff metadata/status and platform role/assignment operations; no tenant user repository |
| `internal/platformtenant` | Platform tenant DTOs, lifecycle handler/service and limited target-tenant repository |
| `internal/provisioning` | Shared validation, transaction owner, transaction-aware tenant/default-role seeding and actor-aware audit correlation |
| `internal/invitation` | Invitation capability, existing/new identity proof, single-use acceptance, rotation/revocation and lifecycle state |
| `internal/invitationdelivery` | Post-commit interface and explicitly controlled manual/development adapters; no HTTP credential logging |
| `internal/platformaudit` | Append/query platform events, whitelisted filters, bounded pagination and metadata redaction |
| `internal/credentials` (small extraction if useful) | Existing email/password/name validation and bcrypt comparison/hash helpers; no identities, sessions or roles |

Define distinct `PlatformPrincipal`, `TenantPrincipal` and `VerifiedInvitationProof`
types (not aliases of auth.Identity), with package-private context keys. An invitation proof is not a JWT/session
and cannot authorize arbitrary requests. Domain commands contain no client-selected
actor or “is_admin” field. An authenticated control-plane actor and a trusted CLI
operator actor are separate service entry points/wrappers; only entrypoints with
explicit checks can construct the relevant command capability.

**Common service pattern:** validate/normalize input; authorize the appropriate
actor; own one transaction; call `...Tx(ctx, tx, command)` primitives; insert all
required audit events; commit; only then dispatch a delivery effect. Repositories
do not commit underneath this owner. Do not expose a generic HTTP wrapper around
an exported “operator=true” parameter or a permissive policy.

Extract seed-role and membership primitives from Bootstrap rather than calling
Bootstrap after creating the default role: its existing initialization check
would correctly reject that sequence. Keep legacy CLI modes separate:

- Create-only CLI: active tenant plus its existing operator audit; no privileges.
- Existing-user initial bootstrap CLI: current opt-ins, identity checks,
  initialization-history guard and all-or-nothing grant behavior remain intact.
- New platform-invitation mode: suspended/pending tenant, prepared role/template,
  invitation and no user/membership/assignment until verified acceptance.

The platform path selects a versioned, server-owned permission template, initially
the baseline twenty tenant permissions. Never append platform rights to
`rbac.Catalog()` or allow a provisioning body to supply arbitrary permission/role
IDs. Record template version and fingerprint; recheck the prepared role/template
at acceptance. Template changes require an explicit upgrade policy, not silent
new rights on all existing tenant administrators.

## 6. Proposed authentication, authorization and bootstrap

### 6.1 Mutually exclusive token contexts

| Property | Existing tenant context | Proposed platform context |
| --- | --- | --- |
| Subject | users.id, requires tenant_id | platform_admins.id; reject tenant_id claim |
| Key | Existing tenant JWT key | Independently generated dedicated platform key; never shared |
| Issuer | Current configured tenant issuer | Distinct configured platform issuer |
| Audience | Baseline does not require aud | Require exact single audience `platform-control` |
| Type/use | Baseline does not require distinct typ | Require `typ=platform-access+jwt` and token_use=access |
| Required claims | Existing sub/tenant_id/iss/iat/exp/jti | sub/iss/aud/iat/exp/jti/sid/auth_epoch and context/type rules |
| Suggested lifetime | Existing 15m default, max 1h config | 5m access, 8h absolute session; confirm operational policy |
| DB authority | Tenant/user/membership validity and revision | Active platform administrator, live matching sid, auth_epoch and current platform rights |
| Refresh | Existing 43-character opaque tenant token | Separate prefixed opaque token and separate session/refresh tables |

Use the existing JWT library and pinned HS256 implementation pattern with a
separate platform key initially. Asymmetric signing can be evaluated when multiple
verifiers require it; algorithm negotiation from a request is not allowed. Startup
must reject equal tenant/platform keys or issuers and fail closed on missing
platform settings when the feature is enabled. Configured verification key sets
must remain disjoint during rotation. Never follow a token-supplied key URL.

**Audience alone cannot fix substitution:** the old tenant validator ignores aud.
Distinct keys and issuers are mandatory from the first platform release, even
when platform JWT validation additionally enforces audience/type and principal
existence. A platform token with an injected tenant_id must still fail tenant
signature/issuer validation. A tenant token must fail platform key/issuer/type/
audience/session checks. Independent rules follow JWT BCP guidance on preventing
cross-context token confusion ([RFC 8725, §§3.9–3.12](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.9)).

Do not replace auth.Authenticate with “accept either JWT” middleware. Existing
routes keep their tenant middleware and private identity projection. Platform
routes use RequirePlatform and their own context. New tenant audiences may be
introduced later, but requiring them immediately would reject baseline JWTs;
that needs a bounded legacy-token rollout and explicit approval.

### 6.2 Platform sessions and revocation

Reuse random generation, hashing and bcrypt concepts, not the tenant auth Service
or tenant refresh repository. Suggested platform refresh format is `pr1_` plus
32 random bytes encoded as canonical unpadded base64url. Store only a domain-bound
SHA-256 digest; prefixes aid routing but are not authorization. Invitation and
platform refresh token formats/digest domains must be different.

A platform access JWT references a stable session/family sid. Every request checks
that session and administrator against the DB; missing/revoked/expired session or
wrong epoch returns 401, insufficient rights or a suspended known administrator
returns 403. Login unknown/bad/inactive cases share a uniform 401. Logout revokes
the family and immediately invalidates its access JWTs through sid checks.
Password changes/suspension advance administrator auth_epoch, revoke all families
and append a required audit in the same transaction. Re-enabling staff does not
revive old sessions. None of this behavior is currently implemented.

Rotation locks the session and token, validates absolute/idle expiry, consumes the
old digest, inserts a replacement and commits before returning credentials.
Recognized reuse of a consumed token revokes its whole platform family. This
revocation and replay audit must **commit even though the HTTP result is 401**:
model it as a committed security outcome, not an error path that rolls back the
revocation. Unknown random tokens cannot revoke an identified family. Concurrent
legitimate refresh must be serialized by clients; a second use is treated as replay,
not given an undocumented grace interval. This adopts a rotation/reuse-response
pattern informed by [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14),
without claiming that this application implements an OAuth authorization server.

### 6.3 Platform permissions and write ordering

Start with a separate finite catalog:
`platform_tenant:{create,read,update,suspend,reactivate}`,
`platform_invitation:{read,reissue,revoke}`,
`platform_admin:{read,suspend,reactivate}`,
`platform_role:{create,read,update,delete}`,
`platform_role_permission:{assign,remove}`,
`platform_admin_role:{assign,remove}`, and `platform_audit:read`.

Role names confer no authority. Initial roles may be platform-owner, operator and
auditor, each with explicit grants. Assigning rights/roles requires both management
authority and containment within the caller's current platform rights. Platform
roles contain no tenant permission rows. Protect the last active owner under a
serialized security-state lock; initial bootstrap is not a repair command.

Use indexed DB permission queries initially; do **not** reuse the tenant LRU or
cache platform grants in Phase 10's first implementation. A platform_security_state
singleton coordinates privilege/status changes. Such changes take its exclusive
lock. Other protected control-plane writes take its shared lock before rechecking
actor/session/rights, then lock target tenants. There is no lock upgrade mid-flow.
Session/account operations must follow the same documented ordering and never
rely only on earlier middleware checks. DB failures fail closed.

General order: platform security-state lock → platform identity/session locks
(sorted IDs if several) → idempotency row → target tenant rows in stable order →
onboarding/invitation rows → global user row when necessary → membership/assignment.
Recipient acceptance has no platform principal; its order starts with tenant →
onboarding/invitation → verification → user. It never acquires a platform lock
later. Existing data-plane order tenant → user is preserved. Serialization/deadlock
failures roll back; retries must use the same idempotency key and reauthorize.

### 6.4 Initial platform identity and production assurance

Propose a dedicated opt-in `cmd/platform-admin` bootstrap command, with explicit
operator approval, selected email and no default account/password. Read a chosen
password from a protected descriptor/secret-manager handoff, never CLI arguments,
logs or a generated password response. Use the existing bcrypt policy primitives.

One transaction locks the singleton, requires no earlier bootstrap history or
initialized staff, creates the first active platform identity/owner grants and
operator-source audit, and commits. Concurrent bootstrap yields one winner.
Additional staff enrollment is initially an explicitly approved operator workflow;
no public platform registration or tenant-invitation reuse for staff is proposed.
Recovery after compromise is a separate reviewed break-glass procedure, not a
flag that silently restores authority.

Platform administration should require staff MFA/SSO and recent step-up assurance
for owner grants, reactivation and invitation reissue before public production
exposure. Assurance is derived from a verified authenticator/DB session, never a
login body or merely trusted JWT amr. The baseline has no MFA/SSO/rate limiter;
private non-production rollout does not make these production controls implemented.

## 7. Proposed transactional tenant provisioning

### 7.1 Transaction sequence

```mermaid
sequenceDiagram
    participant O as Authorized platform actor
    participant S as Provisioning service
    participant DB as PostgreSQL transaction
    participant D as Post-commit delivery adapter
    O->>S: Create tenant and initial recipient, Idempotency-Key
    S->>S: Normalize and validate, authorize platform_tenant:create
    S->>DB: Lock security state and recheck actor/session/permission
    S->>DB: Claim idempotency key and compare request fingerprint
    S->>DB: Insert suspended tenant and pending onboarding
    S->>DB: Seed versioned administrator role and tenant permissions
    S->>DB: Insert invitation hash and delivery metadata
    S->>DB: Insert required platform and correlated tenant audits
    S->>DB: Complete metadata-only idempotent response
    DB-->>S: COMMIT successful
    S->>D: Deliver raw invitation through approved recipient channel
    S-->>O: 201 tenant/invitation IDs, no password or bearer invitation
    Note over S,D: No delivery on rollback or reported commit failure
```

The new tenant is status=suspended with onboarding=pending_admin, using existing
status values and no changes to old tenant defaults. No user, live membership or
user-role assignment is created from an email alone. The prepared administrator
role is not assigned to a platform identity. A unique code is ultimately enforced
by the existing database constraint, not a check-then-insert race.

The new invitation is bound to tenant, fixed recipient and prepared role/template.
All business writes, audits, idempotency result and existing 003 revision-trigger
increments commit or roll back together. A reported commit error returns no secret
or success credential; a connection loss may leave outcome uncertain. Retry by
idempotency key resolves a committed metadata result without repeating provisioning.
Do not send a message merely because inserts ran before COMMIT.

### 7.2 Idempotency and duplicate concurrency

Require an Idempotency-Key for provisioning and reissue, bounded to 128 printable
ASCII characters; recommend a client-generated UUID. Scope uniqueness by platform
principal, operation and key digest. Hash the HTTP method, canonical route/target
identifiers and canonical **normalized** command with its template/policy version;
a reused key on another target must conflict, not replay an unrelated result.
PostgreSQL email normalization must match the users
LOWER(email) semantics rather than introduce another case-folding rule.

Reserve the key inside the same transaction. Concurrent identical requests wait
on uniqueness/row locks and then read the committed result in a new statement;
matching payload returns the original 201 metadata and Idempotency-Replayed=true.
Different payload returns 409. A bounded lock wait may return 409 request_in_progress
with Retry-After; no second tenant is created. Reauthorize before serving a replay.
If the owner transaction rolls back, its reservation rolls back too. Different
keys racing the same tenant code produce one tenant and a sanitized 409 loser.
PostgreSQL Read Committed and uniqueness interactions require these explicit
statement/lock boundaries ([PostgreSQL 16 isolation documentation](https://www.postgresql.org/docs/16/transaction-iso.html)).

Store sanitized response metadata, not invitation secrets, passwords, JWTs or
request bodies. Suggested replay retention is at least 24h, pending policy approval.
Once purged, code uniqueness still prevents accidental re-creation of that tenant.
A replay refers to the original invitation ID even if it was later revoked;
GET current onboarding/invitation metadata supplies present state. A replay must
not dispatch another link or generate a replacement secret: only the winning
newly committed creation owns a post-commit delivery effect. Test that concurrent
identical requests do not send an unpersisted or duplicate invitation.

### 7.3 Post-commit delivery without an email dependency

| Option | Suitability and limitation |
| --- | --- |
| In-memory fake sink | Unit/integration tests only; cannot prove delivery or real mailbox ownership |
| Explicit trusted delivery CLI/private handoff | Recommended development option: fresh link written after commit to an approved 0600 recipient-handoff file, never terminal/log/ordinary platform API; operator must use an authenticated out-of-band recipient channel and delete the transport artifact |
| Synchronous recipient adapter after commit | Automated when an approved provider/channel exists; failure cannot roll back an already-created tenant; report resource creation plus delivery state separately |
| Encrypted outbox | Future option for reliable retry, but recoverable encrypted bearer material changes the hash-only storage threat model and needs key management/approval; not silently added |

Recommended first design stores **only invitation hashes** and delivery-attempt
metadata in PostgreSQL. Raw secrets exist briefly for post-commit handoff. The
HTTP provisioning response contains IDs and committed state (for example pending
or manual_required), not the bearer link. A delivery failure leaves the resource
created; expose status, not a misleading “nothing created” failure.

There is an unavoidable hash-only crash window: after commit, before delivery,
the only raw token may be lost. It cannot be reconstructed from the hash.
Explicit reissue creates a new invitation generation and revokes the prior one in
one transaction, then delivers after commit. Never claim exactly-once delivery or
silently regenerate a secret on an idempotency replay. A delivery-status record
means adapter acceptance, not that a person received or accepted the invitation.

A manual link is a sensitive transport artifact, not a plaintext administrator
password; no administrator password is generated anywhere. Production automation
and new-user mailbox assurance require an approved delivery/verification channel.

## 8. Invitation lifecycle and identity proof

### 8.1 Capability and state

Suggested token: `ti1_` plus 32 cryptographically random bytes in canonical
unpadded base64url. Store only a domain-separated SHA-256 digest and immutable
recipient/tenant/purpose/role binding. Use the existing random/hash concepts via a
narrow shared helper, not an existing tenant refresh credential. Suggested lifetime
24h, subject to approval. Generic errors must not disclose whether an address is
a global user. OWASP's single-use, expiry, secure-delivery and non-enumerating token
principles are useful here, though this is an invitation, not password recovery
([OWASP guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)).

State transitions: pending → accepted or revoked. Expired is evaluated against
database time; it is not a promise that a scheduler changed a row. Reissue revokes
the old row and creates a new ID/generation; accepted rows never return to pending.
A pending-expired row is explicitly revoked before replacement. Do not attempt a
partial uniqueness predicate depending on the current time.

GET/preview/inspection never accepts or consumes a token. POST acceptance requires
explicit consent, the valid invitation and identity proof. Secrets belong in JSON
bodies/private recipient handoff, not URL paths, query strings, analytics or logs.
A future browser link can use a fragment and a trusted configured origin, no open
redirect/Host-header-derived URL; the recipient client POSTs the token explicitly.
Use no-store/no-referrer where applicable. No frontend is implemented in this phase.

### 8.2 Existing identity: prove credentials, never attach by matching email

The existing-user acceptance route takes the invitation token and the existing
password, plus the independently bound verification proof required by the approved
recipient-assurance policy. The email/tenant/role come from the locked invitation,
not body selectors.
A narrow identity-proof component verifies that non-deleted global user's bcrypt
hash, without requiring an active membership in another tenant. Do not reuse
FindCredentials unchanged, and do not add a public global user-search/login API.
Unknown/bad credential cases share a generic response and dummy bcrypt work.

Perform expensive comparison outside locks, then lock the user in the acceptance
transaction and require its email/hash/state still match the verified snapshot;
a changed credential requires reauthentication. Do not overwrite password, name,
email, other memberships, refresh sessions or role grants of that existing user.
If an existing membership is removed/suspended or has unexpected historical grants,
return conflict and require a separate reviewed recovery flow rather than revival.

The invitation establishes an offer, and account proof establishes control of the
accepting account. **Account-password proof is not proof of mailbox ownership.**
Baseline emails are mutable and have no verification marker. In production an
independent proof must bind the invitation, recipient and authenticated users.id;
a pre-registered/unverified account matching an email must not be treated as
verified merely because its password matches. A platform administrator knowing
the address/ID, or a link thief owning an unverified matching-email account, must
not acquire the intended recipient's authority. Controlled development can use
an explicit trusted handoff/verifier, but that trust model requires approval and
cannot be described as automatic email verification.

### 8.3 New identity: independent recipient verification is a release gate

An invitation alone proves possession of a link, not arbitrary mailbox ownership,
especially if an operator could see the handoff. The baseline has no email-verified
field or email-verification service. This gap must not be papered over by setting
a password on an existing user or labelling a submitted email “verified.”

Propose a separately hashed, expiring, invitation/email/purpose-bound verification
proof. Only a trusted recipient-verification channel may issue it; it is never
returned to the provisioning actor by the platform API. An acceptance request can
then supply invitation token, verification token, chosen password and name. Create
a new user only if no global email row exists, including deleted users. A uniqueness
race returns a generic registration conflict; never fall back to updating that
existing row or silently attaching it. Redeem the proof and invitation atomically.

**Recommended staged release:** controlled existing-user invitations first.
Production recipient assurance for both paths, and new-user acceptance itself,
stay fail-closed/unavailable until the independent verification channel and its
assurance policy are approved. In-memory verification is tests-only. A manual
operator assertion is an explicitly different trust model, not automated mailbox
proof; if selected it requires an auditable independent verifier, not self-approval
by the provisioning actor. This allows design/development without installing an
email service now while honestly leaving production new-user onboarding gated.

### 8.4 Acceptance transaction and races

Validate capability/credentials or hash a chosen password before holding locks.
Then lock tenant → onboarding → invitation → verification (if any) → user. Recheck
expiry/revocation/consumption, recipient proof, user state, onboarding pending and
not administratively blocked, and the role's approved permission-template hash.

Create/confirm the verified identity, add a fresh active membership, assign only
the prepared tenant administrator role, mark invitation/proof consumed, mark
onboarding active and activate the tenant with monotonic updated_at. Insert tenant
and platform audit events and commit. Return 204 and require ordinary tenant login;
acceptance does not exchange an invitation for either context's JWT.

Conditional updates/row locks yield one acceptance winner; another use returns a
generic invalid/consumed invitation response. Any audit/constraint/commit failure
returns no successful acceptance and rolls back membership, grants and consumption.
A lost committed response is resolved through normal login/status, not password
replacement on retry. Revocation/suspension racing acceptance uses the tenant lock;
only the transaction ordered first may proceed. No emails are sent before commit.

## 9. Tenant lifecycle, cache compatibility and reactivation risk

Platform metadata/update/suspend/reactivate uses a platform-authorized target
repository, not tenant.Scoped with fabricated membership. It compares exact
expected_updated_at, locks the tenant, applies the existing monotonic update and
refresh-revocation semantics, and inserts required platform audit in that transaction.
The existing 003 status trigger advances authorization_revision, so tenant LRU
entries invalidate through the unchanged authoritative DB probe. Reactivation
never restores revoked refresh sessions or removed memberships/grants.

For pending onboarding, suspension also marks an administrative block and revokes
pending invitations atomically. Recipient acceptance cannot activate a blocked
tenant. A platform reactivate command cannot activate pending_admin without
successful onboarding; return 409 onboarding_incomplete. Legacy tenants without
an onboarding row are not implicitly enrolled in invitations.

**Important baseline gap:** an old, unexpired tenant access JWT can become usable
again when a suspended tenant is reactivated, because current tokens contain no
session/tenant authentication epoch. Refresh revocation alone does not prevent it.
Do not ship immediate platform reactivation while claiming old access credentials
stay revoked.

Recommended proposed fix for approval: an additive tenants.authentication_epoch
BIGINT default 0, advanced transactionally on suspension, plus a signed tenant
auth_epoch claim checked against the authoritative DB on every protected request
and inside transaction rechecks. Existing authorization_revision is not a substitute:
changing a permission must not unnecessarily invalidate all JWTs. Preserve the
existing Identity projection/HTTP DTOs and carry trusted token metadata in a typed
TenantPrincipal, never a request-selected epoch.

Compatibility rollout: existing tenants begin at epoch 0; a missing legacy claim
may map to 0 **only while that tenant's DB epoch remains 0**. Newly issued tokens
carry the current epoch. After suspension, old/missing epochs cannot be accepted,
even after reactivation. Read/capture epoch coherently with login/refresh validity,
and revalidate it before issuance commits. Test all protected routes including
identity-only permission lookup. This is a security-sensitive tenant-auth change
requiring explicit approval; it is not performed here.

Alternative: quarantine reactivation for the maximum possible remaining baseline
access lifetime (currently issuance is capped at 1h) plus approved skew, without
changing tenant JWTs. This reduces immediate recovery utility and depends on all
issuers respecting that bound. Recommend the epoch design; keep the reactivation
route disabled until an approved solution and compatibility tests are complete.

## 10. Proposed database model — additive only, no DDL

All names below are proposals. Existing migrations remain byte-for-byte unchanged.
Suggested types are UUID identifiers, timestamptz times and nonnegative bigint
versions. All historical/security references default to restrictive deletion;
soft-disable identities and preserve audit history rather than CASCADE it away.

| Proposed table/change | Keys, constraints, relationships and important indexes |
| --- | --- |
| platform_admins | UUID PK; unique LOWER(email); bcrypt password_hash; active/suspended status; disabled/deleted timestamp; auth_epoch and monotonic version. No FK to users or tenant_users |
| platform_security_state | Singleton PK constrained to 1; nonnegative revision/version; lock row for platform authorization changes. Not the tenant cache revision |
| platform_roles | UUID PK; unique name; description; monotonic version; no tenant_id |
| platform_permissions | UUID PK; unique (resource,action), restricted separate catalog |
| platform_admin_roles | PK (admin_id,role_id), FKs to platform tables; reverse role index for administrative queries |
| platform_role_permissions | PK (role_id,permission_id), platform-only FKs; reverse permission index as query plans require |
| platform_sessions | UUID PK/family sid; FK admin_id; auth_epoch at authentication, trusted assurance/auth_time, absolute expiry and revoked_at; index (admin_id,created_at DESC), partial active-session index |
| platform_refresh_tokens | UUID PK; FK session_id; globally unique fixed-length token_hash; consumed_at/revoked_at/expiry; optional self-FK previous_token_id with unique child; one unconsumed/unrevoked token per session via partial unique index; index session_id/created_at. Expiry is checked at DB time, not a moving index predicate |
| platform_audit_logs | Bigserial PK; actor_kind and nullable actor_platform_admin_id FK / actor_user_id FK, with mutually exclusive kind/actor checks; nullable target_tenant_id FK; action, target type/ID, safe metadata, correlation UUID, timestamp. Index (created_at DESC,id DESC), (target_tenant_id,created_at DESC,id DESC) and actor/time when justified |
| platform_idempotency_records | UUID PK; FK platform principal; UNIQUE(principal_id,operation,key_digest); request fingerprint, sanitized response/status, resource ID, created/expiry timestamps; expiry index. No token/link/password payload |
| tenant_onboarding | tenant_id PK/FK; prepared_admin_role_id with composite FK (tenant_id,role_id) to roles; immutable recipient, template version/fingerprint; pending_admin/active/cancelled state, administrative block, version/timestamps. New invited tenants only; existing tenants need no record/backfill |
| tenant_invitations | UUID PK; FK to tenant_onboarding.tenant_id; composite tenant/role FK; immutable normalized recipient and purpose=initial_admin; unique token_hash; generation; expiry, mutually exclusive revoked/accepted timestamps, accepted_by_user_id FK required exactly when accepted, and creator platform actor FK/operator source. UNIQUE(tenant_id,purpose,generation); at most one unaccepted/unrevoked initial invitation per tenant via partial unique index; tenant/time list index; expiry index |
| identity_verifications | UUID PK; FK invitation; recipient/purpose binding and subject_user_id FK when an existing identity is proven (null before new-user creation); unique token_hash, verified/expiry/redeemed/revoked times and verifier kind/reference. Composite invitation/email FK requires matching unique invitation key. Proof cannot be transferred between invitations or recipients; no arbitrary operator-supplied “verified=true” field |
| invitation_delivery_attempts | UUID PK; FK invitation; UNIQUE(invitation_id,attempt_number); adapter/channel, pending/delivered/failed/unknown/manual state, safe error code and timestamps. Metadata only, no recoverable bearer secret. Pending-attempt index if a future dispatcher requires it |
| tenants.authentication_epoch (recommended later step) | Additive nonnegative bigint default 0, separate from authorization_revision; status-transition trigger/protocol increments on suspension. Requires approved issuer/validator/policy rollout before reactivation |

The preliminary model adds fourteen tables (nine existing → twenty-three total)
if every proposed component is adopted; this is not a statement about the current
schema. Staff MFA/SSO tables and reliable encrypted delivery payload storage are
not specified or approved by this proposal. Index selection beyond correctness
constraints needs actual query plans; no scale guarantees are asserted.

### Proposed ER relationships

Existing tables and new tables are labelled in the diagram; the constraint table
above is authoritative about composite keys and optional actors.

```mermaid
erDiagram
    TENANTS ||--o{ TENANT_USERS : existing
    USERS ||--o{ TENANT_USERS : existing
    TENANTS ||--o{ ROLES : existing
    ROLES ||--o{ ROLE_PERMISSIONS : tenant_role_FK
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : existing
    TENANT_USERS ||--o{ USER_ROLES : tenant_user_FK
    ROLES ||--o{ USER_ROLES : tenant_role_FK
    TENANT_USERS ||--o{ REFRESH_TOKENS : existing
    TENANTS o|--o{ AUDIT_LOGS : nullable_existing
    USERS o|--o{ AUDIT_LOGS : nullable_actor
    PLATFORM_ADMINS ||--o{ PLATFORM_ADMIN_ROLES : proposed
    PLATFORM_ROLES ||--o{ PLATFORM_ADMIN_ROLES : proposed
    PLATFORM_ROLES ||--o{ PLATFORM_ROLE_PERMISSIONS : proposed
    PLATFORM_PERMISSIONS ||--o{ PLATFORM_ROLE_PERMISSIONS : proposed
    PLATFORM_ADMINS ||--o{ PLATFORM_SESSIONS : proposed
    PLATFORM_SESSIONS ||--o{ PLATFORM_REFRESH_TOKENS : proposed
    PLATFORM_REFRESH_TOKENS o|--o| PLATFORM_REFRESH_TOKENS : previous_token
    PLATFORM_ADMINS o|--o{ PLATFORM_AUDIT_LOGS : platform_actor
    USERS o|--o{ PLATFORM_AUDIT_LOGS : verified_recipient_actor
    TENANTS o|--o{ PLATFORM_AUDIT_LOGS : target_only
    PLATFORM_ADMINS ||--o{ PLATFORM_IDEMPOTENCY_RECORDS : proposed
    TENANTS ||--o| TENANT_ONBOARDING : proposed_new_tenants
    ROLES ||--o| TENANT_ONBOARDING : prepared_role_composite_FK
    TENANT_ONBOARDING ||--o{ TENANT_INVITATIONS : proposed
    ROLES ||--o{ TENANT_INVITATIONS : tenant_role_FK
    USERS o|--o{ TENANT_INVITATIONS : accepted_by
    PLATFORM_ADMINS o|--o{ TENANT_INVITATIONS : creator
    TENANT_INVITATIONS ||--o{ IDENTITY_VERIFICATIONS : bound_proof
    USERS o|--o{ IDENTITY_VERIFICATIONS : proven_subject
    TENANT_INVITATIONS ||--o{ INVITATION_DELIVERY_ATTEMPTS : metadata_only
    PLATFORM_SECURITY_STATE {
        SMALLINT singleton_id PK
        BIGINT revision
    }
```

### Audit identity and transaction boundaries

Do not insert a platform UUID into audit_logs.actor_id or misrepresent it as the
selected tenant administrator. Platform mutations record the real platform actor
in platform_audit_logs. If an existing tenant audit event is also needed, record
its actor as NULL with explicit source=platform_provisioning and a correlation /
platform-event reference. Verified recipient acceptance can legitimately record
that users.id as actor in tenant audits and as actor_user_id in the platform event.
No guessed actor or email/profile/token body enters metadata.

Required event writes share the business transaction. Failures roll back; failure
security events have separate bounded best-effort or required policies specified
per operation. Platform login success uses its new session transaction. Delivery
outcome auditing happens after the provisioning commit in its own transaction;
it cannot retroactively undo a created tenant. An append-only DB role and restricted
platform audit reader improve protection, but a DB owner can still tamper; external
tamper evidence and retention/backup policy remain production work.

## 11. Proposed REST contracts — none registered today

Use `/api/platform/v1` for the control plane and `/api/v1/onboarding` for recipient
capabilities. Existing `/api/v1/*` contracts remain intact. Platform target tenant
UUIDs are not trusted tenant identity; middleware authorizes the platform action
before validating/loading that target. No request accepts actor IDs or authority
flags. All bodies are strict JSON, initially the existing 16 KiB limit.

### Route and permission matrix

| Proposed method/path | Authentication and permission | Request / success |
| --- | --- | --- |
| POST /api/platform/v1/auth/login | Platform credentials; uniform 401; MFA challenge when configured | email,password; 200 platform token pair only after required assurance/session/audit commit |
| POST /api/platform/v1/auth/refresh | Platform refresh credential, not tenant refresh/JWT | refresh_token; 200 rotated platform pair |
| POST /api/platform/v1/auth/logout | Platform refresh credential | refresh_token; 204, revoke family/access sid |
| GET /api/platform/v1/me | Platform live session | Minimal own identity/assurance; 200, no tenant membership projection |
| GET /api/platform/v1/tenants | platform_tenant:read | page,page_size,status,q; 200 metadata page |
| POST /api/platform/v1/tenants | platform_tenant:create, current required assurance, Idempotency-Key | name,code,initial_admin_email; 201 tenant/onboarding/invitation IDs and committed delivery state, Location header; no password/link |
| GET /api/platform/v1/tenants/{tenant_id} | platform_tenant:read | 200 tenant metadata, no users or business records |
| PATCH /api/platform/v1/tenants/{tenant_id} | platform_tenant:update | name,expected_updated_at; 200 metadata; code immutable |
| POST /api/platform/v1/tenants/{tenant_id}/suspend | platform_tenant:suspend, step-up policy | reason_code,expected_updated_at; 200 metadata, revoke tenant refresh and pending invitations, advance revisions/approved epoch |
| POST /api/platform/v1/tenants/{tenant_id}/reactivate | platform_tenant:reactivate, step-up, approved epoch safety | reason_code,expected_updated_at; 200; 409 if onboarding incomplete; keep unregistered until safety rollout approved |
| GET /api/platform/v1/tenants/{tenant_id}/invitations | platform_invitation:read | page,page_size,state; 200 metadata page, never token hashes or raw links |
| POST /api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}/reissue | platform_invitation:reissue, step-up, Idempotency-Key | expected_version; 201 new invitation generation metadata; same immutable recipient, pending-only |
| POST /api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}/revoke | platform_invitation:revoke | expected_version; 204, versioned and audited |
| GET /api/platform/v1/admins | platform_admin:read | page,page_size,status; 200 staff metadata page, no hashes/session tokens |
| POST /api/platform/v1/admins/{admin_id}/suspend or /reactivate | Corresponding platform_admin permission, step-up | expected_version,reason_code; 200 metadata; suspend revokes sessions/epoch, last-owner invariant enforced |
| POST/GET /api/platform/v1/roles | platform_role:create/read | create name/description → 201; list page/page_size → 200 |
| GET/PATCH/DELETE /api/platform/v1/roles/{role_id} | platform_role:read/update/delete | GET 200; PATCH name,description,expected_version → 200; DELETE expected_version → 204; no tenant roles |
| GET /api/platform/v1/permissions | Platform session + platform_role:read | 200 fixed supported platform catalog; unrelated to tenant permissions |
| GET/POST/DELETE /api/platform/v1/roles/{role_id}/permissions | platform_role:read or platform_role_permission:assign/remove | GET 200; mutation resource/action,expected_version → 204; containment rechecked in transaction |
| GET /api/platform/v1/admins/{admin_id}/roles | platform_admin:read | 200 platform roles |
| PUT/DELETE /api/platform/v1/admins/{admin_id}/roles/{role_id} | platform_admin_role:assign/remove, step-up | expected_admin_version and expected_role_version; 204, containment/last-owner checks |
| GET /api/platform/v1/audit-logs | platform_audit:read | page,page_size,action,actor_id,target_tenant_id,from,to; 200 platform-only event page |
| POST /api/v1/onboarding/invitations/inspect | Valid invitation capability, rate limits; not either JWT context | invitation_token; 200 minimal tenant name/code, purpose/expiry; no global-account existence signal; does not consume |
| POST /api/v1/onboarding/invitations/verification | Invitation capability + approved independent verification adapter | invitation_token; generic 202; never returns verification secret to requester; unavailable if no approved channel |
| POST /api/v1/onboarding/invitations/accept-existing | Invitation capability + existing account password and approved recipient verification proof | invitation_token,password,verification_token; 204, explicit consent, no JWT issued |
| POST /api/v1/onboarding/invitations/accept-new | Invitation capability + independent verification proof | invitation_token,verification_token,full_name,password; 204; disabled/fail-closed until verification decision approved |

Proposed mutation version fields are validated nonnegative integers or
server-issued opaque versions as specified by DTOs, not client timestamps rounded
by a UI. Tenant metadata retains the existing exact timestamptz expected_updated_at
contract. Role/admin version comparison must cover all authority-relevant changes
and increment atomically, unlike the existing tenant role profile digest. An admin
role mutation must validate current target versions under locks, not just a
version in the caller's JWT. Invitation reissue/revoke compare its own generation/
version, and historical accepted/revoked entries are immutable.

Initial staff creation remains a separately approved CLI capability; these APIs
do not expose unauthenticated staff creation or reuse tenant invitation acceptance.
Platform audit retrieval never becomes a generic SELECT of audit_logs for every
tenant. Token-requiring public recipient endpoints are capability-authenticated,
not a general public registration service.

### DTO and error rules

- PlatformTenantResponse: id,name,code,status,created_at,updated_at,onboarding_state;
  omit password/user lists and tenant business metrics. List envelope reuses
  items/page/page_size/total; default 20, maximum 100, bounded page index.
- PlatformTokenPair: access_token,refresh_token,token_type,expires_in; no tenant_id
  selector. Access context is proven by validated claims/session, not response flags.
- InvitationResponse: id,tenant_id,purpose,masked/fixed recipient as authorized,
  status,generation,expires_at,version,delivery_state. Never return token/hash on
  platform list/create/replay endpoints. No account_exists or existing-user ID hint.
- Reject unknown query/body keys, invalid UUIDs, unsupported status/permission,
  unbounded time ranges and invalid date/version formats. Use consistent JSON
  error envelopes and safe correlation IDs, no raw driver/provider diagnostics.
- 400: invalid request after authentication/authorization; 401: invalid/missing JWT,
  wrong token context, invalid credentials/session or generic invalid invitation;
  403: current principal forbidden/inactive as defined above; 404: absent authorized
  target or invitation outside the authorized target tenant; 409: duplicate code,
  idempotency mismatch/in-progress, stale version, historical-membership conflict,
  completed onboarding or last-owner protection; 429: enforced rate limit; 500:
  required persistence/unexpected DB error; 503: configured verification/delivery
  capability unavailable before performing a requested non-created operation.
- An already-created tenant with failed post-commit delivery remains a successful
  201 resource result with delivery metadata; do not mislabel it a rolled-back 503.
  Expired/revoked/consumed invitation responses are intentionally generic 401,
  not an account-enumerating state catalogue. No new response overrides existing
  baseline status behavior.

## 12. Threat model and proposed tests

All tests here are acceptance requirements, not tests written or run in Phase 10.1.

| Threat | Proposed mitigation | Required behavioral test |
| --- | --- | --- |
| Tenant/platform JWT substitution | Separate keys/issuers, platform aud/type/sid, typed contexts, no mixed validator | Each token at other plane returns 401; test injected tenant_id, wrong aud/type/algorithm and identical UUIDs across tables |
| Platform takeover through tenant user management | Separate identity/password/session tables; no platform flag on users | Tenant-authorized user Update/Delete cannot alter a platform record, even with matching email/UUID |
| Platform privilege escalation | Separate catalog, containment checks, DB recheck, last-owner lock | Delegated actor cannot grant missing rights, assign owner role, suspend last owner or bypass via stale middleware success |
| Cross-tenant business-data leakage | Platform metadata-only adapters; data-plane scope unchanged | Platform JWT fails every existing protected tenant route; authorized tenant cross-target 404 tests remain unchanged |
| Unauthorized tenant creation | Feature-gated platform JWT permission + write recheck; no public POST registration | Missing tenant:create denied before transaction; tenant-role name/claims/body flags cannot create tenant |
| Duplicate provisioning | Idempotency unique key plus tenant code unique constraint, single transaction | Concurrent same key yields one resource; different payload 409; different keys/same code one winner; rollback leaves no reservation or orphan role |
| Invitation theft/replay | High-entropy hashed token, expiry, fixed target/role, independent identity proof | Bad/expired/revoked/wrong-purpose token generic 401; link holder without existing password/new-user proof cannot claim identity |
| Concurrent acceptance | Tenant/invitation locks and conditional consumption | Two valid requests yield one membership/assignment/success event; loser cannot reset password or consume another proof |
| Unauthorized existing-user assignment | Invitation plus credential proof; no matching-email attachment or password update fallback | Existing email submitted to accept-new never changes that user's hash/profile; a pre-registered matching-email account plus stolen invitation lacks recipient proof and is denied; suspended/deleted/history conflicts fail closed |
| Suspension racing invitation acceptance | Same tenant lock, administrative block and invitation revocation | Suspend wins → acceptance denied; accept wins → later suspend blocks login/access and revokes sessions |
| Reactivation resurrects old JWT | Approved tenant authentication epoch (or explicit quarantine alternative) | Pre-suspension JWT rejected after reactivation; new login works; legacy epoch-0 tokens remain valid only at DB epoch 0 |
| Stale authorization caches / independent instances | Tenant 003 protocol preserved; platform rights initially uncached | Same tenant JWT grant/revoke reflected across two caches; platform revoke checked on next request; DB failure never cached-allow |
| Audit tampering / untraceable actor | Required append events, typed actors, minimal metadata and role restrictions | Audit insertion/commit rejection rolls back tenant/role/invite/idempotency/revision; no platform ID in users FK; reader excludes tenant business audit |
| Transaction/commit or delivery failure | One transaction owner, no premature token response/delivery; metadata-only replay | Failure at each write leaves no partial state; sink sees committed rows only; zero delivery calls after rollback; lost handoff requires explicit reissue |
| Bootstrap compromise / repeat repair | Explicit private operator bootstrap, initialization-history guard, MFA/step-up and break-glass procedure | Concurrent bootstrap one winner; history prevents rebootstrap after grant removal; no default credentials or public bootstrap endpoint |
| Brute force, token logging, spoofed proxy/IP | No-store/redaction, explicit proxy config, rate limits and production assurance gate | Submitted passwords/tokens absent from logs/errors/audits; forged forwarding headers do not bypass throttles; memory/DB errors fail closed |
| Refresh replay / silent revocation rollback | Separate family state, consumed-token detection and committed security outcome | Known replay commits family revocation/audit then returns 401; other families survive; random unknown token cannot revoke a session |

## 13. Proposed staged implementation and acceptance gates

Do not implement a stage until the relevant decisions below are approved. Migration
names are planning labels only; no SQL file is created in this task.

| Stage | Files/packages to create or modify (future only) | Migration dependency / acceptance and rollback |
| --- | --- | --- |
| 10.2 — architecture decisions and transaction refactor | `internal/provisioning/{service,repository,models}.go`; small Tx-aware extractions in tenant/repository.go and rbac/bootstrap.go; cmd/provision-tenant/main.go; reuse/regression tests | No platform HTTP registered. Existing CLI behavior, all 30 baseline operations, audit/rollback and both bootstrap modes stay equivalent. Revert refactor before any new features if regressions occur |
| 10.3 — platform identity/security foundation | `internal/platformauth/*`, `platformaccess/*`, `platformaudit/*`, `cmd/platform-admin/*`; config, startup and schema guards | Proposed 004_platform_security: platform identity/RBAC/security-state/session/audit/idempotency tables. Test separate context/key/issuer, bootstrap races, suspension/rotation/replay and fail-closed DB. Feature off by default; no schema auto-apply |
| 10.4 — control-plane read surfaces and platform RBAC | `internal/platformadmin/*`, `platformtenant` metadata handlers/repository; separate registrar and Swagger schemes; platform tests | 004. No data-plane access. Test permission matrix, no owner escalation/lockout, pagination and audit redaction. Roll back by disabling platform routes, retain audit tables |
| 10.5 — atomic invitation-based provisioning | `internal/invitation/*`, `invitationdelivery/*`, provisioning commands/Tx primitives and platform create DTOs; new integration suite | Proposed 005_tenant_onboarding: onboarding/invitations/verification/delivery metadata with constraints. Test duplicate codes/keys, template invariants, every failure rollback, no membership before consent and post-commit delivery. Default delivery development/manual only until approved |
| 10.6 — recipient acceptance | New onboarding registrar/DTOs, narrow global-identity proof adapter, acceptance transactions/tests | 005. Controlled existing-user path first; production recipient assurance and new-user path stay disabled until independent verification channel approved. Test stolen invitations, global uniqueness races, historical memberships, role-template drift, concurrent acceptance and no password overwrite |
| 10.7 — safe suspend/reactivate rollout | platform lifecycle repo/service; explicit tenant principal/claim issuance and authoritative policy/transaction checks; focused compatibility tests | Proposed 006_tenant_authentication_epoch if approved. Keep reactivate unregistered until epoch rollout passes. Existing claims/HTTP compatibility, suspended tokens and same-JWT after reactivation tested on multiple instances |
| 10.8 — full integration/docs/CI verification | Swagger annotations/generated docs after implementation, README/ERD/design updates, new isolated integration gate entries and HTTP tests | Run build/vet/unit/race and all old/new required isolated suites, detect skips. Baseline route subset unchanged; new route inventories exact, separate security schemes and no database test writes outside owned schemas |

### Compatibility and rollback rules

- Preserve v1.0.0 and migrations 001–003. Apply only reviewed additive migrations
  with separate approval. Feature-disabled startup must continue working against
  baseline schema/settings; enabling platform functionality requires its own guards.
- Extend optional configuration only in later implementation: PLATFORM_ENABLED=false,
  distinct PLATFORM_JWT_SECRET/ISSUER/AUDIENCE/TTLs, onboarding/delivery flags and
  approved origins. Do not require platform secrets to run baseline tenant mode.
- Do not backfill staff from users, auto-grant platform roles to tenant admins,
  rewrite historic audits, renormalize old emails or create default credentials.
- Old tenant endpoints, DTOs, status codes, twenty-permission catalog, refresh
  format and cache invalidation behavior remain regression requirements. New
  Swagger totals grow intentionally; preserve an explicit baseline route subset
  rather than making an obsolete whole-project count of 30 pass artificially.
- Platform writes use 003 triggers through normal table changes; never manually
  reset authorization_revision or disable its protocol. Restores require API/cache
  restart and a documented epoch/key procedure.
- Before a new stage writes data, disable its flags/routes to roll back safely.
  After data exists, retain additive tables, constraints and audit records; do not
  run a destructive down migration to restore an old binary. Revoke sessions and
  pending invitations through approved audited tools if a feature is withdrawn.
- The proposed tenant epoch is a **rollback boundary**: after nonzero epochs have
  protected a suspension/reactivation, v1.0.0 ignores that field. Blindly restoring
  the old validator could re-enable old credentials. Prefer roll-forward; an
  emergency downgrade needs traffic restriction and an explicitly approved
  credential/key revocation plan, not just a Git checkout.
- Do not claim single-use delivery, exactly-once client receipt, universal
  deadlock-freedom, MFA, capacity or production readiness until their own evidence
  exists. No new container, database query or test execution is needed for this
  document-only stage.

## 14. Decisions requiring approval and remaining risks

| Decision | Recommended direction | Why it must be explicit |
| --- | --- | --- |
| D1 — identity architecture | Separate platform identities/authentication (C) | Preliminary preference is not approval; shared credentials would require pervasive tenant mutation protections |
| D2 — control-plane authority | Metadata/lifecycle and fresh-tenant initial invitations only; no tenant business access or impersonation | Platform creation/invitation authority must not become an administrator reset route for existing customer data |
| D3 — recipient/identity assurance | Controlled existing-user proof first; require independently bound subject/email assurance before production acceptance, and keep new registration disabled until approved | Baseline emails are unverified/mutable; a password, hash or manually shared invitation does not itself prove mailbox ownership; no verification infrastructure currently exists |
| D4 — tenant reactivation | Approve additive tenant authentication epoch and compatibility rollout; keep route disabled beforehand | Baseline access JWTs could revive after reactivation; quarantine is a slower alternative |
| D5 — invitation delivery/recovery | Hash-only persistence, post-commit delivery and explicit reissue; protected manual development handoff | Raw token cannot be recovered after crash; reliable encrypted outbox would expand secret storage and key-management scope |
| D6 — platform assurance / bootstrap recovery | Independent staff MFA/SSO/step-up and separately reviewed break-glass before public production exposure | Baseline has neither; do not present password-only control plane as production-complete or bootstrap as recovery |
| D7 — exact permission/template/version/TTL policy | Separate finite platform catalog, pinned tenant-admin template; access 5m, absolute staff session 8h, invitation 24h, idempotency at least 24h as starting proposals | Broad grants, key reuse, silent template expansion and unexpected session expiry require security/product review |
| D8 — rate limits, operational DB roles and audit retention | Production-enforced abuse limits, migration/runtime separation and restricted audit operations | Per-instance limits alone are not global protection across instances. Choose approved edge controls or reviewed PostgreSQL-backed limits; no Redis or other service is introduced |
| D9 — schema/package/stage scope | Review the proposed fourteen-table maximum and split additive migrations before any DDL | LLD names and constraints are preliminary; defer components without approved workflows rather than add speculative tables |

Recommended next action is approval/revision of these decisions, followed by a
small transaction-refactoring stage with regression evidence. **No platform API,
identity, migration, invitation or new permission is implemented by Phase 10.1.**

## 15. Analysis verification and evidence limits

Read-only checks included git branch/status/HEAD, `git tag --list v1.0.0`, tag
resolution, direct source/migration/test reads and generated Swagger JSON inventory.
`git diff --check` and relative documentation-link checks were run for this new
artifact. Only `docs/phase10-architecture-analysis.md` is intended to differ from
the initially clean baseline. No Go suite or PostgreSQL test is newly claimed as
passing, and no database/container operations were executed for this analysis.
