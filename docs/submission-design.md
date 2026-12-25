# Multi-Tenant User Management — Submission Design

## System and architecture

This backend manages organizations, global user identities, tenant memberships,
roles and permissions through a Go 1.26 Gin API backed by PostgreSQL 16. Thirty
application operations cover authentication, tenant administration, user and
membership management, RBAC and operational probes. Tenant creation and initial
administrator grants require explicit operator CLI flags; public registration and
unauthenticated privilege assignment are absent. Swagger UI documents implemented
operations and is enabled by default only in development.

The entrypoint loads optional environment configuration, validates JWT settings,
opens a pgx connection pool, checks authorization schema readiness and wires
handlers, services and repositories. Handlers parse HTTP input and produce
consistent JSON errors. Services validate business inputs and bind required
permissions. Repositories execute parameterized, tenant-scoped SQL and coordinate
transactions. Shared access helpers enforce transaction authorization and audit
persistence. HTTP timeouts bound database work; SIGTERM initiates graceful shutdown.

## Storage and tenant isolation

A shared database and schema keep deployment and migrations simple while allowing
users to join several tenants. Nine normalized tables represent tenants, users,
memberships, roles, permission identifiers, role-permission links, user-role links,
refresh sessions and audit records. Primary keys, unique tenant codes,
case-insensitive global email uniqueness and tenant-local role-name uniqueness
protect identity invariants. Composite foreign keys bind assignments and refresh
sessions to memberships and roles to their owning tenants.

Tenant authority comes exclusively from validated JWT context. Client headers,
query parameters and JSON cannot choose the authorization tenant. Repository
lookups bind both tenant and target identifiers. Authorized lookups of foreign
resources return 404; missing or invalid JWTs return 401, while insufficient
permissions or inactive identities return 403. Explicit membership creation can
attach an existing global identity by UUID without disclosing its previous
profile. Application scoping and constraints provide isolation; PostgreSQL row-level
security is not configured, so direct database access remains trusted.

Users are soft-deleted, and membership removal retains historical rows with a
removal timestamp. Global profile/password edits and global deletion return 409
while another tenant retains a non-removed membership, including a suspended one.
This protects shared identities but requires a separate future cross-tenant
identity-management workflow. Removed memberships with historical grants cannot
be silently reattached. Suspended tenants have no HTTP reactivation path.

## Authentication and authorization

Login uses email, password and tenant code, with PostgreSQL LOWER matching the
email index. Bcrypt verifies passwords; unknown accounts perform a dummy bcrypt
comparison and receive the same credential failure response. Access JWTs use
HS256 with an environment-provided secret. Validation pins algorithm and issuer,
requires user/tenant UUIDs, issued-at, expiry and JWT ID, and rejects invalid
lifetimes. Tokens establish identity; roles and permissions are never trusted
from client claims.

Refresh credentials contain 256 random bits; only SHA-256 digests are stored.
Rotation locks the old session, checks current identity and expiry, revokes that
session and inserts a replacement in one transaction. Concurrent reuse has one
winner. Reuse of an expired, revoked or consumed token is rejected; token-family
compromise detection is absent. Logout revokes its submitted refresh credential
and does not invalidate an otherwise valid access JWT.

RBAC uses twenty supported resource:action permissions and tenant-specific roles.
Multiple roles contribute a permission union. Granting permissions or roles
requires the actor to hold the delegated rights. Password changes and membership
activation also check the target's dormant grants to prevent indirect escalation.
Every protected request revalidates active tenant, active non-removed membership
and non-deleted user against PostgreSQL.

## Cache and transactional consistency

Each policy instance has a mutex-protected LRU bounded to 1,024 entries. Keys
contain tenant, user and authoritative authorization revision; values are immutable
permission bitsets, including empty unions. Every check reads current identity
and revision from primary PostgreSQL. A miss fetches grants and revision together
in one statement snapshot. Seven database triggers advance revisions in the same
transaction as privilege-affecting changes, including bootstrap. Independent API
instances therefore observe committed revocations without TTLs, notifications or
Redis. Database failures never fall back to cached authorization.

Management transactions lock the tenant row and recheck permissions without the
cache. User locks coordinate shared-identity changes. Mutations and audit events
commit together, recording tenant, actor, action, target and database timestamp
without credentials or profile bodies. Successful login atomically persists its
refresh session and attributed audit; failure returns no credentials. Invalid
login audits are anonymous and best effort. Timestamp versions preserve
microseconds for tenant/user/membership updates; role profile versions are content
digests, not monotonic history counters.

## Scaling, trade-offs and next steps

Pooling, indexed tenant/membership/grant lookups and cached permission unions
reduce repeated work. Bounded offset pagination and filtering support practical
lists; substring search and large offsets still need measured query-plan review.
Per-tenant write serialization simplifies authorization ordering but limits write
concurrency. Revision triggers add write work and invalidate every cached user in
a tenant. Cold checks need additional queries. No throughput guarantee is claimed.

Docker builds static binaries for a non-root scratch image; Compose applies a
read-only filesystem, capability restrictions and loopback publication. Explicit
migrations preserve operator control. Unit, isolated PostgreSQL, HTTP contract and
race tests provide behavioral evidence, rather than proof of all schedules.
Production deployment still needs HTTPS ingress, rate limiting, secret and database
role separation, dependency/image scanning, backups and retention policies. Further
work includes last-admin recovery, key rotation, refresh-family handling, audit
tamper evidence and benchmarks. The submission demonstrates the assignment's core
backend; these operational controls remain prerequisites for production use.
