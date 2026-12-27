# Phase 11 — Tenant rate limiting and quotas

Base: `main` commit `ee9388099345dbb2952c04564632a4e7dfd5be39`.
Branch: `feature/phase-11-rate-limiting` (already existed at that commit).
Stabilization is authorized; see [validation evidence](phase11-stabilization.md).
The feature remains disabled by default. Development migrations, container changes
and Git publication are not part of this work.

## Design

“Quota” in this stage means sustained HTTP request rate plus burst capacity, not
billing, daily/monthly usage or a durable consumption ledger. A tenant shares one
bucket across all its users and protected tenant operations. One admitted request
costs one token, including requests that later return 400/404/409/500. JWT and RBAC
denials before admission consume no tenant tokens. A later state change may still
produce 401/403 after admission; already admitted requests are not refunded. Health/readiness, Swagger,
login/refresh/logout, platform control-plane and invitation capability routes are
excluded. Their existing authentication/abuse protections remain independent.

The existing tenant `httpapi.Require` boundary invokes an optional request gate
installed by API composition. The gate reads identity only from validated tenant
JWT context; no header, path, body or query tenant selector can override it. A fresh
PostgreSQL statement rechecks tenant/user/membership/epoch and reads the effective
quota. Missing quota rows use configured finite defaults; query errors never fall
back to defaults or cached state. There is no persistent-policy TTL cache.

`Backend.Take` separates enforcement from Gin and PostgreSQL. The first backend is
a mutex-protected map plus indexed expiry heap: bounded tenant count, O(log N)
admission updates and bounded cleanup batches. Real elapsed-time refill uses Go's
monotonic clock. An inactive bucket can be removed only after it has fully refilled;
eager LRU eviction must never reset outstanding token debt. Capacity pressure with
no safely evictable bucket fails closed with 503, not a fresh bucket or false 429.

Quota versions are monotonically increased in PostgreSQL. Concurrent stale policy
reads cannot roll an existing bucket back: retry the authoritative lookup once,
then fail closed. Policy changes refill at the prior rate and clamp existing credit
to the new capacity; changing a version never grants a fresh burst. Tenant identity
keys are canonical UUIDs, independent of user/epoch/configuration version.

Only actual token exhaustion returns 429 (`rate_limited`). `Retry-After` is the
ceiling in whole seconds of the current one-token deficit/refill rate, minimum one
second. It is a local advisory delay at decision time, not a reservation against
other concurrent requests. Identity errors retain 401/403 and target isolation
retains 404 after authorization/admission. Transient storage/capacity failures use
503 without inventing a recovery deadline.

## Persistence and administration

Additive migration 007 follows 001–006. It introduces `tenant_rate_limits`, keyed
by tenant FK, with enabled/rate/burst, immutable identity, monotonic version and
updated timestamp. No existing tenant is backfilled and no new dependency exists
when the feature is off. Policy deletion/version reset is disallowed; reset writes
current configured defaults as a new audited version. Database owners can still
bypass protections; least-privilege deployment remains necessary.

A trusted operator CLI provides get/set/reset, explicit write approval, operator
reference and optimistic expected version (zero means insert-only). The transaction
locks tenant first, changes quota and appends platform plus tenant audits atomically.
It does not impersonate a tenant user or grant platform/tenant authority. A network
error during commit can leave an uncertain outcome: inspect the current version
before retrying; no unconfirmed result is reported as a successful write. There is
no new HTTP quota administration or unauthenticated metrics endpoint. Existing
platform audit retrieval recognizes the quota-change action and preserves its
closed metadata allowlist.

## Defaults and limits

`TENANT_RATE_LIMIT_ENABLED=false`. On enablement: default 600 requests/minute,
burst 20; maximum 10,000 tracked buckets; idle TTL 15m; cleanup interval 1m; metrics
interval 1m. Missing tenant configuration is limited, not unlimited. A deliberate
operator-set `enabled=false` exempts that tenant only; it is never a client choice.
Requests/minute is an integer 1..6,000,000; burst 1..100,000. Full refill must take
at most 24h. Environment values are startup configuration, not a hot-reload API.

Metrics are atomic aggregate counters/gauges, exposed through an internal snapshot
interface and periodic structured logs: allowed, throttled, exemptions, errors,
capacity denials, evictions and tracked buckets. No per-tenant metric label maps
are created. Decision/error warnings are globally sampled to bound log volume;
route patterns and trusted tenant UUIDs are permitted, never tokens, credentials,
raw URLs, request bodies or driver errors.

## Limitations and approval gates

Independent API instances enforce independent counters. With N active instances,
effective aggregate rate/burst can approach N times the configured values. Process
restart or a long explicit exemption can restore a full bucket. This is not a
cluster-wide hard quota, billing ledger, distributed fairness mechanism or login
abuse limiter. Use consistent defaults across instances. A future shared backend
must provide atomic debit/refill, coherent policy versions, bounded state and
well-defined time/failure behavior; Redis is not introduced here.

Per-request PostgreSQL policy reads and one short shared engine mutex add cost;
no throughput or latency measurement is claimed. New policy reads use statement
snapshots: an already in-flight admission can finish under the previously read
policy. Version checks prevent known older snapshots from replacing an existing
newer bucket; they are not a global serialization barrier. Restart/eviction can
discard that local version knowledge. New reads after a committed update see the
authoritative policy. Operational enablement still requires approval. Existing Phase 10
production recipient-verification, MFA/recovery and epoch cutover gates remain.

## Implementation inventory

- `migrations/007_tenant_rate_limits.sql`: additive policy storage/retention guard.
- `internal/ratelimit/`: models/interfaces, live repository, service, bounded heap
  backend, aggregate metrics, post-RBAC middleware and owned background lifecycle.
- `internal/config/rate_limit.go`, `internal/database/rate_limit_schema.go` and
  `cmd/api/rate_limit.go`: feature config, opt-in read-only schema guard/composition.
- `internal/httpapi/http.go`: optional context gate after existing authorization.
- `cmd/tenant-quota/main.go`: explicit get/set/reset operator workflow.
- Main configuration/composition, `.env.example`, platform audit action filter,
  README and design links are extended. No new HTTP operation is registered.

Do not run the README examples against development without approval. Neither migration 007 nor the new command has been executed against development
`public`; quota mutations during validation are confined to disposable test fixtures. Persistent quota values are cluster-shared, but consumption
is per process. Enabled overrides and missing-row defaults must not be confused
with the global feature flag, which stays false. Focused tests and the mandatory integration runner now include this feature.
No CI workflow or Go module dependency is changed. Changes remain uncommitted.

Protected-handler annotations and regenerated Swagger describe conditional 429/503
responses; a contract checks all 25 protected operations. The application inventory
remains 30 default operations (48 with the approved private platform bundle).
Migration 007 is tested only in disposable schemas; it remains absent from the
development public schema. See the stabilization report for exact executed checks.
Hosted CI and Docker validation are not claimed for these uncommitted changes.
