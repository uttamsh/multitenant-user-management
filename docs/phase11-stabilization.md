# Phase 11 stabilization

Branch: `feature/phase-11-rate-limiting`, based on `ee9388099345dbb2952c04564632a4e7dfd5be39`.
Rate limiting remains **disabled by default**. No commit, publication, deployment,
development migration or container lifecycle operation is included.

## Review and changes

- Reviewed the post-RBAC request gate, trusted JWT identity, live database policy
  reads, bounded token bucket/expiry heap, operator transaction/audits and defaults.
- Hardened opt-in schema readiness: verify named validated quota constraints,
  tenant primary key, enabled UPDATE/DELETE row trigger and its function binding.
  Migration 007 names its new CHECK constraints; migrations 001–006 are unchanged.
- Added deterministic burst/refill, concurrent admission, cross-user tenant sharing,
  tenant separation, stale/new policy races, policy-change debt preservation,
  exemptions, cancellation, debt-safe cleanup and capacity-exhaustion tests.
- Added source binding/scan/error tests; HTTP tests cover precise Retry-After
  rounding, 401/403/429/503, single charging, authorization ordering, untrusted tenant
  selectors, public-route exclusion and default-off behavior. Added config bounds,
  operator CLI rejection before database access and worker shutdown tests.
- Added `TestPostgresTenantRateLimit`: migration on a populated isolated schema,
  readiness failures, constraints, immutable versions, defaults/configure/reset,
  concurrent optimistic updates, tenant/user/membership/epoch validity, real user
  handler cross-tenant 404, live policy updates and database-error fail-closed 503.
  Both immediate audit rejection and deferred commit rejection roll back the policy,
  version and paired audits; attribution/correlation and operator approval are checked.
- Increased only the existing user integration suite deadline from 60s to 180s:
  race-instrumented bcrypt exhausted the shared deadline on this machine. Password
  cost and all assertions are unchanged; the targeted PostgreSQL race rerun passed.
- Registered this suite as mandatory (eleven total). Existing CI invokes the runner,
  so missing suites or skipped required children fail without CI configuration changes.
- Regenerated Swagger and checked conditional 429/503 guidance on all 25 protected
  operations. Default inventory remains 30 operations; private platform bundle 48.

## Validation

Executed locally on 2026-12-27 with `GOMAXPROCS=2 GOFLAGS=-p=1`:

| Check | Result |
| --- | --- |
| gofmt on changed Go files | PASS |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test ./... -count=1` with unit coverage; five DB URLs unset | PASS; DB suites intentionally skipped here only |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | PASS, 9 contracts |
| `sh scripts/generate-swagger.sh` and Swagger contracts | PASS |
| `python3 scripts/run-integration-tests.py` with integration coverage | PASS, 11/11 mandatory suites; no required-suite/child skips |
| `CGO_ENABLED=1 python3 scripts/run-integration-tests.py -race` | PASS, 11/11 mandatory suites; all unit tests also race-enabled |
| `git diff --check` | PASS |

The runner invokes `go test -json ./... -count=1`; coverage and `-race` are
forwarded Go arguments. Loopback URLs were loaded privately through an ignored
wrapper, never printed. The first full race attempt hit the old user-suite 60s
deadline; after increasing only that deadline, the targeted user race suite and
complete integration-enabled race gate passed. Earlier passing build/vet/unit/
normal integration gates were retained because production code and assertions
were unchanged after those gates. One earlier focused fixture needed the existing
removed-membership suspended status; no production rule was weakened.

Rate-limit statement coverage: unit-only **67.3% (175/260)**; integration-enabled
**86.2% (224/260)**. Profiles, logs, gate exits and preservation snapshots remain
ignored in `.tmp/phase11-stabilization/`; they are local evidence, not hosted CI.

Both final database runs verified identical before/after fingerprints for all
nine public development tables and zero remaining owned test schemas. Migration
007 remains absent from development public; existing epoch/session schema and
platform migration state are unchanged. Migrations 001–006 and `v1.0.0` are
unchanged. No container operations, API restart, commit, push or deployment occurred.
No unresolved local validation failure remains.

## Boundaries and limitations

Per-instance consumption can multiply rate/burst across replicas; process restart
can restore credit. Policy reads use statement snapshots, so already in-flight
admissions can finish under their previously read policy. Known stale fills retry
once; no local state is used after a database error. No distributed enforcement,
performance benchmark, live API restart, Docker validation or hosted CI result is
claimed. Network-ambiguous quota commits are classified conservatively but are not
fault-injected here; deterministic deferred commit rejection is tested. Capacity exhaustion uses 503 rather than evicting token debt. Quota means
request rate/burst, not billing or a durable daily/monthly usage ledger.

Migration 007 remains unapplied to development public. Operational enablement,
previous tenant epoch cutover and platform MFA/recovery/recipient-verification
requirements still need separate approval. See [design](phase11-rate-limiting.md).

## Changed files

- `internal/ratelimit/`: models, memory backend, metrics, runtime, repository,
  service, middleware; memory/service/middleware/repository unit tests and
  `repository_integration_test.go`.
- `migrations/007_tenant_rate_limits.sql` and
  `internal/database/rate_limit_schema.go`.
- `internal/config/config.go`, `rate_limit.go`, `rate_limit_test.go`;
  `.env.example` (default false).
- `cmd/api/main.go`, `cmd/api/rate_limit.go`;
  `cmd/tenant-quota/main.go`, `cmd/tenant-quota/main_test.go`.
- `internal/httpapi/http.go`, `internal/platform/audit/readapi/service.go`;
  tenant/user/RBAC handler annotations, `internal/server/docs_test.go`, and the
  test-only deadline in `internal/user/repository_integration_test.go`.
- `docs/swagger/{docs.go,swagger.json,swagger.yaml}`;
  `scripts/run-integration-tests.py`, `scripts/test_integration_runner.py`,
  `AGENTS.md`, `README.md`, `docs/design.md`, `docs/phase11-rate-limiting.md`
  and this report. Private local evidence remains ignored under `.tmp/`.
