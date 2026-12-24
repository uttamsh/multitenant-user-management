# Phase 8.5 — Test coverage hardening

Validated 14 November 2026 on `feature/phase-8-5-test-hardening`, using
Go 1.26.8 linux/amd64 and PostgreSQL 16.15. No production Go code, migrations,
authorization rules, Swagger artifacts or dependency files changed. No commit,
push, merge, container recreation or development-schema migration was performed.

## Coverage comparison

These are statement percentages from the same default Go coverage scope as the
baseline audit (`go test ./... -coverprofile=... -count=1`). The original ignored
`coverage.out` was preserved. Database-free and integration-enabled results have
separate profiles; integration-enabled means unit **and** PostgreSQL tests.

| Package | Baseline, no DB | New, no DB | New, PostgreSQL enabled |
| --- | ---: | ---: | ---: |
| **Overall** | **31.6% (456/1441)** | **47.9% (690/1441)** | **74.5% (1074/1441)** |
| internal/access | 12.7% | 30.9% | 30.9% |
| internal/auth | 71.2% | 71.2% | 93.0% |
| internal/config | 97.4% | 97.4% | 97.4% |
| internal/database | 39.1% | 39.1% | 39.1% |
| internal/httpapi | 0.0% | 70.9% | 70.9% |
| internal/middleware | 0.0% | 0.0% | 0.0% |
| internal/rbac | 30.5% | 46.3% | 87.3% |
| internal/server | 100.0% | 100.0% | 100.0% |
| internal/tenant | 27.3% | 51.1% | 51.1% |
| internal/user | 16.0% | 45.1% | 90.3% |
| cmd/api | 0.0% | 0.0% | 0.0% |
| cmd/healthcheck | 0.0% | 0.0% | 0.0% |
| cmd/provision-tenant | 0.0% | 0.0% | 0.0% |
| cmd/seed-dev | 0.0% | 0.0% | 0.0% |
| docs/swagger (generated) | 0.0% | 0.0% | 0.0% |

Default coverage does not credit imported package code executed by another
package's tests. In particular, tenant repository, shared transaction and startup
guard integration assertions live in the user/RBAC suites. Their low default
package percentages do **not** mean these scenarios were skipped.

An additional integration run with `-coverpkg=./internal/...` measured **90.0%
(1175/1306)** across internal packages, including calls across package boundaries:

| Package | Cross-package PostgreSQL coverage |
| --- | ---: |
| access | 90.9% |
| auth | 93.0% |
| config | 97.4% |
| database | 39.1% |
| httpapi | 100.0% |
| middleware | 92.3% |
| rbac | 87.3% |
| server | 100.0% |
| tenant | 94.3% |
| user | 91.0% |

This additional scope excludes command entrypoints and generated Swagger Go code;
it must not be compared directly with the 31.6% whole-project baseline. Go's
cross-package profile can repeat block locations; `go tool cover` merges them.
Manual calculations above likewise count each block once.

### Important functions and files

| Business code | Baseline no-DB | New no-DB |
| --- | ---: | ---: |
| auth/service.go | 95.0% | 95.0% |
| user/service.go | 57.5% | 97.5% |
| tenant/service.go | 85.7% | 100.0% |
| rbac/service.go | 70.6% | 96.5% |
| rbac/cache.go | 83.3% | 96.7% |
| rbac/permission_source.go | 16.7% | 100.0% |
| user/handler.go | 0.0% | 100.0% |
| tenant/handler.go | 0.0% | 100.0% |
| rbac/handler.go | 25.0% | 93.8% |

New database-free function coverage: user `Update` 96.2%, `SoftDelete`,
`AddMembership`, `SetMembershipStatus`, `RemoveMembership` 100%; RBAC
`ChangePermission`, `ChangeUserRole`, `CreateRole`, `UpdateRole`, `DeleteRole`
100%; tenant `Get`, `Update`, `SetStatus` 100%; permission-source `revision` and
`snapshot` 100%; policy `Check` 94.7%. Authentication `Login` remains 94.1%,
`Refresh` and `Logout` 100% at the service layer.

Integration function coverage includes auth repository `CreateSession` 92.3%,
`Rotate` 84.2%; RBAC `CheckTargetTx` 76.9%, repository `DeleteRole` 70.6%,
`ChangePermission` 73.9%; user repository `SoftDelete` 76.5%. Cross-package
measurement credits shared `Scoped` at 82.1%, `Audit` at 100%, schema startup
`RequireAuthorizationSchema` at 100%, and tenant repository `Provision`/`Update`
at 90.0% and `SetStatus` at 76.9%.

## Added scenarios, in priority order

### P0 — security and isolation

- Same tenant and revision, two different users with disjoint permission unions:
  each user's positive and negative results remain independent on warm checks.
- Controlled concurrent population: an old authorized snapshot is delayed until a
  newer revoked snapshot has filled the cache. The older in-flight request may
  complete at its pre-revocation snapshot; subsequent requests cannot regain the
  revoked permission. Existing coherent-revision, independent-instance,
  bounded-cache, concurrent-population and fail-closed tests remain enabled.
- The real PostgreSQL permission-source adapter is exercised through its query
  interface: tenant/user parameter order, identity/deletion/removal guards,
  revision/grants returned together, union/deduplication, empty permissions,
  unsupported catalog entries, inactive identity, PostgreSQL errors and scan
  errors. A failed snapshot discards partially scanned revision/grants.
- Selective policies verify exact permission names for all 25 management/RBAC
  operations, including middleware and service checks. Repository scope is
  checked against the JWT identity despite forged tenant headers. A different
  permission never permits a repository call. Existing 401/403 and cross-tenant
  404 HTTP tests continue to run.
- Real private-schema transactions: a grant revoked after an initial successful
  check suppresses the mutation callback; denied credential delegation cannot
  reach mutation; missing membership and canceled begin suppress callbacks.
  Callback failure rolls back a role, audit event and revision together.
- Composite foreign keys reject foreign-tenant role-permission links, role
  assignments, assignments without membership and refresh sessions without the
  matching tenant membership (SQLSTATE 23503).
- The startup guard runs against actual catalog state. Disabling a revision
  trigger, dropping revision NOT NULL, or removing the revision column fails the
  guard. Each DDL probe is rolled back and the healthy schema rechecked.

### P1 — business logic and HTTP contracts

- User service authorized CRUD and membership paths, repository failures, exact
  timestamp forwarding, normalization, password hashing/clearing, optional update
  fields, invalid inputs and bcrypt's UTF-8 byte boundary.
- Tenant authorized detail/update/status, provisioning validation/normalization,
  repository errors and optimistic-concurrency forwarding.
- RBAC authorized role CRUD, catalog/permission lists, grant/revoke, assignment/
  removal, effective and self permissions, target/direction forwarding, version
  validation and repository failures.
- All 25 management/RBAC handler operations: successful response status,
  204 empty body where applicable, 400/404/409/500 propagation, sanitized failures,
  malformed/trailing/unknown JSON fields and scope preservation. User and role
  list pagination forwarding and invalid user pagination/tenant selectors are
  covered. Shared HTTP tests also cover oversized/wrong-content-type JSON,
  consistent error envelopes, authentication challenge and pagination limits.
- Exact user timestamp versus membership timestamp: DELETE rejects the latter
  and millisecond truncation, while a JSON round trip preserves the microseconds
  needed for a successful soft deletion.
- User and membership audit events assert tenant, actor, action, user target,
  database timestamp and empty metadata for create/update/delete and membership
  create/status/remove, including distinct actors in two tenants.
- Role, permission and assignment audit events assert actor/action/target,
  relationship metadata and timestamp. Rejected audit insertion is tested for
  seven mutation actions: role create/update/delete, permission assign/remove,
  user-role assign/remove. Rows, links, assignments, audit count and tenant
  revisions must match the complete pre-operation snapshot after rollback.
- Successful login audit commit rejection uses a **deferred constraint trigger**
  in the test schema. Inserts succeed but COMMIT deterministically fails with
  SQLSTATE 23514. Login returns no credentials; neither session nor success audit
  persists. Existing immediate audit failure, duplicate-session failure,
  actor/target correctness, invalid/unknown credentials, refresh/replay/logout
  and session consistency tests continue to execute.

The broad allow policy in the audit-only repository test deliberately isolates
transaction/audit semantics; it is not a production change. Exact authorization
and delegation are exercised separately with selective policies and the real
PostgreSQL policy.

## Exact execution results

All commands below exited 0 unless the expected skip behavior is stated. Go
commands used `GOCACHE=/tmp/multitenant-go-build` because the sandbox's default
cache was read-only. Installed module dependencies and loopback database access
required execution outside the restricted sandbox. Initial sandbox cache/network
failures were environmental; validation was rerun successfully.

| Validation | Actual result |
| --- | --- |
| `gofmt -w` on changed Go tests, then `gofmt -l` | Completed; no remaining formatting differences |
| `go build ./...` | PASS |
| `go vet ./...` | PASS; no diagnostics, including rerun after test additions |
| `go test -json ./... -count=1 -coverprofile=coverage-unit.out` with all three DB opt-ins unset | PASS; 210 passing test/subtest events, **five PostgreSQL suites skipped intentionally** |
| `go tool cover -func=coverage-unit.out` | PASS; 47.9% |
| `CGO_ENABLED=1 go test -race ./... -count=1` with DB opt-ins unset | PASS; DB suites remain opt-in and are not claimed as executed in this run |
| `python3 scripts/run-integration-tests.py` with all three local DB opt-ins configured | PASS; 281 passing test/subtest events, **five required PostgreSQL suites executed, zero skips/failures**; internally runs `go test -json ./... -count=1 -coverprofile=coverage-integration.out` |
| `go tool cover -func=coverage-integration.out` | PASS; 74.5% |
| `CGO_ENABLED=1 python3 scripts/run-integration-tests.py -race` | PASS; internally runs `go test -json ./... -count=1 -race`; all five PostgreSQL suites executed with no skips |
| `CGO_ENABLED=1 go test -race ./internal/rbac -count=5` with DB opt-ins unset | PASS; repeated unit/cache/adapter race validation after the last adapter error-path case |
| `python3 scripts/run-integration-tests.py -coverpkg=./internal/... -coverprofile=coverage-internal-integration.out` with DB opt-ins configured | PASS; all five PostgreSQL suites executed, no skips; internal coverage 90.0% |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | PASS; three CI gate contract tests |
| Workflow YAML parsing and PostgreSQL service assertions | PASS using PyYAML BaseLoader; push/PR events, service image/port/readiness and all three DSNs checked |
| Existing Swagger route/DTO/security/permission contracts | PASS in the complete Go runs; all 30 application operations retained |
| `git diff --check` | PASS |
| Read-only PostgreSQL cleanup check | Zero remaining auth/user/RBAC test schemas after completed runs |

Required PostgreSQL suites are `TestPostgresAuthentication`, `TestPostgresPhase3`,
`TestPostgresRBAC`, `TestPostgresPermissionCache`, and new
`TestPostgresHardening`. Race testing reused the same private-schema harnesses.
The auth seed subprocess also uses its harness's private search path. All fixture
and trigger mutations are isolated from development application tables.

Profiles, function summaries and JSON diagnostic logs (`coverage*.out`,
`coverage*-functions.txt`, `coverage*.log`) remain ignored and untracked. Diagnostic
logs are not echoed by the runner; its restrictive umask protects new outputs.
The runner's latest log is overwritten on each invocation, so save an ignored
copy if separate per-run diagnostic archives are needed.

## CI behavior and reproduction

`.github/workflows/tests.yml` has separate database-free and integration jobs.
The latter provisions an ephemeral `postgres:16-alpine` service with readiness
health checks, a CI-only database/password and loopback port 5432. It executes
coverage and race tests. Repository secrets and development Docker containers are
not used. Both coverage jobs upload ignored output artifacts for inspection.

The Python runner requires all three opt-in DSNs before invoking Go and restricts
them to loopback PostgreSQL URLs. It parses Go JSON events and fails if a required
suite is missing, any required suite/subtest skips, or Go exits unsuccessfully.
Contract tests cover missing variables individually, non-local configuration,
complete execution, missing suite, skipped child and failed Go execution. Ordinary
`go test ./...` intentionally retains its database-free opt-in behavior.

```sh
# Database-free; ensure these are not inherited from another shell.
unset AUTH_TEST_DATABASE_URL PHASE3_TEST_DATABASE_URL RBAC_TEST_DATABASE_URL
python3 -m unittest discover -s scripts -p 'test_*.py' -v
go build ./...
go vet ./...
go test ./... -count=1 -coverprofile=coverage-unit.out
go tool cover -func=coverage-unit.out
CGO_ENABLED=1 go test -race ./... -count=1

# Privately set the three test DSNs to an approved local PostgreSQL instance.
# The role needs CREATE/DROP SCHEMA; never apply test DDL in public.
python3 scripts/run-integration-tests.py
go tool cover -func=coverage-integration.out
CGO_ENABLED=1 python3 scripts/run-integration-tests.py -race
```

## Remaining gaps and reasonable targets

- CLI/process entrypoints, actual OS-signal shutdown and connection-pool creation
  failures remain mostly outside coverage. The seed is exercised as a subprocess
  by auth integration tests, but default parent-process coverage does not measure
  it. Generated Swagger code should not drive coverage targets; its route and DTO
  contracts are tested instead.
- Not every repository driver-error/scan-error/intermediate-query branch is
  injected. RBAC role deletion and permission-change SQL failures, target-policy
  row-query/scan failures and shared transaction validity-query failures remain
  useful focused follow-ups. Existing success, forbidden, cross-tenant, stale
  version, constraint, audit rollback and commit-rejection cases are covered.
- Bcrypt/entropy failures and an ambiguous network loss during COMMIT are not
  forced. The deterministic deferred-trigger test covers a known rejected commit,
  not an unknown commit outcome after a disconnect. No network-race or exactly-once
  guarantee is claimed. Cache constructor fallback capacity is also unexercised;
  production uses a fixed positive bound.
- Statement coverage does not measure PostgreSQL trigger bodies or prove every
  possible schedule. Revision rollback, invalidation and multi-instance scenarios
  have behavioral integration assertions; race results cover observed Go runs.
- The workflow was validated locally but **has not run on GitHub Actions** because
  nothing was pushed. Hosted runner availability and actual artifact upload remain
  unverified. YAML validation is syntax/structure checking, not actionlint or a
  hosted workflow run.
- Suggested targets: maintain at least 90% service-layer coverage with permission,
  validation and repository-error assertions; keep permission-source adapter and
  permission/revocation invariants explicitly tested; target 85–90% RBAC package
  and 85–90% critical repositories with integration enabled. Evaluate missing
  security behaviors before chasing 100% or penalizing command/generated code.

No production testability seam was needed. Remaining untested infrastructure
failures are documented rather than changing production code to inflate coverage.

## Every changed or new tracked source file

- `README.md` — database-free and mandatory PostgreSQL gate instructions/link.
- `.github/workflows/tests.yml` — unit/build/vet/race and PostgreSQL 16 jobs.
- `scripts/run-integration-tests.py` — required-suite execution and skip gate.
- `scripts/test_integration_runner.py` — gate contract tests without a database.
- `internal/access/authorization_test.go` — bound delegation guard and fail-closed identity/policy.
- `internal/httpapi/http_test.go` — strict JSON, pagination and consistent responses.
- `internal/rbac/permission_source_test.go` — adapter, same-tenant users, stale/new fills.
- `internal/rbac/hardening_test.go` — selective service and handler contracts.
- `internal/rbac/hardening_integration_test.go` — real transactions, constraints, schema guard and audit rollback.
- `internal/tenant/hardening_test.go` — selective tenant service/handler contracts.
- `internal/user/hardening_test.go` — selective user/membership service/handler contracts.
- `internal/user/repository_integration_test.go` — timestamp precision and audit attribution.
- `internal/auth/login_audit_integration_test.go` — deterministic deferred login commit rejection.
- `docs/phase8-5-validation.md` — this report.
