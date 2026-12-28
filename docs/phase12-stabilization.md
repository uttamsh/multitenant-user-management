# Phase 12 stabilization

Base: `9a760f5a59deeebc2232bae7f69c67d791705f60`.
Branch: `feature/phase-12-observability`. Observability, tracing, metrics exposure
and the monitoring profile remain opt-in/default-off; no production readiness claim.

## Fixes and security review

- Remote W3C trace parents require explicitly configured direct socket-peer CIDRs
  (empty by default). Forwarded IPs, incoming request IDs, duplicate/malformed
  parents, baggage and tracestate cannot establish trust. Local ratio sampling
  ignores the remote sampled flag. Proxies must replace untrusted inbound parents.
- Added context-only authentication/user/tenant/RBAC service spans and opt-in pgx
  query/batch/copy spans. Spans carry only source-defined names and a whitelisted
  database operation, not SQL, parameters, raw errors, connection details or IDs.
  Transaction contexts and live authorization/epoch/revision checks are preserved.
- Removed mutation of OTel's global error handler. Failed exports become explicit
  best-effort loss: aggregate batch/span-loss counters plus rate-bounded sanitized
  warnings; no retry or business-request failure. SDK queue remains nonblocking and
  bounded (2048 spans, batches of 256, three-second transport/export timeouts).
- Metrics listener: independent file credential/digest comparison; no JWT bypass;
  regular non-symlink credential file and permission/identity checks. Cap accepted
  connections at 32, concurrent scrapes at two, with bounded headers/timeouts.
- Pool/cache/limiter snapshots have fixed labels, with atomic publication of source
  pointers. HTTP counts include redirects and errors; request IDs are server-generated.
  No tenant/user ID, email, raw URL/query/body/header/SQL becomes a metric label.
- Preserved both Swagger bundles in the Docker image. Monitoring UI services use
  a separate bridge for localhost publishing; Tempo stays internal. Grafana mounts
  individual provisioning files rather than replacing stock provisioning directories.

## Tests

Focused regressions cover disabled mode, metrics 200/401/400/404/405, distinct
credentials, invalid files/symlinks/permissions, duplicate Authorization, concurrent
scrape capacity, in-flight gauges, bounded routes, privacy, redirects/recovery,
request IDs, concurrent snapshots, trusted/untrusted parents, outbound propagation,
local sampling, service/database parentage, exporter outages and shutdown.

`TestPostgresObservability` uses an owned `obs_test_*` schema, applies existing
migrations there, and checks real HTTP 401/403/200/cross-tenant 404, cache hit/miss,
limiter throttle metrics, pool statistics, service/database spans, sensitive-data
absence, closed-database fail-closed behavior and cleanup. It is mandatory in the
runner/CI gate: twelve suites total; missing suites or skipped children fail.

## Validation results

Executed locally on 2026-12-27 with `GOMAXPROCS=2 GOFLAGS=-p=1`:

| Check | Actual result |
| --- | --- |
| `go mod tidy`; gofmt on changed Go files | PASS |
| `sh scripts/generate-swagger.sh` | PASS; generated application specs unchanged |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test ./... -count=1` with unit coverage and all five DB URLs unset | PASS; intentional DB-suite skips only in this unit-only run |
| Python integration-runner contracts | PASS, 10 tests |
| `python3 scripts/run-integration-tests.py` with coverage | PASS, 12/12 mandatory suites, no required-suite/child skips |
| `CGO_ENABLED=1 python3 scripts/run-integration-tests.py -race` | PASS, all unit tests plus 12/12 mandatory PostgreSQL suites; no required skips |
| Targeted telemetry/configuration/database race regressions | PASS |
| `git diff --check` | PASS |

The integration runner invokes `go test -json ./... -count=1`, forwarding coverage
or `-race`; loopback test URLs are loaded privately. Both complete DB runs confirmed
identical nine-table public development fingerprints and zero remaining test schemas.
No development platform/epoch/quota migration state changed. Initial focused testing
caught an unused test import, corrected before the successful consolidated gates.
Private coverage/log/state evidence is ignored under `.tmp/phase12-stabilization/`.
No hosted CI result is claimed.

## Isolated Docker evidence

Successful local evidence: `phase12obs-1e12e0e1e156` (18 checks).
The successful run created a unique Compose project using the actual monitoring
override and a fresh PostgreSQL 16 database initialized only with existing migrations.
Credentials were generated privately; fixture users/roles existed only in that DB.
All host ports were ephemeral loopback bindings; no existing name/port/volume reused.

Verified:

- API image builds; health, readiness and Swagger return HTTP 200.
- Missing/unrelated metrics credentials return 401; correct private credential 200;
  `/metrics` on the public application listener returns 404.
- Fixture login 200; missing JWT 401; ordinary member 403; authorized read 200.
- Grafana authenticated dashboard/datasource 200, all dashboard panels provisioned;
  Prometheus authenticated scrape reports `up=1`.
- Tempo ingests a trace containing correlated HTTP, service and database spans.
- Pool/cache/limiter metrics are present; fixture credentials and user ID absent.
- Stopping only the disposable Tempo preserves application HTTP 200 and increments
  export-loss counters. API graceful shutdown exits 0, without OOM termination.
- Owned containers/networks/volumes and unique image tag removed. Downloaded public
  image layers/build cache were retained; they are not running services. Existing development
  container IDs/start/config fingerprints and nine public-table fingerprints match.

Two preliminary runs were cleaned up: the first exposed an internal-only network
port-publishing issue; the next needed an explicit Grafana provisioning readiness
wait. File mounts were narrowed to preserve stock directories. An earlier pinned
Grafana-image startup logged duplicate table-plugin registration messages; functional
checks passed later. This is not a warning-free or vulnerability-reviewed image claim.

## Limitations and operational gates

Metrics/counters are per instance and reset on restart; there are no tenant labels
or tenant usage accounting. SDK queue-overflow losses are not included in the failed
export-span counter. Export is lossy, not durable. Trusted proxies must control their
traceparent headers; this mechanism grants no authentication or authorization.
Not every legacy service log is context-enriched. No performance benchmark, hosted
CI, production image/security review, HA, alerting, log storage or dashboard SSO/MFA
is claimed. UI bridge egress remains possible; production needs suitable network,
TLS/collector authentication, retention/capacity and operator access controls.

Existing platform MFA/recovery/verified-recipient and tenant epoch-cutover gates
remain. No development migration, session invalidation, existing-container change,
commit, push, merge or deployment is authorized/performed in this stabilization.

## Changed files and status

- New `internal/observability/` runtime, HTTP wrapper, collectors, protected listener,
  loss-aware exporter and focused unit/PostgreSQL tests; `internal/telemetry/` context helpers.
- Config/DB tracing files and tests; existing config, pool-open, HTTP logging,
  cache/limiter, auth/user/tenant/RBAC service and API startup integration.
- `compose.monitoring.yaml`, `monitoring/` configs/dashboard, Dockerfile, dependency
  manifests, environment template, README/design and Phase 12 documentation.
- Mandatory runner/contracts and AGENTS suite count updated to twelve. No existing
  migrations or application records changed; `v1.0.0` and HEAD remain preserved.

No unresolved local test or isolated-stack failure remains. This is a local
stabilization checkpoint only. Source changes remain uncommitted; approval is required
before any commit, publication, operational enablement or production deployment.


## Subsequent approved development cutover

The earlier no-development-changes statements describe the isolated stabilization
run above. A separately approved operational cutover on 2026-12-28 subsequently
applied migrations 004–007, revoked legacy refresh sessions with audits, rotated
the tenant signing key and enabled local observability. Runtime authentication,
RBAC, isolation, scrape/dashboard and correlated-trace gates passed. Only the API
container was recreated. Platform/onboarding and rate limiting remain disabled.
See [development cutover](development-cutover.md) for actual statuses, private
backup checksum, fixture retirement and verification limitations. No commit,
push or production deployment was performed.


## Hosted CI shared-extension correction

The initial [hosted run 52358878378](https://github.com/uttamsh/multitenant-user-management/actions/runs/52358878378)
for commit `974458620e700694963c457205d8d4e59c9bc1fe` passed its unit job but
failed `TestPostgresPlatformOnboarding` during `onboardingDatabase` setup
(`platform_integration_test.go:167`, SQLSTATE 23505). The PostgreSQL race step
was skipped after that failure. GitHub's anonymous job-log endpoint returned 403;
the public integration log artifact was retrieved through nightly.link and its
SHA-256 verified against GitHub's artifact metadata. It identifies this exact
failed suite, rather than an observability assertion failure.

A fresh disposable database reproduced the same failure deterministically: one
session held an uncommitted `CREATE EXTENSION pgcrypto`, while the unchanged
onboarding suite reached migration 001 in another session. Committing the first
session caused the suite's `CREATE EXTENSION IF NOT EXISTS` to fail with 23505.
`IF NOT EXISTS` does not serialize concurrent database-wide extension creation.
Previously used local databases already had the extension, masking this race.
Installing it in a test-owned schema also risks removal during that suite's cleanup.

The minimal fix is a fail-fast workflow step installing `pgcrypto WITH SCHEMA
public` in the disposable CI service database before parallel suites begin. It
uses `psql -X -v ON_ERROR_STOP=1` and CI-only credentials. No application code,
applied migration, assertion, required-suite list or skip gate changes. It never
connects to development. Fresh external test databases likewise need this shared
prerequisite before concurrent schema migrations; this workflow fix does not
alter direct `go test` fixture initialization outside CI.

The previously failing complete onboarding suite passed with this prerequisite.
Workflow YAML parsed and its setup ordering was checked. All ten Python runner
contract tests passed. Final local results follow; replacement hosted CI must be verified separately
for the exact fix commit before any merge.


Local correction validation used `GOMAXPROCS=2 GOFLAGS=-p=1 CGO_ENABLED=1`,
all five test URLs pointed privately at one newly created disposable database,
and individual suites created/removed their own schemas. Optional telemetry
switches were explicitly false in the test subprocess environment; observability
tests enable their own instrumentation. The first coverage attempt exposed the
CLI test inheriting container-only observability configuration from local .env;
its targeted rerun passed after environment isolation. The live .env and running
services were not changed. This was distinct from the hosted extension race.

| Correction check | Actual result |
| --- | --- |
| Deterministic extension race, unchanged onboarding suite | Reproduced original 23505 setup failure |
| Complete onboarding suite with shared extension prerequisite | PASS |
| Targeted CLI regression after test-environment isolation | PASS |
| Python integration-runner contract tests | PASS, 10 tests |
| Workflow YAML parsing and prerequisite ordering | PASS |
| Mandatory PostgreSQL integration coverage runner | PASS, 12/12 suites, no required skips |
| Mandatory integration-enabled race runner | PASS, 12/12 suites, no required skips |
| Disposable schemas/database cleanup | Verified |
| Development schema/data and existing service identity/config fingerprints | Unchanged |
| git diff --check | PASS |

No new migration, application code, dependency or runtime configuration change
was required. Main and v1.0.0 remain preserved. Hosted CI failure logs and local
reproduction/coverage/race diagnostics stay private and ignored; no credentials,
backup contents, local connection strings or operational identifiers are published.
