# Phase 12 — Observability

Base: main `9a760f5`; branch: `feature/phase-12-observability`.
Implementation is default-off. Approved stabilization evidence and remaining
limitations are recorded in [Phase 12 stabilization](phase12-stabilization.md).
Operational enablement and deployment still need separate approval.

## Design and boundaries

The modular monolith owns one optional `internal/observability.Runtime`. Its outer
HTTP wrapper counts requests, including Gin redirects, without changing optional
ResponseWriter interfaces. A first Gin registrar supplies the matched route template.
Unknown routes/redirects use `unmatched`; unknown methods become `OTHER`. Structured
request/recovery logs also use templates rather than actual resource paths.

A private Prometheus registry exposes:

- `app_http_requests_total{method,route,status}`, duration histogram in seconds,
  `app_http_errors_total{method,route,class}` and an in-flight gauge. Error classes
  are fixed `client` (4xx) and `server` (5xx); calculate rates with PromQL.
- PostgreSQL connection states, cumulative acquisition count/time, empty-pool wait,
  cancellations, new connections and fixed retirement reasons. Collection reads
  `pgxpool.Stat()` only; it executes no SQL and exposes no database URL/name/user.
- Existing rate-limit atomic snapshots: fixed decision results, policy errors,
  capacity denials, evictions, bucket gauge and enabled gauge. The same metrics
  instance is shared with the limiter, preserving per-instance enforcement.
- Aggregate permission-cache hits, misses, capacity evictions, entries and capacity.
  Snapshot locking does not replace live DB/revision/epoch checks. A revision change
  causes a normal miss; these metrics do not claim to count explicit invalidations.

No tenant/user IDs, email, IP, request ID, trace ID, token, credential, raw URL/query,
body, header, SQL or database configuration enters metric labels. Labels have fixed
sets or source-defined route templates; status is bounded to 100–599/`other`.
No default process/environment collectors or trace exemplars are registered. Export
batch failures and spans lost in those batches have separate aggregate counters;
these deliberately exclude opaque SDK queue-overflow drops.

## Exposure and configuration

All switches default false: `OBSERVABILITY_ENABLED`, `OBS_METRICS_ENABLED`,
`OBS_TRACING_ENABLED`. Subfeatures require the master switch. Master-only enables
request correlation. Existing tenant/platform/rate-limit feature defaults remain off.

Metrics use a **separate administrative listener**, default `127.0.0.1:9091`, with
only `GET /metrics`. A 32–256 character opaque bearer credential is loaded at startup
from `OBS_METRICS_TOKEN_FILE`; there is no default credential or JWT/RBAC bypass.
Credentials must differ from tenant/platform signing secrets. Comparison uses fixed
SHA-256 digests and constant-time comparison. Invalid/missing auth returns 401;
valid scrape returns Prometheus text, unsupported method 405, query string 400.
Other paths return 404. Scrape concurrency is two with a five-second timeout.
The listener caps accepted connections at 32 and bounds header size/read/idle time.

The secret must be a regular non-symlink file without group/world write permission, readable by
its container UID. For the development Compose secret shared by different image UIDs,
use a private host directory (0700) with read-only files (0444); the private parent
prevents other host users traversing it. Compose file-backed secrets bind mount host
permissions; do not assume secret `uid/gid/mode` remapping. Never print the contents.
Store files under ignored `secrets/` and outside the image build context where possible.
Rotation currently requires a controlled API restart and matching scraper update.

`OBS_METRICS_ALLOW_REMOTE=true` is additionally required for non-loopback binding.
This grants no tenant authority. Bearer HTTP is appropriate only on loopback or a
controlled isolated network; use TLS and access controls across untrusted networks.
The listener is not part of Gin/Swagger: the 30 default/48 conditional application
operations and their authentication/authorization contracts remain unchanged.

## Tracing and correlation

`OBS_TRACE_SAMPLE_RATIO=0.05` is validated in [0,1]. Set `OBS_TRACE_ENDPOINT` to the
full OTLP/HTTP `/v1/traces` URL, without credentials/query/fragment. HTTPS is required
outside development/test; TLS validation is enabled. Export transport rejects redirects,
uses a three-second timeout, no retries, a 2048-span nonblocking queue and 256-span
batches. Shutdown flush is bounded to five seconds; overload/outages can lose spans.
Failed exports are consumed as explicit best-effort loss, not retried. Dedicated
loss counters and a sanitized warning (at most once/minute) account for failed
batches without mutating the global OTel error handler or logging transport errors.

HTTP spans contain only method, route template, status and server-generated request ID.
Constant-name tenant authentication, user/tenant/RBAC service and pgx query/batch/copy
spans follow the HTTP parent. Database attributes expose only the fixed system name
and a whitelisted operation word, never SQL, parameters, database/user/host names,
row values or raw errors. Non-instrumented contexts do not create database spans.
`service.name` is fixed rather than derived from environment/resource metadata.

Incoming request IDs are ignored. Remote traceparent is accepted only when the
actual socket peer belongs to `OBS_TRACE_TRUSTED_PROXY_CIDRS` (empty by default;
at most 16 explicit non-universal CIDRs). Forwarded IP headers cannot establish
trust. The proxy must replace untrusted external trace headers. Duplicate/malformed
parents, all tracestate and baggage are discarded. Local ratio sampling ignores
remote sampled flags. A W3C trace-context injection helper supports future outbound
calls without baggage; no new business network call is introduced. Otherwise new
roots are created. Unsampled spans still have correlation IDs (`trace_sampled=false`);
when tracing is off only request IDs are logged. Entropy failure omits the request ID
rather than trusting client input or rejecting business traffic.

HTTP/recovery and limiter warnings include request/trace/span correlation when present;
other existing service logs are not automatically rewritten. Tokens/headers and exception
payloads are never captured. Exporter authentication headers are deliberately empty:
protected external collectors need a separately designed authenticated gateway.

## Optional development monitoring

`compose.yaml` remains unchanged. The explicit `compose.monitoring.yaml` override
adds profiled Prometheus/Grafana/Tempo services on an internal telemetry network, persistent
observability-only volumes, bounded development resources and retention. Prometheus
scrapes with the private bearer file. Grafana requires a separate password file,
disables anonymous access/signup and provisions Prometheus/Tempo plus an operations
dashboard. Host access defaults to localhost ports 19090/13000. Tempo OTLP/query ports
and the API metrics port have no host mapping. Prometheus/Grafana additionally
join a separate UI bridge to support loopback port publishing; that bridge permits
egress and does not contain the API or PostgreSQL. It is not an egress firewall. These are development image pins, not a vulnerability-reviewed or highly
available production monitoring stack; see stabilization for runtime evidence.

After separate container-change/migration approval, prepare private secret files and
set the *paths* `OBS_METRICS_SECRET_FILE`, `GRAFANA_ADMIN_PASSWORD_FILE`. Set master and
metrics switches true. Optional local Tempo tracing also requires `APP_ENV=development`
and `OBS_TRACING_ENABLED=true`; default-production plaintext tracing is refused.
The monitoring network's collector is internal-only and has no built-in authentication.

Example **not executed** (can rebuild/recreate API; requires approval first):

```sh
docker compose -f compose.yaml -f compose.monitoring.yaml --profile monitoring up -d --build
docker compose -f compose.yaml -f compose.monitoring.yaml --profile monitoring logs --tail=100 api prometheus grafana tempo
# Stop only monitoring services; do not delete volumes or stop PostgreSQL.
docker compose -f compose.yaml -f compose.monitoring.yaml --profile monitoring stop prometheus grafana tempo
```

Dashboard panels cover throughput, p95 latency, client/server errors, in-flight,
pool pressure, cache effectiveness and rate-limit decisions. Search Tempo manually
using the trace ID from JSON request logs; no logs collector or tenant dashboard exists.

## Limitations and next gate

See the stabilization report for executed checks; this design is not proof of
production readiness. All switches remain disabled by default.
Scraping is process-local; scrape every replica separately. Histograms are fixed
buckets, counters reset on restart, and rates are not billing/tenant usage accounting.
There is no metrics tenant breakdown, logs backend, alerting, durable trace delivery,
production SSO/MFA for dashboards, production capacity/volume sizing or performance evidence. Existing deployment/MFA/recipient/epoch-cutover prerequisites
remain. Unexpected metrics-listener termination drains the API; trace-export outages
do not fail business requests. Later stabilization must cover privacy/cardinality,
secret authentication, redirects/panics, shutdown, sampling, optional-interface safety,
concurrent snapshots, metrics config, Compose/image compatibility and regressions.

Implementation files: `internal/observability/`, `internal/config/observability.go`,
`internal/middleware/correlation.go`, API/config/logger/limiter/cache integration,
`go.mod`, `go.sum`, `.env.example`, `compose.monitoring.yaml`, `monitoring/`, README
and design links. Dockerfile additionally copies the already imported platform
Swagger package so the API image includes both existing documentation bundles.
Dependency additions are the pinned Prometheus client, OTel SDK/OTLP HTTP exporter
and the small interface-preserving httpsnoop wrapper; no monitoring Go SDK/plugin,
Redis or additional application runtime service is required when disabled.

`internal/telemetry/` and `internal/database/tracing.go` carry context-only spans.
No SQL/transaction, authentication or authorization decision uses telemetry state.
