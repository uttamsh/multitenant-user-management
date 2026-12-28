# Development cutover — completed

Date: 2026-12-28. Explicit operator approval covered migrations 004–007,
audited legacy-session revocation, signing-key rotation and local observability.
This is a development cutover, not a production readiness statement.

## Verified backup and resume gate

Fresh private archive: `<PRIVATE_CUTOVER_DIRECTORY>/pre-cutover.dump`
(mode 0600). The checksum and archive size were verified against the private
manifest; local artifact locations and exact checksum are omitted from this
publication copy.

Its isolated restoration was verified before resumption. The initial verification
helper dependency failure stopped execution before any migration; that evidence
is preserved separately. On the approved resume, the archive checksum, reviewed
migration bundle/checksums, unchanged development schema/data/environment and
stopped API/writer gate were rechecked. The completed restore rehearsal was not
repeated unnecessarily.

## Applied changes

- Migrations 004–007 committed in one PostgreSQL transaction with ON_ERROR_STOP,
  lock/statement timeouts and the rehearsed ordered bundle. Existing migrations
  were not edited. All original pre-migration column values survived DDL unchanged.
- Seven previously unrevoked legacy refresh records were revoked in one audited
  transaction. All 14 historical legacy refresh records remain; none is unrevoked.
  Tenant audits record the operator reference and per-tenant counts; a platform
  operator audit records the cutover. No tenant actor was fabricated.
- Tenant JWT signing key rotated using secure randomness. Private .env was
  atomically replaced with restricted permissions; no secret values were printed.
- Local metrics and tracing switches enabled consistently; existing restricted
  metrics/Grafana secret files retained. Actual secret reads under their runtime
  UIDs had passed the pre-cutover gate.
- Platform administration, onboarding and tenant rate limiting remain disabled.
- Only the API container was recreated, using the rehearsed image. PostgreSQL,
  Grafana, Prometheus and Tempo container identities and all volumes were preserved.

## Actual runtime results

| Check | Result |
| --- | --- |
| GET /health, /ready, /swagger/index.html | 200 each |
| Fresh login | 200 |
| Authorized tenant/user reads | 200 |
| Missing JWT | 401 |
| Legacy-format and modern-shaped JWT signed by previous key | 401 each |
| Ordinary member; same user without grants in second tenant | 403 each |
| Authorized cross-tenant user lookup | 404 |
| Forged tenant header on own-tenant lookup | 200, own tenant retained |
| Refresh rotation | 200 |
| Replayed predecessor refresh | 401 |
| Logout | 204 |
| Refresh after logout | 401 |
| Disabled platform login route | 404 |
| Prometheus API scrape | UP = 1; nonzero actual request counters |
| Grafana health, dashboard and Prometheus datasource query | 200 each |
| Grafana dashboard | 16 provisioned panels; actual API request data |
| Tempo | Actual sampled API request found by correlated log request/trace ID |

Historical raw refresh credentials were not available and were not recovered.
Legacy refresh rejection is established by database revocation/NULL-epoch state
and the earlier isolated rehearsal; this live run did not submit an original
historical opaque refresh token. Live replay/logout rejection used disposable
fresh sessions. Legacy JWT probes used disposable fixture identities and the
previous signing key, never existing administrator identities.

## Integrity and fixture disposition

All five image schema guards passed: authorization, tenant epoch, platform,
onboarding and rate limits. No unvalidated constraints, invalid indexes or disabled
application triggers remain. Platform users and tenant quota configuration rows
remain zero. Original administrator grants and unrelated records are unchanged:
original-column fingerprints match, excluding only explicitly approved legacy
revoked_at updates; all original audit rows match exactly.

Two disposable tenants, three users and their memberships/sessions were created
for verification. They were retired by suspension, membership removal and user
soft deletion; their role/grants were removed. Audit and session history remains.
No unrelated records or volumes were deleted. The API and PostgreSQL report
Docker healthy; monitoring services are running and passed functional checks.
The monitoring containers do not declare Docker healthchecks.

## Browser URLs

- API: http://localhost:8080/health and http://localhost:8080/ready
- Swagger: http://localhost:8080/swagger/index.html
- Grafana: http://localhost:13000/d/multitenant-api-overview
- Prometheus: http://localhost:19090/targets
- Tempo via Grafana Explore: http://localhost:13000/explore

The healthy local monitoring stack remains running. Existing sessions require
fresh login; old signing keys/legacy epochs must not be restored to regain access.
Recovery remains the reviewed traffic-stop, state-inspection and fix-forward
procedure; database restore is an explicit last-resort operator action with data
loss implications, never an automatic rollback to old validators.

Private evidence: `<PRIVATE_CUTOVER_DIRECTORY>/evidence.json`,
`attempt1-evidence.json` and `recovery-check.json`. Backups, keys and captures remain
ignored and privately permissioned. No commit, push or production deployment was
performed. Operational checks do not replace the recorded Phase 12 test evidence
or establish production readiness.
