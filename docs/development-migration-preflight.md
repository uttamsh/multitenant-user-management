# Development migration preflight — 2026-12-28

**Historical preflight evidence, recorded before cutover approval.** No
development changes were performed during preflight. The later approved cutover
is complete; see [cutover results](development-cutover.md). Do not reapply these
migrations. Local backup/image identifiers remain in private evidence; placeholders
below are templates, not ready-to-run commands.

## Schema and pending changes

PostgreSQL **16.15**, database **multitenant**, nine public tables. Catalog effects
of 001–003 are present and the revision guard passes. There is no migration ledger:
this is catalog verification, not a claim of recorded migration history.

| Pending migration | Compatibility and data impact |
| --- | --- |
| 004_platform_foundation.sql | Ten platform tables, security/audit triggers, eight permissions and three role templates; no platform user/default credentials. Tenant identities/RBAC remain separate. |
| 005_tenant_onboarding.sql | Five onboarding/invitation/delivery/idempotency tables, tenant-scoped relationships and index. Existing tenant status values and memberships remain unchanged. |
| 006_tenant_authentication_epoch.sql | Tenant epoch defaults to 1; refresh epoch nullable with no default; three validity/suspension triggers and index. Legacy credentials rejected; fresh login required. |
| 007_tenant_rate_limits.sql | One quota table plus version/retention guard; no backfill. Rate limiting stays disabled. |

No invalid tenant/membership states, unvalidated constraints or long transactions
were found. Recheck traffic/locks before application. New DDL needs table locks;
drain all API/CLI writers and use the tested timeouts. Platform/onboarding exposure
and administrator bootstrap remain disabled, regardless of installed tables.

## Backup and restore evidence

Protected directory (0700):
<PRIVATE_PREFLIGHT_DIRECTORY>

Backup: **multitenant-before.dump**, **31,719 bytes**, mode **0600**.
The verified SHA-256 is retained in the private checksum manifest.

Archive listing and isolated PostgreSQL 16 restoration passed. All nine table
fingerprints, sequences, ownership, grants, indexes, triggers, functions and columns
matched. Two enum CHECK constraints have equivalent array-cast renderings after
restore; only those exact forms were semantically normalized, not arbitrary DDL.

The archive retains database object ownership/ACLs. A separate
globals-no-passwords.sql captures role metadata without role passwords. This is a
logical backup, not physical/PITR or complete host/cluster recovery. Treat it as
sensitive: user/password hashes and session/audit history are included. Keep private
and untracked; encryption/off-host retention has not been implemented or claimed.

## Rehearsal results

- Restored real backup data into isolated databases, not just an empty schema.
- Applied 004→005→006→007 successfully in one outer transaction. Original files
  remain unchanged; only their top-level BEGIN/COMMIT wrappers were removed in
  the prepared copy. File checksums are frozen beside the backup.
- Injected end-of-batch failure rolled back all pending DDL and seed records.
- Original values/rows remained identical after DDL, projecting original columns.
  All three tenants initialized to epoch 1; all 14 refresh rows stayed NULL-bound.
- Current authorization, epoch, platform, onboarding and quota guards passed.
- Separate cutover rehearsal revoked seven legacy rows and recorded operator
  attribution plus tenant/platform audits atomically, retaining history.
- Actual current API image tested:
  exact image identity recorded in private evidence.
- On a separate migrated restore, clone-only fixtures and disposable keys verified
  health/readiness/Swagger, fresh login/access/refresh and authenticated metrics:
  **200**. Legacy access/refresh and missing metrics authentication: **401**.
  Request correlation and OTLP batch reception passed.
- Temporary containers/network removed. PostgreSQL used tmpfs; no volume was deleted.
  Development schema/data fingerprints and existing container IDs/configs matched.
  The failed API's autonomous restart loop was not changed.

## Session and configuration impact

There are **14 refresh rows**, **seven unrevoked**, **zero unrevoked/unexpired** at
preflight. Access JWTs are not stored; their outstanding count cannot be inferred.

Every legacy access/refresh credential is rejected by the new validator. DDL alone
does not set old revoked_at values. Approval must cover audited legacy revocation
and private tenant signing-key rotation as part of the controlled fresh-login
cutover. Never backfill old sessions to epoch 1 or run legacy validators afterward.

Current failed API switches are master=false, metrics=false, tracing=true.
Existing containers do not inherit later shell exports. The prepared private
observability-runtime.env enables all three, uses development-only HTTP OTLP and
the existing secret paths. The preceding recovery check verified actual UID reads.
No existing environment file was overwritten.

## Exact approval-gated application commands

**Not executed against development.** From the repository root, after explicit
approval, drain every other old API/CLI writer. Supply a nonsecret operator/change
reference; it becomes audit provenance. Preserve all volumes and history.

~~~sh
set -eu
umask 077
RUN=${PRIVATE_PREFLIGHT_DIRECTORY:?Set the reviewed private preflight directory}
# Validate inputs and the exact image before stopping anything.
test -n "$MIGRATION_OPERATOR_REF"
test ! -e "$RUN/approved-tenant-key.env"
test -n "$REHEARSED_API_IMAGE_ID"
test "$(docker image inspect --format '{{.Id}}' multitenant-user-management-api:local)" \
  = "$REHEARSED_API_IMAGE_ID"
sha256sum -c "$RUN/migration-checksums.sha256"
(cd "$RUN" && sha256sum -c prepared-files.sha256)

# Prepare the replacement key privately; it is not active until API recreation.
{ printf 'JWT_SECRET='; openssl rand -hex 32; } > "$RUN/approved-tenant-key.env"
chmod 600 "$RUN/approved-tenant-key.env"

docker stop multitenant-user-management-api-1

# One atomic transaction: lock_timeout=5s, statement_timeout=60s.
# Do NOT use psql -1 directly on the original transaction-wrapped files.
docker exec -i multitenant-postgres psql -X -U app -d multitenant \
  -v ON_ERROR_STOP=1 --single-transaction < "$RUN/pending-004-007.sql"

# Set MIGRATION_OPERATOR_REF to your nonsecret operator/change reference first.
test -n "$MIGRATION_OPERATOR_REF"
docker exec -i multitenant-postgres psql -X -U app -d multitenant \
  -v ON_ERROR_STOP=1 -v operator_ref="$MIGRATION_OPERATOR_REF" \
  --single-transaction < "$RUN/legacy-session-cutover.sql"


env -u JWT_SECRET -u APP_ENV -u OBSERVABILITY_ENABLED -u OBS_METRICS_ENABLED \
  -u OBS_TRACING_ENABLED -u OBS_METRICS_SECRET_FILE -u GRAFANA_ADMIN_PASSWORD_FILE \
  docker compose --env-file .env --env-file "$RUN/observability-runtime.env" \
  --env-file "$RUN/approved-tenant-key.env" \
  -f compose.yaml -f compose.monitoring.yaml --profile monitoring \
  up -d --no-deps --force-recreate --no-build --pull never api

curl --fail --silent http://localhost:8080/health
curl --fail --silent http://localhost:8080/ready
~~~

If a command fails, keep the API stopped and inspect actual committed state. Do
not blindly rerun files. A connection loss during COMMIT is ambiguous, not proof
of rollback. After start, verify Prometheus up for multitenant-api, Grafana data and
Tempo spans. Fresh-login tests create sessions/audits and require the approved
cutover scope; never print returned credentials.

## Recovery commands and limits

Injected failure verified whole-batch rollback. After a successful commit, prefer
fixing forward with current guards. Do not overwrite live data, restore an old
validator, reset epochs or delete volumes as an automatic undo.

For recovery inspection, use a NEW database in an ISOLATED PostgreSQL 16 container
whose bootstrap role is app. Set RECOVERY_CONTAINER to that container only:

~~~sh
set -eu
RUN=${PRIVATE_PREFLIGHT_DIRECTORY:?Set the reviewed private preflight directory}
test -n "$RECOVERY_CONTAINER"
test "$RECOVERY_CONTAINER" != multitenant-postgres
(cd "$RUN" && sha256sum -c backup.sha256)
docker exec "$RECOVERY_CONTAINER" createdb -U app recovery_candidate
docker exec -i "$RECOVERY_CONTAINER" pg_restore -U app -d recovery_candidate \
  --exit-on-error --single-transaction < "$RUN/multitenant-before.dump"

# Reapply the reviewed security schema before any API use.
docker exec -i "$RECOVERY_CONTAINER" psql -X -U app -d recovery_candidate \
  -v ON_ERROR_STOP=1 --single-transaction < "$RUN/pending-004-007.sql"
~~~

This is a recovery candidate, not an approved connection switch. Validate its
data/guards, perform audited legacy revocation on that candidate, use a fresh
signing key and approve the switch separately. Review globals metadata if roles
are missing; do not blindly replay role creation into an existing cluster.
No DROP, --clean, volume deletion or security rollback is part of these commands.
