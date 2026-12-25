# Phase 9 — Fresh Docker image validation

Validated 25 December 2026. Successful isolated run started at
`2026-12-25T04:42:44Z`. This continues the [final submission review](final-submission-review.md)
and resolves its former missing-Buildx/fresh-container blocker. No production
code, migration, development container, application record or existing image tag
was changed by this validation. No commit, push, merge or deployment was performed.

## Build provenance and inspected artifact

The operator reported this completed build:

```sh
docker buildx build --no-cache --load -t multitenant-api:phase9-validation .
```

Reported build evidence: 19 steps completed, 134.8 seconds total, 23.8 seconds for
dependency download and 91.1 seconds for compilation. These timings were supplied
by the operator, not independently remeasured or treated as backend performance
benchmarks. The reviewer independently inspected the resulting loaded image and
ran both temporary API instances by the exact image ID, not a mutable tag.

| Item | Independently observed value |
| --- | --- |
| Docker Engine | 29.1.3 |
| Docker Buildx | 0.30.1 |
| BuildKit, Docker driver | v0.26.2 |
| Docker Compose | v2.40.3+ds1-0ubuntu1 |
| Image tag | `multitenant-api:phase9-validation` |
| Image ID | `sha256:529350a2d7a25996cba8fdafb2af8f4850d6f356f21bf67efe80cd75affd8d4c` |
| Image created | `2026-12-25T04:32:06.610186684Z` |
| OS / architecture | linux / amd64 |
| Docker image inspect `.Size` | 14,928,126 bytes; 14.24 MiB |
| Docker image ls `.Size` | 56.7 MB |
| Image store | `io.containerd.snapshotter.v1` |
| Configured user | `65532:65532` |
| Actual API process UID | 65532, checked through `docker top ... -eo pid,uid,comm` |
| Entrypoint | `["/app/api"]` |
| Image healthcheck | `["CMD", "/app/healthcheck"]` |
| Healthcheck interval / timeout | 10 seconds / 4 seconds |
| Healthcheck start period / retries | 15 seconds / 3 |
| Baked credential environment variables | No JWT_SECRET, DATABASE_URL or DOCKER_DATABASE_URL |

Both Docker size fields are recorded intentionally. This Engine uses the
[containerd image store](https://docs.docker.com/engine/storage/containerd), which
retains compressed content and unpacked snapshots. The observed inspect value
must not be presented as the entire on-disk footprint: `docker image ls` reported
56.7 MB for the same image. Neither value is process memory or a capacity result.

## Isolation and runtime configuration

The successful run created one uniquely labeled bridge network, one new PostgreSQL
16.15 container and two API containers using the inspected image ID. None joined
the development Compose network or used its database. The isolated database name,
network and container names used a random run suffix; `postgres` was an alias only
inside the new network. PostgreSQL had **no published host port**. Its data lived
in a 256 MiB tmpfs mount, with no named or anonymous Docker volume.

The APIs published only dynamic loopback ports, observed as `127.0.0.1:44621`
(development) and `127.0.0.1:44622` (production). Both used a read-only root
filesystem, dropped all capabilities, enabled no-new-privileges, mounted no files
or volumes and became Docker-healthy. Both ran as UID 65532 and exited with code
0 on SIGTERM, with no restart or OOM termination.

Migrations 001–003 were applied only to the newly created disposable database.
Synthetic administrator/member/foreign-tenant fixtures were seeded there, with
bcrypt hashes and all 20 supported administrator permissions derived from the
current source catalog. This fixture setup does not claim an administrative CLI
bootstrap rerun inside the scratch image, which does not include that CLI.

Fresh random passwords and a JWT signing secret were supplied through restrictive
0600 environment files in a 0700 run directory. Those files were removed during
cleanup. Access and refresh tokens remained in memory and were never printed.
The same issuer/secret across the two temporary instances allowed testing the same
JWT against independently instantiated policy caches. SWAGGER_ENABLED was unset:
development enabled Swagger by default, while production disabled it.

## Actual HTTP results

All **39 recorded HTTP checks matched the expected status**. The six development
baseline/final checks below were read-only GETs against the existing container;
all authentication, privilege changes and test-fixture operations used the new
isolated containers and database. Fixture UUIDs are abbreviated in paths.

| Check | Method/path | Actual HTTP status |
| --- | --- | --- |
| Development baseline /health | `GET /health` | 200 |
| Development baseline /ready | `GET /ready` | 200 |
| Development baseline /swagger/index.html | `GET /swagger/index.html` | 200 |
| development health | `GET /health` | 200 |
| development readiness | `GET /ready` | 200 |
| development Swagger UI | `GET /swagger/index.html` | 200 |
| development Swagger JSON | `GET /swagger/doc.json` | 200 |
| production health | `GET /health` | 200 |
| production readiness | `GET /ready` | 200 |
| production Swagger UI | `GET /swagger/index.html` | 404 |
| production Swagger JSON | `GET /swagger/doc.json` | 404 |
| Development embedded specification | `GET /swagger/doc.json` | 200 |
| Administrator login | `POST /api/v1/auth/login` | 200 |
| Ordinary member login | `POST /api/v1/auth/login` | 200 |
| Missing JWT | `GET /api/v1/users` | 401 |
| Invalid JWT | `GET /api/v1/users` | 401 |
| Member cold denial | `GET /api/v1/users` | 403 |
| Member warm denial | `GET /api/v1/users` | 403 |
| Authorized tenant access | `GET /api/v1/tenant` | 200 |
| Authorized user list | `GET /api/v1/users?page=1&page_size=5` | 200 |
| Authorized cross-tenant user lookup | `GET /api/v1/users/{fixture_id}` | 404 |
| Reject tenant query selector | `GET /api/v1/users?tenant_id={fixture_id}` | 400 |
| Create disposable role | `POST /api/v1/roles` | 201 |
| Grant permission | `POST /api/v1/roles/{fixture_id}/permissions` | 204 |
| Assign role | `PUT /api/v1/users/{fixture_id}/roles/{fixture_id}` | 204 |
| Member granted cold access | `GET /api/v1/users` | 200 |
| Member granted warm access | `GET /api/v1/users` | 200 |
| Independent production-instance access | `GET /api/v1/users` | 200 |
| Revoke permission | `DELETE /api/v1/roles/{fixture_id}/permissions` | 204 |
| Same JWT immediate revocation | `GET /api/v1/users` | 403 |
| Independent instance immediate revocation | `GET /api/v1/users` | 403 |
| Administrator rights intact | `GET /api/v1/me/permissions` | 200 |
| Refresh rotation | `POST /api/v1/auth/refresh` | 200 |
| Consumed refresh replay | `POST /api/v1/auth/refresh` | 401 |
| Logout | `POST /api/v1/auth/logout` | 204 |
| Logged-out refresh reuse | `POST /api/v1/auth/refresh` | 401 |
| Development final /health | `GET /health` | 200 |
| Development final /ready | `GET /ready` | 200 |
| Development final /swagger/index.html | `GET /swagger/index.html` | 200 |

Granting the disposable role's user:read permission increased tenant revision
**25 → 26**. Assigning that role advanced it to 27. Removing the permission
increased revision **27 → 28**. The same member JWT then returned 403 from both
independent instances, including the production instance whose positive cache
had been warmed before revocation. The administrator retained all 20 permissions.

The development instance served **30 application operations / 19 paths** in its
embedded Swagger JSON. Production Swagger UI and JSON both returned 404 while
production health/readiness and authenticated application access still worked.
Two successful logins produced audit events with actor equal to the user target,
target_type=user and a database timestamp. Consumed-refresh replay and reuse
after logout both returned 401.

Cold/repeated HTTP checks demonstrate expected behavior, not cache-hit telemetry
or latency improvements. Prior unit/integration tests independently assert cache
hit/miss mechanics; no performance claim is inferred from this smoke test.

## Preservation and cleanup evidence

Before creating resources, the harness recorded both development containers' IDs,
image IDs, creation/start times, restart counts, configuration/host-configuration
digests, mounts, networks and published ports. It also took a repeatable-read,
read-only snapshot of all nine public application tables and retained only row
counts and SHA-256 digests, never row data. This includes administrator grants,
refresh history and audit logs. The same checks were repeated after cleanup.

Observed final results:

- Development API and PostgreSQL remained healthy, with identical container
  metadata, IDs/start times/restart counts, configuration digests, mounts and ports.
- All nine development-table row counts and content digests matched exactly.
- Health, readiness and Swagger on the existing development API returned 200
  both before and after, without authenticating or writing through that API.
- Both temporary API processes stopped normally with exit code 0.
- Exactly three temporary containers and their one network were removed after
  verifying their unique ownership label. No Docker volumes were created.
- Complete container/network/volume ID inventories matched the pre-run inventory.
- Temporary environment files were removed. The reviewed image and existing
  PostgreSQL/API images were preserved.

The local redacted evidence file is
`.tmp/phase9-docker-review/run-aeb476a9b60e/evidence.json`; the successful harness
exit code was 0. Evidence, scripts and logs are ignored local review artifacts,
not production code or committed secrets.

## Initial harness attempts and limitations

Two preliminary harness attempts stopped before application HTTP smoke checks:
an internal-network port-lookup assumption failed, then `docker top` rejected a
process-column selection lacking PID. The harness was corrected to use a separate
named bridge with loopback publication and `pid,uid,comm` process columns. Both
attempts removed their own resources and verified development fingerprints and
container metadata unchanged. Neither was reported as an image/application pass.
The final corrected run passed every check above.

The old missing-Buildx blocker is **resolved**. Remaining verification limits are:

- Subsequent approved publication produced commit d7ab3f4. Hosted run
  [51727556777](https://github.com/uttamsh/multitenant-user-management/actions/runs/51727556777)
  passed for that exact commit, with jobs/artifact metadata and zero job annotations
  independently verified. Raw logs and ZIPs remain inaccessible, so individual
  suite output and console-only warning status are unverified; see
  [hosted evidence](phase9-hosted-ci-validation.md).
- Only linux/amd64 was run. No other-platform execution, load benchmark, image
  signing, SBOM or vulnerability scan was performed.
- The reported build timings were not independently timed. Runtime configuration
  inspection is not a comprehensive historical-layer or binary secret scan.
- This continuation did not rerun the unchanged Go unit/integration/race suites;
  their completed Phase 9 results remain in the final report. No production
  source, migration or API contract changed.
- CLI-only tenant creation, suspended-tenant recovery/shared-user restrictions
  and documented production operating controls remain submission/operating
  considerations; successful Docker smoke tests do not certify production security.

## Commands and changed documentation

Independent environment/image checks:

```sh
docker version --format '{{.Server.Version}}'
docker buildx version
docker buildx ls
docker compose version
docker image inspect multitenant-api:phase9-validation   --format 'ID={{.Id}} Size={{.Size}} OS={{.Os}} Arch={{.Architecture}} User={{.Config.User}} Entrypoint={{json .Config.Entrypoint}} Healthcheck={{json .Config.Healthcheck}}'
docker image ls multitenant-api:phase9-validation --format '{{.Repository}}:{{.Tag}} {{.Size}}'
docker info --format '{{json .DriverStatus}}'
docker compose ps --format '{{.Service}} {{.State}} {{.Health}}'
python3 -m py_compile .tmp/phase9-docker-review/validate.py
python3 .tmp/phase9-docker-review/validate.py
git diff --check
```

The ignored harness captures sensitive command outputs privately. It uses
`docker create/start/inspect/top/stop/rm` only for its uniquely labeled resources,
`docker network create/rm` for its own network, and `docker exec -i ... psql` for
isolated setup/queries. The only psql executed against the existing development
database is the explicitly read-only snapshot transaction. It never executes
`docker compose up/down`, volume deletion, development migration, seed or bootstrap.
The displayed dynamic ports and IDs belong to the completed, cleaned run and
are not endpoints to reuse.

This continuation changes only:

1. `docs/phase9-docker-validation.md` — this new build/image/runtime evidence.
2. `docs/final-submission-review.md` — resolves the old blocker and links current evidence.
3. `README.md` — current fresh-image verification and validation-report link.

At the time of Docker validation, Phase 9 changes were uncommitted. They were
later approved and published as d7ab3f4, whose hosted run is now verified through
API metadata. This documentation-only evidence follow-up remains uncommitted;
no new commit, push, merge or deployment is performed.
