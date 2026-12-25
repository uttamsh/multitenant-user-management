# Phase 9 — Final submission and production readiness review

## Executive summary and review baseline

Review date: 25 December 2026. Target/workspace branch:
`feature/phase-9-final-submission`. The working tree was clean before this review;
HEAD was `a428cac` (`test: harden tenant isolation, RBAC and PostgreSQL integration
coverage`). Phase 8.5 tests, mandatory integration runner, CI workflow and coverage
report are present. This review changes documentation and CI action references
only; production Go code, existing tests, dependency files and migrations are
preserved during the original validation. Subsequent approved publication created
commit `d7ab3f48140f423f425d4c7aa8ded6dac69b51bc`; the hosted run below verifies
that commit. This follow-up only updates documentation and does not create another
commit, push, merge or deployment.

**Recommendation: conditionally ready for assignment submission; not certified for
production deployment.** Core implementation and fresh-image Docker validation
are complete. The former missing-Buildx blocker is resolved. Hosted workflow
run [51727556777](https://github.com/uttamsh/multitenant-user-management/actions/runs/51727556777)
succeeded at the exact published Phase 9 commit, confirmed through GitHub API
metadata. Detailed hosted log/artifact contents remain access-restricted; observed
results and limits are separated in [the hosted evidence](phase9-hosted-ci-validation.md).
The evaluator must also accept administrative CLI tenant creation and the
explicitly documented tenant lifecycle/shared-user restrictions. Test results do
not establish production security or capacity.

No original assignment PDF, signed rubric or separate assignment document exists
in the tracked repository. This matrix uses the **exact assignment scope supplied
by the user in the conversation**, together with the Phase 9 request. It does not
certify compliance with an unseen rubric. Earlier phase reports are historical
context, not a substitute for current source and execution evidence.

## Requirement-to-implementation traceability

Status meanings: **V** = implemented and verified in source and the named tests;
**I** = implemented but not independently verified in the stated environment;
**P** = partially implemented, with a stated limit; **M** = missing;
**N/A** = not applicable to the supplied assignment. Fresh execution status is
listed separately below; named tests alone are not a claim that they passed today.
Source references identify files and function-start lines at this review's HEAD.

| Requirement | Status | Implementation evidence | Verification and qualification |
| --- | --- | --- | --- |
| Tenant creation, name and unique code | V | [provision CLI](../cmd/provision-tenant/main.go#L19), [tenant repository](../internal/tenant/repository.go#L24), [001](../migrations/001_init.sql#L3) | `TestPostgresPhase3`, bootstrap cases in `TestPostgresRBAC`; explicit operator opt-in, not public registration |
| Tenant detail/name/status administration | P | [tenant routes](../internal/tenant/handler.go#L19), [service](../internal/tenant/service.go#L50), [status repository](../internal/tenant/repository.go#L64) | Authorized HTTP paths and suspension tested. All protected requests reject suspended tenants; there is no HTTP reactivation/recovery path |
| User create/update/list/soft-delete | V | [user service](../internal/user/service.go#L38), [repository](../internal/user/repository.go#L35) | User hardening unit tests and `TestPostgresPhase3`: validation, hashing, conflicts, soft deletion and isolation. Shared global profile edits/deletion deliberately return 409 |
| Users belong to multiple tenants | V | [membership repository](../internal/user/repository.go#L166), [002](../migrations/002_membership_lifecycle.sql) | Multi-tenant attachment, suspension/removal, retained history and scoped token revocation tested; removed memberships with old grants require operator review |
| Tenant-specific role CRUD | V | [RBAC repository](../internal/rbac/repository.go#L53), [role scope](../internal/rbac/repository.go#L36) | `TestPostgresRBAC`, selective-policy service/handler contracts; scoped role names/versions and deletion audits |
| resource:action permission mapping and multiple roles | V | [catalog](../internal/rbac/models.go), [permission changes](../internal/rbac/repository.go#L192), [assignments](../internal/rbac/repository.go#L250) | Twenty supported permissions, union/multiple-role tests, delegation containment and removal tests |
| Email/password login, bcrypt, tenant-scoped JWTs | V | [auth service](../internal/auth/service.go#L33), [JWT utilities](../internal/auth/token.go#L40), [credential lookup](../internal/auth/repository.go#L20) | JWT claim/algorithm/issuer tests, invalid credentials and account-state tests; user has deleted_at, not a separate active status column |
| Opaque refresh credentials and atomic rotation | V | [rotation](../internal/auth/repository.go#L53), [hashing](../internal/auth/token.go#L96) | Concurrent single-use, revoked/expired/replayed tokens, insertion/callback rollback and HTTP login/refresh/logout. Family-wide replay response is absent |
| JWT authorization middleware, 401 versus 403 | V | [authentication](../internal/auth/middleware.go#L20), [Require](../internal/httpapi/http.go#L58), [policy](../internal/rbac/policy.go#L26) | All 25 management/RBAC operations have selective policy contracts; invalid JWT 401 and missing right/inactive identity 403 |
| Tenant isolation and authorized cross-tenant 404 | V | [typed identity](../internal/auth/middleware.go#L15), [scoped user query](../internal/user/repository.go#L19), [role query](../internal/rbac/repository.go#L36) | PostgreSQL and HTTP cross-tenant tests, forged selectors, composite FKs. Explicit privileged membership attachment is a supported exception to lookup-only behavior |
| Login/user/role/assignment/permission audit history | V | [login session transaction](../internal/auth/repository.go#L29), [Audit](../internal/access/access.go#L150), [grantAudit](../internal/rbac/repository.go#L49) | Actor/action/target/timestamp checks, seven-action rollback matrix and deferred login commit rejection. Operator/unknown identities remain NULL rather than fabricated |
| Handler → service → repository architecture | V | [application wiring](../cmd/api/main.go#L48), `internal/auth`, `tenant`, `user`, `rbac`, shared `access`/`httpapi` | Source inspected; service fakes and real repository HTTP integration flows exercise the boundaries |
| Normalized schema, migrations, keys/constraints/indexes | V | [001](../migrations/001_init.sql), [002](../migrations/002_membership_lifecycle.sql), [003](../migrations/003_authorization_revision.sql) | Nine tables, uniqueness/composite FK failures and migration/startup guard tests; SQL files not changed |
| REST validation and consistent error contracts | V | [HTTP helpers](../internal/httpapi/http.go#L21), [management handlers](../internal/user/handler.go), [auth handler](../internal/auth/handler.go#L43) | Unknown fields/trailing JSON/size/type validation, 204 empty replies and sanitized 400/401/403/404/409/500; readiness 503, fallback 404/405 |
| Pagination and filtering | V | [user list](../internal/user/repository.go#L62), [validation](../internal/user/service.go#L55), [RBAC list](../internal/rbac/repository.go#L65) | Stable offset pages, page_size 1–100, user q/status filters. Role lists paginate; no invented role filtering or unbounded lists |
| Indexed tenant-scoped queries and pooling | V | [pool](../internal/database/database.go#L14), 001 indexes, role/permission SQL | Index definitions and scope predicates reviewed; not benchmarked. Substring search lacks a supporting search index |
| Permission caching with reliable invalidation | V | [bounded cache](../internal/rbac/cache.go#L54), [source](../internal/rbac/permission_source.go#L25), [revision triggers](../migrations/003_authorization_revision.sql) | Same-tenant users, negative/warm cache, delayed old fill, two instances, same-JWT grant/revocation, rollback and DB failure tests |
| High-volume performance/capacity evidence | P | Pool, indexes and cache are implemented; design describes costs | No benchmark, load test, p95 latency, capacity or query-plan evidence. Do not infer these guarantees from coverage |
| Unit/integration/race tests including isolation | V | [Phase 8.5 tests](phase8-5-validation.md), `internal/*/*test.go`, [mandatory runner](../scripts/run-integration-tests.py) | Five opt-in PostgreSQL suites must execute in isolated schemas; fresh results below distinguish skips from executed tests |
| Swagger documentation | V | [registrar](../internal/server/swagger.go), [contract tests](../internal/server/docs_test.go), [generated spec](swagger/swagger.json) | 30 operations/19 paths, security/permissions/23 DTOs/error statuses. No audit query, HTTP tenant creation or public registration invented |
| README and Docker Compose | V | [README](../README.md), [Compose](../compose.yaml), [Dockerfile](../Dockerfile), [fresh Docker evidence](phase9-docker-validation.md) | Loaded fresh image inspected; development/production containers healthy; 39 expected HTTP statuses, isolation/revocation and preservation/cleanup checks passed |
| Upgraded GitHub Actions workflow | V | [workflow](../.github/workflows/tests.yml), [hosted run evidence](phase9-hosted-ci-validation.md) | Exact d7ab3f4 commit, two successful hosted jobs and artifact metadata verified; individual suite log lines and console-only warning text remain inaccessible |
| ER diagram | V | [ERD](erd.md), all three migrations | All nine tables, nullable audit FKs, composite role/member keys and authorization_revision matched by source inspection |
| Concise 1–2 page design deliverable | V | [submission-design.md](submission-design.md) | 875 whitespace-separated words, within 700–900 target. Actual A4 page count depends on formatting; detailed design preserved |
| Source/migrations/development seed repository | V | Git HEAD, [seed CLI](../cmd/seed-dev/main.go), [wrapper](../scripts/seed-dev.sh) | Explicit development opt-in and idempotency tested; repository URL/host availability is not a new publication claim |
| Public tenant/user registration, audit read API, extra infrastructure | N/A | Actual registered routes | Not required by supplied scope; intentionally not implemented |
| Original standalone rubric/artifact | M | No tracked PDF/document or assignment file found | Exact text supplied in conversation is available; external assessor interpretation remains a limit |

### Does tenant creation require an HTTP endpoint?

The supplied scope requires creating and managing organizations but does not
explicitly require `POST /tenants`. The operator CLI creates tenants transactionally
and satisfies that capability under the approved phased design. It is not a REST
creation endpoint. If the evaluator requires every creation capability over HTTP,
this is a rubric gap requiring an explicitly approved, protected platform-level
provisioning design, not a public registration shortcut. No new API was added.
Tenant suspension is supported; HTTP reactivation and last-admin recovery remain
explicit lifecycle limitations, with operator procedures requiring separate review.

## Security review: guarantees and limits

- **JWT and secrets:** HS256 is pinned twice, issuer/expiry/issued-at and required
  UUID/JTI/lifetime claims are checked (`token.go:21,71`). Secret placeholders and
  short secrets are rejected. Environment variables override optional `.env`.
  No key rotation API, audience boundary or per-JTI logout denylist is implemented.
- **Isolation and IDOR:** Trusted context carries user/tenant identity; parameterized
  repository predicates and composite FKs bind tenant resources. Authorization
  precedes lookup, yielding 403 without authority and 404 for authorized foreign
  lookups. Global identity attachment is an explicit membership-management action;
  it does not disclose the previous profile or overwrite credentials.
- **RBAC/delegation:** Permission checks use current database grants and identity.
  Role/permission grants cannot delegate rights the actor lacks. Password changes
  and membership activation also check dormant target grants. There is no role-name
  administrator bypass. Bootstrap requires explicit CLI opt-ins and is initial-only.
- **Cache/revocation:** Every check probes primary PostgreSQL identity/revision.
  A cold fill reads grants and revision in one statement snapshot, storing that
  snapshot's revision. Late old fills cannot replace new-revision keys. Empty
  unions are cached safely; entries are bounded and mutex-protected. Revocation
  committed before a new check is observed with the same JWT across API instances.
  Already-running checks may finish at their earlier snapshot; this is not
  retroactive request cancellation. SQL failures never use stale cached allows.
- **Transaction authorization:** Management writes take tenant locks and recheck
  authorization without the cache; user locks coordinate shared identities.
  Trigger-driven revision changes roll back with privilege changes. Direct SQL,
  trigger disabling, revision resets, TRUNCATE and restores are trusted-operator
  hazards; restoration requires cache/process reset. The startup guard checks
  the revision column and seven enabled trigger names, not function-body integrity.
- **Refresh lifecycle:** Only hashes of random credentials persist. Old-token
  row locks and transactional replacement give concurrent reuse one winner.
  Consumed/expired/revoked credentials fail. This is replay rejection, not
  family-wide compromise detection. Logout and password changes do not by
  themselves invalidate every otherwise-valid access JWT; current identity and
  grant checks still apply. A lost rotation response requires login again.
- **Inactive identities:** Removed memberships must be suspended by a schema
  constraint; active joins plus that invariant exclude them. Every protected
  request also explicitly rejects inactive membership/tenant and deleted user.
  Shared global edits/deletion return 409 while another live membership exists.
- **Audit atomicity:** Required mutation/success-login audits and business rows
  commit together. Login records authenticated user as actor and target. Audit
  failures and deterministic deferred commit rejection return no credential
  response. Unknown/invalid login audits are anonymous and best effort; malformed
  requests, refresh/logout and authorization denials are not a complete audit
  stream. Connection loss during COMMIT can leave the outcome unknown; database
  atomicity is not client-delivery/idempotency proof. Audit storage is not tamper-evident.
- **Passwords/errors/logs:** Bcrypt hashing uses validated 12–72 byte creation
  passwords; login checks existing hashes with a non-enumerating response and
  dummy hash for missing accounts. Responses omit hashes and driver errors.
  Request logs omit bodies, query strings and headers; arbitrary URL paths can
  still contain user text. No login throttling, lockout, MFA or password-recovery
  flow exists.
- **Database/container boundary:** Composite FKs enforce tenant references; no
  FK uses automatic ON DELETE CASCADE. Role deletion explicitly removes and
  audits scoped links before deleting its role. No PostgreSQL RLS or separate
  least-privilege runtime role is configured. Compose uses a public development
  credential, local DB transport and loopback ports. The API image is non-root,
  static/scratch and configured read-only with dropped capabilities. Production
  needs TLS, private credentials, backups, retention, resource limits and image/
  dependency vulnerability review.

No critical implementation defect requiring a production-code change has been
confirmed by this review. Known missing operating controls are not proof of an
exploit, and passing tests are not a security certification. Any later confirmed
critical defect must be presented for approval before modifying production logic.

## GitHub Actions review

All three previous action types declare Node 20: `checkout@v4`, `setup-go@v5`,
`upload-artifact@v4`. Each appears in both jobs. The two warnings reported by the
operator are not evidence that only two action types are affected. The linked
[preceding hosted run](https://github.com/uttamsh/multitenant-user-management/actions/runs/51629112522)
and successful artifacts are operator-reported; that page could not be independently
retrieved during the original review. It does not serve as evidence for the
updated workflow; the newly verified run below does.

Only six `uses` references change:

| Action | Previous | Selected | Official compatibility evidence |
| --- | --- | --- | --- |
| Checkout | v4 | v5 | [v5 action definition](https://github.com/actions/checkout/blob/v5/action.yml), [release](https://github.com/actions/checkout/releases/tag/v5.0.0): Node 24, minimum runner 2.327.1 |
| Setup Go | v5 | v6 | [v6 action definition](https://github.com/actions/setup-go/blob/v6/action.yml), [README](https://github.com/actions/setup-go/blob/v6/README.md): Node 24, minimum runner 2.327.1; go-version-file supported |
| Upload artifact | v4 | v6 | [v6 release](https://github.com/actions/upload-artifact/releases/tag/v6.0.0), [definition](https://github.com/actions/upload-artifact/blob/v6/action.yml): Node 24, minimum runner 2.327.1. v5 still defaults to Node 20 |

The workflow uses hosted `ubuntu-latest`. Parsed YAML before/after comparison
confirmed that normalizing those six references makes the structures identical:
push/PR triggers, `contents: read`, independent jobs, PostgreSQL 16 service/health
checks, DSNs, all five mandatory suites, skip detection, race tests, coverage and
artifact names/paths are preserved. There are no production credentials or
repository-secret references in the workflow. Its fixed CI-only password belongs
to the ephemeral service. Artifacts contain coverage/test logs, not `.env` files.

### Hosted execution of the published Phase 9 commit

GitHub REST API metadata independently verifies run
[51727556777](https://github.com/uttamsh/multitenant-user-management/actions/runs/51727556777),
workflow `Go security and integration tests`, push event, branch
`feature/phase-9-final-submission`, and exact head SHA
`d7ab3f48140f423f425d4c7aa8ded6dac69b51bc`. The run completed successfully.

| Hosted evidence | Verified result |
| --- | --- |
| unit job | Success, **2m 22s**, 04:52:34–04:54:56 UTC on 25 December 2026 |
| postgres-integration job | Success, **2m 38s**, 04:52:34–04:55:12 UTC |
| integration-coverage-and-log artifact | Generated, not expired at inspection; **28,494 bytes** (reported UI **27.8 KB**) |
| unit-coverage artifact | Generated, not expired at inspection; **8,014 bytes** (reported UI **7.83 KB**) |
| Action steps | checkout@v5, setup-go@v6 and upload-artifact@v6 succeeded in both jobs |
| Check-run annotations | **0** reported and empty annotation lists for both jobs |
| Mandatory PostgreSQL gate steps | Coverage and race gate steps both succeeded; committed runner enforces five suites and skip rejection |
| Individual hosted suite output / raw warning text | **Not directly inspected**: run/job logs returned HTTP 403; artifact ZIP downloads returned HTTP 401 |

The user supplied screenshot observations for the durations/artifact labels; API
metadata independently confirms them. The screenshot itself was not attached for
visual inspection. Zero returned annotations does not prove console-only Node.js
20 warnings are absent. Individual hosted PASS counts/zero-skip log lines and
hosted profile percentages are not claimed without accessible logs/artifacts.
See [the hosted validation report](phase9-hosted-ci-validation.md) for endpoint
sources and the precise evidence boundary. Local suite execution remains separate.

**The hosted workflow has passed for the exact published Phase 9 commit; overall
hosted CI is no longer pending.** Future commits require their own run evidence.
Major tags remain movable; pinning reviewed SHAs and automated updates are future
hardening options. No CI configuration changes were made in this evidence update.

## ER diagram and Swagger review

The ER diagram matches migrations 001–003: nine tables, correct primary keys,
LOWER(email) unique index, composite tenant-role/member FKs, nullable audit tenant/
actor FKs, intentionally unconstrained audit targets, membership lifecycle fields
and nonnegative BIGINT authorization_revision. Migration 003 adds seven triggers,
not a tenth table or new FK. No migration or diagram change was necessary.

Static Swagger inventory is **30 application operations across 19 canonical
paths**: two probes, three auth, eleven tenant/user/membership and fourteen RBAC.
`GET /swagger/*any`, router fallbacks and redirects are not extra application
operations. Existing contracts compare actual Gin registrations, methods, JWT
security, required permissions, 23 DTO field sets, error/status descriptions and
embedded JSON/YAML consistency. Tenant/user deletion returns 204 and user deletion
is soft; timestamp precision and actual 409 conditions remain documented.
No genuine spec inconsistency was found; Swagger was not regenerated or edited.

## Final execution results

Initial Go invocations were interrupted by workspace/session restarts. They were
rerun; empty logs/partial profiles were not treated as passing. Completed commands
and persisted exit markers underpin the results below. Go reports 1.26.8
linux/amd64. Ordinary build/vet/tests used CGO_ENABLED=0, GOMAXPROCS=2 and
GOCACHE=/tmp/phase9-go-build; race runs use CGO_ENABLED=1 with available C headers.

| Check | Phase 9 result |
| --- | --- |
| `go build ./...` | PASS, exit 0 |
| `go vet ./...` | PASS, exit 0; no diagnostics |
| `go test ./... -count=1` / fresh unit coverage | PASS, exit 0; 210 passing test/subtest events, five intentional opt-in PostgreSQL suite skips |
| `CGO_ENABLED=1 go test -race ./... -count=1` | PASS, exit 0; no race failures; database opt-ins intentionally unset |
| Python integration-runner contract tests | PASS: three tests |
| Mandatory five PostgreSQL suites, zero skips | PASS, exit 0; 281 passing test/subtest events, all five required suites executed, zero skips/failures |
| Integration-enabled race tests | PASS, exit 0; 281 passing test/subtest events, all five required suites executed, zero test/suite skips or failures |
| Internal cross-package coverage | PASS, exit 0; all five PostgreSQL suites executed without skips; 90.0% |
| Workflow YAML and semantic-preservation comparison | PASS: only six action references changed |
| Hosted workflow at published Phase 9 commit | PASS from API: run 51727556777, exact d7ab3f4 SHA, both jobs and artifact metadata successful; [log-access limits](phase9-hosted-ci-validation.md) |
| Swagger static count and actual-route/DTO/security/permission contracts | PASS: 30 operations / 19 paths; all existing Go contracts passed |
| `docker compose config --quiet` | PASS |
| `python3 scripts/validate-docker.py --image` | PASS: Compose scope/hardening and existing image metadata; does not prove current image source identity |
| Read-only GETs against existing development container | PASS: /health, /ready and /swagger/index.html returned 200; no authentication/write requests sent to that container |
| Fresh Docker image build | COMPLETED by operator: `buildx build --no-cache --load`; loaded artifact independently inspected and run by exact image ID; former Buildx blocker resolved |
| Fresh image metadata/runtime | PASS: linux/amd64, user/process UID 65532, /app/api, /app/healthcheck; inspect Size 14,928,126 bytes and image-ls Size 56.7 MB |
| Isolated fresh-image Docker HTTP smoke | PASS, exit 0: 39 expected HTTP statuses; development/production defaults, auth, tenant isolation, two-instance same-JWT revocation, refresh/logout and graceful shutdown |
| Docker continuation development preservation/cleanup | PASS: development container metadata and nine table fingerprints unchanged; three temporary containers/one network removed, no volumes created; [details](phase9-docker-validation.md) |
| Isolated latest-source HTTP smoke | PASS, exit 0; statuses and cleanup below |
| Development data and schema cleanup check | PASS, exit 0: all nine public-table fingerprints unchanged from the pre-test baseline; zero disposable test schemas remain |

### Interrupted-run cleanup and skip accounting

The first final cleanup check found one leftover schema from the interrupted
24 December authentication run: `auth_test_ca4365e5bf468371`, whose sole tenant
was created at 17:41:51 UTC, after this review's 17:37 baseline. Source-defined
fixture IDs/code and ownership were checked in a transaction before dropping
only that schema. Guards required owner=current_user, one tenant with the exact
auth fixture UUID/code and creation window, one expected fixture user, and no
active matching schema query. No unknown or preexisting unrelated schema was
dropped. The surviving deferred `reject_login_commit` test function was also
inside this owned schema. Public-table fingerprints were already unchanged at
the first check; the post-cleanup comparison passed with all nine public tables
unchanged and zero remaining disposable schemas.

The race JSON stream includes six **package-level** skip events for command/
generated/middleware packages with no test files. None is a skipped test or a
required PostgreSQL suite. All five required top-level tests passed, and no
required child test skipped. The mandatory runner correctly distinguishes these
events; the successful suite result is not inferred from package skip counts.

### Fresh coverage compared with Phase 8.5

The same local statement scopes reproduce Phase 8.5; this review adds no production
statements or artificial tests to change the percentages. These are completed
local Phase 9 measurements, not percentages extracted from the inaccessible
hosted coverage artifacts.

| Scope | Phase 8.5 | Fresh Phase 9 | Covered/total statements |
| --- | ---: | ---: | ---: |
| Whole project, database-free | 47.9% | 47.9% | 690/1441 |
| Whole project, integration-enabled | 74.5% | 74.5% | 1074/1441 |
| Internal packages, calls across package boundaries | 90.0% | 90.0% | 1175/1306 |

| Package | Fresh no-DB | Fresh DB-enabled, default scope | Fresh internal cross-package |
| --- | ---: | ---: | ---: |
| access | 30.9% | 30.9% | 90.9% |
| auth | 71.2% | 93.0% | 93.0% |
| config | 97.4% | 97.4% | 97.4% |
| database | 39.1% | 39.1% | 39.1% |
| httpapi | 70.9% | 70.9% | 100.0% |
| middleware | 0.0% | 0.0% | 92.3% |
| rbac | 46.3% | 87.3% | 87.3% |
| server | 100.0% | 100.0% | 100.0% |
| tenant | 51.1% | 51.1% | 94.3% |
| user | 45.1% | 90.3% | 91.0% |

Command entrypoints and generated Swagger Go code remain 0% under default parent
coverage. Tenant repository/shared access and middleware calls exercised from
other packages are credited by the cross-package run. Internal coverage excludes
entrypoints/generated docs, so 90.0% is not a whole-project percentage. Repeated
block locations in cross-package profiles are merged before computing totals.
Coverage measures executed statements, not every SQL failure or race schedule.

### Docker and safe end-to-end scope

The earlier review could not build a fresh image because Buildx was unavailable.
The operator subsequently installed it and completed:

```sh
docker buildx build --no-cache --load -t multitenant-api:phase9-validation .
```

Engine 29.1.3, Buildx 0.30.1, BuildKit 0.26.2 and Compose 2.40.3 were independently
confirmed. The operator reported 19 completed build steps and 134.8 seconds total;
those build timings were not independently remeasured. The loaded image ID
`sha256:529350a2d7a25996cba8fdafb2af8f4850d6f356f21bf67efe80cd75affd8d4c`
was independently inspected and used for the completed Docker runtime checks.

The corrected Docker harness ran two API containers against a separate PostgreSQL
16.15 container on a unique bridge network. Database data used tmpfs without a
volume or published PostgreSQL port. API publication used dynamic loopback ports.
Both APIs were healthy/read-only/non-root with dropped capabilities and exited
normally on SIGTERM. Development Swagger returned 200; production UI/JSON returned
404 while production authenticated API access remained functional. Authentication,
401/403/200, authorized cross-tenant 404, cache grant/revocation across independent
instances using the same JWT, refresh rotation/replay and logout all passed.
Revision changes were 25 → 26 on permission grant and 27 → 28 on revocation.

All 39 HTTP checks matched expectations. Existing development-container IDs,
start/restart state, configuration digests, mounts/networks/ports and all nine
public-table counts/digests matched before/after. Exactly three temporary containers
and their network were removed; no volumes were created. No existing container
was recreated and no production code or migration changed. Two preliminary
harness-only failures were cleaned safely and corrected before the successful run;
they are documented in [the full Docker evidence](phase9-docker-validation.md).

Docker reports inspect `.Size` as 14,928,126 bytes (14.24 MiB), while image-ls
`.Size` is 56.7 MB on this containerd-backed host. Both observed fields are retained;
the inspect value is not asserted to be the complete disk footprint. The old
missing-Buildx/fresh-image verification blocker is **resolved**. Hosted CI success
is now verified for d7ab3f4; detailed hosted logs, other CPU platforms, image
vulnerability scanning and load tests remain unverified.

#### Earlier native-process evidence

The completed fallback exercised a newly compiled native API on a dynamically
chosen loopback port, a unique `phase9_review_*` schema and disposable users/roles.
It used the actual entrypoint/configuration, schema guard and real network HTTP
requests. Passwords and tokens stayed in memory, with API logs under an ignored
private path. It neither restarted nor authenticated against the development API.

| Isolated latest-source HTTP step | Actual status/result |
| --- | --- |
| GET /health, /ready, /swagger/index.html and /swagger/doc.json | 200 each; embedded spec contains all 30 application operations |
| Administrator and ordinary member login | 200 each |
| GET users without JWT | 401 |
| Member read before grants, first and repeated request | 403, 403 |
| Administrator GET tenant | 200 |
| Create disposable role | 201 |
| Assign user:read permission to role | 204; authorization revision 25 → 26 |
| Assign role to disposable member | 204; revision subsequently 27 |
| Same member JWT read after grant, first and repeated request | 200, 200 |
| Authorized lookup of another tenant's user | 404 |
| Forged tenant query selector | 400; forged tenant headers never changed scope |
| Remove user:read from disposable role | 204; revision 27 → 28 |
| Same member JWT read immediately after revocation | 403 |
| Administrator GET own effective permissions | 200; all 20 administrator permissions retained |
| Refresh | 200 |
| Reuse consumed refresh token | 401 |
| Logout replacement refresh token | 204 |
| Reuse logged-out refresh token | 401 |
| Successful-login audits | Two records with authenticated actor=user target and timestamp |
| SIGTERM and cleanup | API exited normally; only its private schema/fixtures removed |

Repeated checks demonstrate unchanged HTTP behavior under cold/warm access; no
cache-hit telemetry or performance measurement is inferred. Unit cache/source
assertions independently distinguish hits and misses. This earlier check is latest-source native
process evidence. The subsequent independent fresh-image/container checks above
and in the Docker report now complete the previously missing runtime validation.

## Remaining risks, submission conditions and next steps

1. Overall hosted CI and artifact generation are verified for the published Phase 9
   commit. Authenticated log/artifact access is still needed to inspect individual
   hosted suite output and console-only warnings. This documentation-only follow-up
   remains uncommitted; no further publication or merge is authorized.
2. Confirm the assessor accepts CLI tenant creation. If API reactivation or editing
   shared global identities is required, agree the security model before coding.
3. Before production exposure: TLS ingress, fresh credentials/secret management,
   rate limiting, runtime/migration role separation, recovery/backups/retention,
   dependency/image scanning and operating limits. These are production operating
   gaps, not a remaining Buildx or fresh-container verification blocker.
4. Future work only with requirements: last-admin recovery, key rotation,
   refresh-family/idempotency handling, audit tamper evidence, measured search/
   pagination improvements and load benchmarks. No speculative infrastructure added.

## Submission deliverables

- Source, three migrations, explicit development seed and bootstrap: present.
- Swagger UI/spec and route contracts: present, 30 operations.
- Nine-table ERD: present and source-matched.
- Unit/PostgreSQL/race tests and CI execution gate: present; current results above.
- Docker Compose and production-oriented API Dockerfile: present; fresh image metadata and isolated Docker runtime independently verified.
- README setup/API/test/limitation instructions: reviewed and corrected.
- Concise design: `submission-design.md`, 875 words; detailed `design.md` preserved.
- This traceability/security/validation report: present.
- Original standalone rubric: unavailable; no unconditional compliance certificate.

## Changed files and local-only artifacts

Tracked changes/new deliverables in this review:

1. `.github/workflows/tests.yml` — only the six Node-runtime action references.
2. `README.md` — submission/CI links, current token/grant behavior, Git metadata
   correction, header-file wording and current fresh-image verification links.
3. `docs/requirements-checklist.md` — identifies historical phase claims and links
   the current assignment traceability report.
4. `docs/submission-design.md` — new 875-word submission document.
5. `docs/final-submission-review.md` — this review, updated with resolved Docker validation.
6. `docs/phase9-docker-validation.md` — fresh-image metadata, HTTP results and preservation/cleanup evidence.
7. `docs/phase9-hosted-ci-validation.md` — verified hosted commit/jobs/artifacts/annotations and explicit inaccessible-log limits.

Ignored local-only validation artifacts include `.tmp/phase9-hosted-evidence/`
(private API responses for the read-only hosted evidence review), `.tmp/phase9-docker-review/`
(owned-resource harness, private diagnostics and redacted Docker evidence) and
`.tmp/phase9-review/` (review launcher,
smoke helper, temporary binary/logs/exit markers and read-only public-table digest
baseline) and `coverage-phase9*.out/log`. They are not submission source or changes
to production packages. Partial files from interrupted runs are not evidence.

## Commands executed and reproducible validation

Inspection used `git status --short`, `git branch --show-current`,
`git log -3 --oneline`, `git ls-files`, `rg`/numbered source reads, parsed workflow
comparison with `git show HEAD:.github/workflows/tests.yml`, Swagger JSON inventory
and word count. Official upstream action definitions/releases were read before edits.

Completed Docker/read-only/Python commands:

```sh
docker compose config --quiet
docker compose ps --format '{{.Service}} {{.State}} {{.Health}}'
docker image ls --format '{{.Repository}}:{{.Tag}}'
python3 scripts/validate-docker.py --image
curl --silent --max-time 5 --output /dev/null --write-out 'HTTP %{http_code}\n' http://localhost:8080/health
curl --silent --max-time 5 --output /dev/null --write-out 'HTTP %{http_code}\n' http://localhost:8080/ready
curl --silent --max-time 5 --output /dev/null --write-out 'HTTP %{http_code}\n' http://localhost:8080/swagger/index.html
python3 -m unittest discover -s scripts -p 'test_*.py' -v
```

Earlier fresh-build attempts before Buildx installation (historical failures, now superseded by the operator's successful build and independently verified artifact/runtime):

```sh
docker build --tag multitenant-phase9-review:validation .
DOCKER_BUILDKIT=1 docker build --tag multitenant-phase9-review:validation .
```

Go validation commands attempted/repeated as sessions allowed; final exits and
coverage are recorded in the table rather than inferred from invocation:

```sh
go build ./...
go vet ./...
env -u AUTH_TEST_DATABASE_URL -u PHASE3_TEST_DATABASE_URL -u RBAC_TEST_DATABASE_URL \
  go test -json ./... -count=1 -coverprofile=coverage-phase9-unit.out
CGO_ENABLED=1 go test -race ./... -count=1
# Privately configure all three approved local test URLs before these:
python3 scripts/run-integration-tests.py -coverprofile=coverage-phase9-integration.out
CGO_ENABLED=1 python3 scripts/run-integration-tests.py -race
python3 scripts/run-integration-tests.py \
  -coverpkg=./internal/... -coverprofile=coverage-phase9-internal.out
go tool cover -func=coverage-phase9-unit.out
go tool cover -func=coverage-phase9-integration.out
go tool cover -func=coverage-phase9-internal.out
```

Local launcher commands keep DSNs out of printed arguments, enforce loopback and
`multitenant`, set the three child-process test variables, and preserve separate
ignored logs. It records only SHA-256 digests of read-only public table contents:

```sh
go run ./.tmp/phase9-review snapshot-before
go run ./.tmp/phase9-review integration -coverprofile=coverage-phase9-integration.out
go run ./.tmp/phase9-review integration -race
go run ./.tmp/phase9-review integration \
  -coverpkg=./internal/... -coverprofile=coverage-phase9-internal.out
go build -o .tmp/phase9-review/api ./cmd/api
go run ./.tmp/phase9-review smoke
go run ./.tmp/phase9-review snapshot-after
git diff --check
```

The Docker continuation used `python3 .tmp/phase9-docker-review/validate.py`,
image/environment inspection commands, and `git diff --check`; exact commands
and all Docker statuses are in [phase9-docker-validation.md](phase9-docker-validation.md).

These local helper files are ignored review artifacts, not maintained submission
commands. Database-free runs unset integration variables; configured runs must
report all five required suites and zero skips. CGO/C headers are required for
race testing. Restricted-shell retries use writable `/tmp` Go caches and may set
`CGO_ENABLED=0 GOMAXPROCS=2` for the ordinary build; they do not change source or tests.

The one-time interrupted-run cleanup used the following exact guarded transaction
through `docker compose exec -T postgres psql -X -U app -d multitenant -v ON_ERROR_STOP=1`.
It has already completed; this is an execution record, not a general cleanup recipe:

```sql
BEGIN;
SET LOCAL lock_timeout='3s';
SET LOCAL statement_timeout='10s';
DO $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='auth_test_ca4365e5bf468371' AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
  RAISE EXCEPTION 'refusing cleanup: schema ownership mismatch';
 END IF;
 IF (SELECT count(*) FROM auth_test_ca4365e5bf468371.tenants)<>1
 OR NOT EXISTS(SELECT 1 FROM auth_test_ca4365e5bf468371.tenants WHERE id='22222222-2222-4222-8222-222222222222' AND code='auth-test' AND created_at BETWEEN '2026-12-24 17:41:00+00' AND '2026-12-24 17:43:00+00')
 OR (SELECT count(*) FROM auth_test_ca4365e5bf468371.users)<>1
 OR NOT EXISTS(SELECT 1 FROM auth_test_ca4365e5bf468371.users WHERE id='11111111-1111-4111-8111-111111111111' AND LOWER(email)='mixedcase@example.test') THEN
  RAISE EXCEPTION 'refusing cleanup: interrupted review fixture mismatch';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND query LIKE '%auth_test_ca4365e5bf468371%' AND state='active') THEN
  RAISE EXCEPTION 'refusing cleanup: schema query still active';
 END IF;
 EXECUTE 'DROP SCHEMA auth_test_ca4365e5bf468371 CASCADE';
END $$;
COMMIT;
```

Current-change/filename inspection found no staged changes or tracked private-file
candidates, and all three migration checksums match HEAD. This is not a full Git
history secret scan or dependency vulnerability assessment. Documentation links and
`git diff --check` passed. Production sources and Swagger artifacts remain unchanged.


The hosted follow-up used read-only GitHub REST GETs for run 51727556777, its jobs,
artifacts, job check-runs/annotations, and attempted log/artifact downloads. Metadata
and annotations returned HTTP 200; raw logs returned 403 and ZIPs 401. The exact
endpoints and verified commit are in [the hosted evidence](phase9-hosted-ci-validation.md).
No production code, migrations, tests or workflow configuration changed. This
uncommitted update does not claim a successful CI run for a future commit.
