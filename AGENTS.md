# Repository development instructions

## Scope and references
- Go version/module/dependencies come from `go.mod`; stack is Gin, pgxpool and PostgreSQL 16.
- Inspect actual source, route registrations and tests before changing behavior.
- Use [README](README.md) for startup/testing and [design](docs/design.md) for the tenant baseline.
- For platform work, read [decisions](docs/phase10-architecture-decisions.md),
  [HLD](docs/phase10-hld.md), [LLD](docs/phase10-lld.md) and
  [stage plan](docs/phase10-implementation-plan.md); use the latest approved stage/defaults.
- Consult [Phase 10.5 validation](docs/phase10-5-validation.md) and earlier reports for evidence.
  See [epoch validation/cutover](docs/phase10-6-validation.md) before starting the new API binary.
  Distinguish historical results, proposed designs and currently implemented behavior.
- Keep work within the authorized phase; preserve existing uncommitted work and documents.

## Architecture
- Preserve the modular monolith and handler → service → repository separation.
- Handlers decode strict DTOs and return shared JSON errors; services own business rules.
- Repositories use parameterized pgx queries; transaction-aware primitives accept the caller's Tx.
- Reuse `internal/provisioning` and `internal/tenantpermissions`; preserve CLI contracts.
- Avoid duplicated catalogs/validation, unrelated refactors, dependencies or new infrastructure.
- Document only real registered APIs; preserve Swagger contracts and development-only exposure.

## Tenant isolation
- Tenant authorization identity comes exclusively from validated JWT context.
- Never use client headers, query/body fields or route selectors as tenant authorization identity.
- Scope tenant resource queries/mutations by membership and tenant; exclude soft-deleted users.
- Revalidate active tenant, user and non-removed active membership on protected requests.
- Require the signed tenant authentication epoch to match PostgreSQL; never revive legacy sessions.
- Preserve 401 for invalid/missing authentication, 403 for insufficient authority and
  404 for cross-tenant resource lookups after authorization.
- Users are global identities: preserve shared-user mutation and membership lifecycle safeguards.
- Preserve permission-cache DB validity/revision checks, coherent fills and fail-closed errors.
  Never authorize from stale cache data after a DB failure.

## Platform boundaries
- Keep platform users, credentials, roles, sessions, JWT keys/issuer/audience and contexts separate.
- Tenant and platform tokens must reject cross-context substitution; no super-admin bypass.
- Platform authority never automatically grants tenant membership or business-data access.
- Recheck live platform session/epoch/permissions through the primary DB and write guards.
- Keep platform HTTP routes unpublished and provisioning unavailable until approved stage gates pass.
- No public staff signup/reset; trusted operator actions require explicit authorization.
- MFA/recovery, verified recipients and deployment controls remain production prerequisites.
- Never log/store plaintext passwords, bearer tokens or secrets in audits/replay metadata.
  Keep `.env`, private captures, credentials and local validation artifacts out of Git.

## Transactions and migrations
- One owner begins/commits each multi-table operation; no nested independent transactions.
- Use the same Tx for changes, required audit records, revision updates and idempotency state.
- Follow documented lock order; recheck authorization before write callbacks.
- Return success/results only after commit; distinguish rollback from an uncertain commit outcome.
- Preserve actor/action/target/time attribution; never invent tenant actors for platform/CLI work.
- Preserve applied migrations; add sequential migrations with explicit prerequisites.
- Do not auto-migrate startup or apply migrations/bootstrap to development `public` without approval.
- Preserve data, audit history, volumes and legacy sessions; epoch cutover needs separate approval.
- Never reset databases, use `docker compose down -v`, or replace running containers without approval.

## Tests and validation
- Add focused tests for observable behavior, tenant/security invariants and failure rollback.
- Run gofmt on affected Go files, `go build ./...`, `go vet ./...`, `go test ./... -count=1`
  and `CGO_ENABLED=1 go test -race ./... -count=1` for substantive Go changes.
- Run `python3 -m unittest discover -s scripts -p 'test_*.py' -v` when runner/CI changes.
- Unit-only passes unset all five test URLs; skipped DB suites are not integration passes.
- Integration uses approved loopback DSNs and unique disposable schemas, no `public` fallback.
  Verify cleanup and preserve existing development table fingerprints.
- Set AUTH_TEST_DATABASE_URL, PHASE3_TEST_DATABASE_URL, RBAC_TEST_DATABASE_URL,
  PLATFORM_TEST_DATABASE_URL and PROVISIONING_TEST_DATABASE_URL privately.
- Run `python3 scripts/run-integration-tests.py` and its `-race` variant;
  all eleven mandatory suites/children must execute without required-suite skips.
  Register new suites in the runner/contracts/CI; update this count when it changes.
- If resources require it, use `GOMAXPROCS=2 GOFLAGS=-p=1`; report actual flags/results.
- Report failures, skipped/blocked checks and limitations honestly; hosted CI needs hosted evidence.
- Documentation-only changes need formatting/link/diff checks, not unrelated DB/container tests.

## Git and efficient workflow
- Stay on the authorized feature branch and preserve `v1.0.0`; do not reset/discard unrelated work.
- Stage/commit only explicitly approved scope; commit approval does not authorize push/merge/deploy.
- Do not commit subsequent phase changes under an earlier checkpoint approval.
- Review status, tracked/untracked diffs, `git diff --check` and secret/artifact exclusions.
- Start with `rg`/`rg --files` and narrow reads; reference design docs instead of copying them.
- Batch independent reads/checks; keep dependent edits and administrative steps sequential.
- Limit tool output to relevant sections; avoid repeated full-file/repository dumps.
- Run focused checks while fixing failures, then required final gates; avoid redundant reruns.
- Use existing helpers and ignored private artifacts; never print environment secret values.
- Delegate to subagents only when explicitly requested; give concise progress/results updates.
