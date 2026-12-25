# Phase 9 — Hosted GitHub Actions evidence

Evidence inspected on 25 December 2026 for
[workflow run 51727556777](https://github.com/uttamsh/multitenant-user-management/actions/runs/51727556777).
The user reported a screenshot showing successful jobs and artifacts. The
screenshot itself was not attached for visual inspection; the GitHub REST API
independently confirmed the run, commit, job outcomes/times and artifact metadata.
The normal browser tool could not retrieve the run page, but the read-only API
requests succeeded after leaving the restricted network sandbox.

This is a documentation-only evidence update. No production code, migrations,
tests or CI configuration changed. No new commit, push or merge was performed.

## Exact run and commit

| Field | Independently verified value |
| --- | --- |
| Workflow | Go security and integration tests |
| Workflow file | `.github/workflows/tests.yml` |
| Run ID / number / attempt | 51727556777 / 3 / 1 |
| Event | push |
| Branch | `feature/phase-9-final-submission` |
| Head commit | `d7ab3f48140f423f425d4c7aa8ded6dac69b51bc` |
| Commit subject, local Git | `docs: finalize assignment submission and upgrade CI workflow` |
| Run status / conclusion | completed / success |

The run, both jobs, both job check-runs and both artifacts' workflow-run metadata
all identify that exact SHA. Local HEAD matches it. The workflow and integration
runner read with `git show <SHA>:<path>` match the current unchanged files.
This verifies the published Phase 9 commit, not an uncommitted evidence update or
any future commit.

Source: [run API](https://api.github.com/repos/uttamsh/multitenant-user-management/actions/runs/51727556777).

## Job execution and artifacts

| Job | Job ID | Started UTC | Completed UTC | Elapsed | Conclusion |
| --- | --- | --- | --- | --- | --- |
| unit | 159908680574 | 2026-12-25 04:52:34 | 2026-12-25 04:54:56 | **2m 22s** | success |
| postgres-integration | 159908680245 | 2026-12-25 04:52:34 | 2026-12-25 04:55:12 | **2m 38s** | success |

All returned steps in both jobs have conclusion=success. Metadata explicitly
shows successful checkout@v5, setup-go@v6 and upload-artifact@v6 steps in both
jobs, plus successful unit/build/vet, PostgreSQL coverage and PostgreSQL race gate
steps. These are observed job/step conclusions; raw command output is a separate
verification limit below.

| Artifact | Artifact ID | API size | Screenshot-reported UI size | Metadata status |
| --- | --- | --- | --- | --- |
| integration-coverage-and-log | 17826360357 | **28,494 bytes** | **27.8 KB** | Generated, not expired at inspection |
| unit-coverage | 17826340979 | **8,014 bytes** | **7.83 KB** | Generated, not expired at inspection |

The byte counts correspond to approximately 27.83 KiB and 7.83 KiB and are
consistent with the reported rounded UI labels. Artifact-generation metadata and
successful upload steps are verified. ZIP contents, profile contents and log
contents were not downloaded successfully, so no fresh hosted coverage percentage
or archive-file inventory is claimed.

Sources: [jobs API](https://api.github.com/repos/uttamsh/multitenant-user-management/actions/runs/51727556777/jobs),
[artifacts API](https://api.github.com/repos/uttamsh/multitenant-user-management/actions/runs/51727556777/artifacts).

## Workflow annotations and Node.js warnings

Both job check-runs report `output.annotations_count=0`. Their annotation-list
endpoints each returned an empty list. Therefore **no job check-run annotations,
including warning annotations, were returned** for this run.

This is not proof that every console warning is absent. Raw run/job log downloads
returned HTTP 403. Node.js 20 **console-only** deprecation warning status could
not be independently inspected. The current action references and successful
hosted step names are verified; their selected Node 24 runtime definitions were
reviewed upstream in the final submission review. Do not turn that configuration
fact or an empty annotation list into an unqualified “warning-free logs” claim.

Sources:
[unit check-run](https://api.github.com/repos/uttamsh/multitenant-user-management/check-runs/159908680574),
[unit annotations](https://api.github.com/repos/uttamsh/multitenant-user-management/check-runs/159908680574/annotations?per_page=100),
[integration check-run](https://api.github.com/repos/uttamsh/multitenant-user-management/check-runs/159908680245),
[integration annotations](https://api.github.com/repos/uttamsh/multitenant-user-management/check-runs/159908680245/annotations?per_page=100).

## Mandatory PostgreSQL suite evidence

Directly verified through hosted job metadata:

- `PostgreSQL coverage (missing configuration or skips fail)` succeeded from
  04:53:01 to 04:53:44 UTC.
- `PostgreSQL race tests (required suites checked again)` succeeded from
  04:53:44 to 04:55:04 UTC.
- The published workflow invokes `scripts/run-integration-tests.py` for coverage
  and again with `-race`; the runner source at the verified SHA matches local Git.

The committed runner requires these five suites:

1. auth / `TestPostgresAuthentication`
2. user / `TestPostgresPhase3`
3. rbac / `TestPostgresRBAC`
4. rbac / `TestPostgresPermissionCache`
5. rbac / `TestPostgresHardening`

Source inspection confirms that missing database variables, missing required-suite
pass events, skipped required suites/subtests and a nonzero Go exit fail the gate.
The observed successful hosted gate steps are consistent with that enforcement.
**Individual hosted PASS lines, exact per-suite/test counts, and an explicit
zero-skips log line were not directly inspected.** Local Phase 9 execution of all
five suites with zero required-suite skips remains separately verified in the
final report; it is not relabeled as hosted log evidence.

## Access results and unverified details

| Read-only endpoint | Result | Evidence limit |
| --- | --- | --- |
| Run, jobs and artifact metadata | HTTP 200 | Commit, outcomes, timestamps and artifact metadata verified |
| Both job check-runs and annotation lists | HTTP 200 | Zero returned annotations verified |
| Run log archive | HTTP 403 | Raw run logs unavailable |
| Integration job log | HTTP 403 | Individual suite output and console warnings unavailable |
| Unit job log | HTTP 403 | Raw unit/race output and console warnings unavailable |
| Integration artifact ZIP | HTTP 401 | Artifact contents unavailable |
| Unit artifact ZIP | HTTP 401 | Artifact contents unavailable |

No attempt was made to bypass authentication or infer inaccessible log contents.
An authenticated log/artifact export could close those detailed evidence gaps.
The hosted workflow's overall success at the exact Phase 9 commit is verified and
is no longer pending. Future commits require their own hosted evidence.

## Submission caveat and changes

Tenant creation remains an explicit **CLI-only administrative workflow**. The
supplied scope does not explicitly require POST /tenants; assessor acceptance of
that boundary, suspended-tenant recovery/shared-user restrictions and the missing
standalone rubric remain documented caveats. Hosted CI success does not certify
production security or remove operating controls described in the design.

This follow-up changes only `README.md`, `docs/final-submission-review.md`,
`docs/phase9-docker-validation.md` and this document. Existing local Docker/Go
validation measurements remain historical evidence from their completed runs;
no code tests or Docker/database actions were rerun for this text update.

`git diff --check` and repository documentation-link/scope checks passed. API
responses were saved only under ignored `.tmp/phase9-hosted-evidence/` with a
restrictive umask. No credentials, bearer tokens or private environment values
are included in submission documents. These updates are uncommitted; commit,
push and merge require separate approval.
