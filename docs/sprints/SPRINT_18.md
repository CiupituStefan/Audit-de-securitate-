# Sprint 18 — The client's data and the end of a relationship (R98, R99)

**Starting point:** commit `0928d09` (proposal `SPRINT_18_PROPOSAL.md`), approved by the user
("Aprob Sprint 18") with the default answers Q1–Q6. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 18") after CI run 52634190754 on
`8e84e55` finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Who asks | One client administrator, with password and a new code; the others are told |
| Q2 | What it contains | Exactly what the client sees on its pages, with the files |
| Q3 | How long it is kept | 7 days (a setting), then deleted for good |
| Q4 | Password on the archive | No; the page says that the client protects it from then on |
| Q5 | Deactivating with open audits | Allowed at once; what is affected is shown first |
| Q6 | After the deactivation | No access, not to the export either; a reactivation starts no test |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Inactive organisations (R98) | No test is created, handed out, started or continued when the client or the firm is inactive; a deactivation stops queued and running tests at once; agents refused | **PASS** |
| Asking | Page "Our data": ask, progress, download, delete, history; identity confirmed again; other administrators told; every step recorded | **PASS** |
| Contents (R99) | 40 sections read through the pages' own routes, and the files; what is missing is named with the reason | **PASS** |
| Form | ZIP in parts; pages without scripts in RO or EN, CSV, JSON, manifest, SHA-256 sums (`docs/DATA_EXPORT.md`) | **PASS** |
| Production | Background job on one instant of the database; lease, attempts, clean-up; encrypted under the client's prefix; erased after 7 days, on request or when replaced | **PASS** |
| Ending the relationship | Announced date with a notice, checklist of eight steps, impact shown before deactivating; deletes nothing | **PASS** |
| DB / API | Migration `0023`: upgrade, `alembic check`, downgrade to 0022 with an identical schema, re-upgrade, on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `docs/DATA_EXPORT.md`; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §38, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R98 and R99 closed, R100–R104), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.18.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **A copy that is ready can be downloaded with the session alone.** The password and the code
  are needed to ask, not for each download (R100).
- **A new copy replaces the old one** when it is ready, so there is never more than one to look
  after.
- **The signed form of a report is not included.** The platform has no page that gives it to the
  client. The details of the signature are included.
- **A published report is included as published,** also when it mentions a finding that was not
  confirmed.
- **Backups** may keep the encrypted parts of an export until the backup expires (R101).
- **After an export, 7 days of overlap with disposal:** a file deleted meanwhile stays in the
  copy the client already asked for (R102).
- **A part must fit in memory** of the API and the worker (64 MB by default).
- **Defects of this sprint found by its own tests and fixed before the commit:** two
  administrators asking at the same moment could block each other in the database, and both got
  an error; the export read every risk of the client again for each problem to fix, so its time
  grew with the square of the data; the date a conversation or a report was created was
  missing; the link in the notifications did not open the page.
- **CI run 52621832747** on `85b05e2` (the repair of R98) **failed**: a test of Sprint 13 walks
  every route with an organisation in its address and expects 404, and the new page for
  platform administrators answers 403.
- **Running the E2E suite twice on one database** needed a change: the migration rightly refuses
  to go down while an export is stored, so the preparation of the suite now runs
  `exports-erase` first.
- **Existing tests changed, not weakened:** `test_sso.py` keeps 404 for all other routes; for
  `/admin/…` it now requires 403 and exactly the same answer for an organisation that does not
  exist, so nothing is disclosed. `test_key_hardening.py` and `test_security_primitives.py` give
  the new setting its production value, like the ones before it, and check that `inline` is
  refused in production.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_inactive_organizations.py` (R98, every combination) | **PASS** 6/6 |
| `tests/test_export_coverage.py` (every table and page classified) | **PASS** 5/5 |
| `tests/test_data_export.py` (archive compared with the pages in both directions, second client, secrets, hostile names and texts, missing, altered, disposed and quarantined files, sums, parts, roles, identity, limits, expiry, retries, database rules) | **PASS** 34/34 |
| `tests/test_relationship_ending.py` | **PASS** 5/5 |
| `tests/test_client_data_concurrency.py` (deactivation against task start, two requests at once, download against expiry and deletion, one instant) | **PASS** 4/4 |
| Volume (Sprint 15 data set, one client: 200 audits, 28 013 records) | 238 s, 68 MB of memory above the process at rest, 2.7 MB packed: **PASS** |
| Dashboards at volume (the data set of Sprint 16) | client: median 61 ms, 27 queries: **PASS** |
| Full backend suite (four parallel parts, one database each) | 1118 passed, 64 skipped, 17 failed, all for one reason in the tests: three files build a production configuration and inherited the test-only value of the new setting, which production rightly refuses. After giving them the real value: the files concerned **PASS** 71/71, and two of the four parts run again, 504 passed, 34 skipped. The whole suite in one run: CI, below |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 46/46 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0023: upgrade, `alembic check`, downgrade 0022, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 215/215 |
| E2E `data-export.spec.ts` | **PASS** 4/4 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 137/137 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52621832747 | `85b05e2` | **FAIL**: one API test (see §3), E2E skipped; the other jobs green |
| 52630655803 | `0c2b709` | **FAIL**: 1136 passed, 8 errors, all in the preparation of `test_data_export.py`: its "infected" file was recognised by the local stand-in and not by the real ClamAV of the CI. It now uses the file of `test_documents_av.py`, which ClamAV recognises. E2E skipped; the other jobs green |
| 52634190754 | `8e84e55` | all jobs green: API **PASS** (1144 passed, 56 skipped, coverage 92%; concurrency 46/46), Keycloak **PASS**, E2E **PASS** 137/137 with PDF/A validation, web (Vitest 215/215), agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Erasing or anonymising a person's data; an export for the audit firm; importing an export; deleting a client's data by itself when it leaves | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Archive protected after the download (R100), backups (R101), overlap with disposal (R102), nobody takes the copy (R103), clear text after a crash (R104) | accepted or mitigated | `docs/RISK_REGISTER.md` |
| An export with large files on S3 storage | **NOT EXECUTED** | measured without files, on local storage |
| Upgrade of the pilot to `0023` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
