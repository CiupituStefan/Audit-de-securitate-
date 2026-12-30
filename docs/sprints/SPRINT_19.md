# Sprint 19 — A person leaves, and their data is not kept without a reason (R105, R106, R107)

**Starting point:** commit `bc068ff` (proposal `SPRINT_19_PROPOSAL.md`), approved by the user
("Aprob Sprint 19") with the default answers Q1–Q6. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.
- Nothing here is legal advice, and a removal is **not** a complete erasure.

**Acceptance:** accepted by the user ("Accept Sprint 19") after CI run 52767226487 on
`f3a1609` finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Name and address in the audit log | They stay, and the page says so |
| Q2 | Name in published reports | It stays |
| Q3 | Who decides a removal | Two different platform administrators; with one it is not possible, and the page says why |
| Q4 | Waiting period | 14 days (a setting), can be stopped until the day |
| Q5 | Ended sessions, used links | Deleted after 90 days (a setting) |
| Q6 | Ending access with open work | Allowed at once; the work is listed first and the people responsible are told |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Notifications (R105) | Only to people with access, for every kind, in the application and by e-mail; earlier ones disappear with the access | **PASS** |
| Last administrator (R106) | Protected for clients and firms; a platform administrator can go on with a reason | **PASS** |
| Leaving | Open work of eleven kinds listed, one successor for all or for each kind, hand-over recorded in each module's history; what has no owner is told to those responsible | **PASS** |
| Terms | Ended sessions and used links deleted after 90 days; an invitation nobody accepted can be taken back, and its account deleted when nothing names it | **PASS** |
| Where a person appears | A map of every text and JSON column; the list for the person and for the platform administrator; the person's copy (JSON, CSV) | **PASS** |
| Removal | Asked, prepared, approved by another, waiting period, stopped or carried out by a job; what stands in the way is shown | **PASS** |
| People without an account | Search in the fields made for a person, with a link to where it can be changed | **PASS** |
| DB / API | Migration `0024`; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `docs/PERSONAL_DATA.md`; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §39, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R105–R107 closed, R108–R113), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.19.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **The database keeps a removed person out,** not only the application: a trigger refuses a new
  membership, session, link or company account. The proposal did not ask for it.
- **A session opened with a company account cannot open "My data".** It would show the person's
  other organisations to whoever runs the company's sign-in service.
- **The hash of an address that bounced stays** in the list of addresses the platform does not
  write to.
- **Names in others' notifications are replaced;** in the texts people wrote they are not.
- **The search is sent in the body of a request,** so the name is in no address or access log.
- **An audit firm's search does not include its clients' assets.** Their owners are the client's
  to change.
- **The platform administrator sees where a record is,** without a link to it: they do not open a
  client's records.
- **Defects of this sprint found by its own tests and fixed before the commit:**
  - a refused step could leave the request with its new state;
  - one removal that failed stopped the ones after it;
  - a new access given at the moment of a removal answered with an internal error;
  - the link of an asset in the search opened a page that does not exist;
  - the search showed a client's administrator whom the auditors had spoken with, and people
    named at vulnerabilities not yet confirmed. Each side now finds only what its pages show.
- **No existing test was changed.**

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_access_after_leaving.py` (R105, R106) | **PASS** |
| `tests/test_personal_data_map.py` (every column has a class) | **PASS** 3/3 |
| `tests/test_people_leaving.py` | **PASS** 12/12 |
| `tests/test_person_removal.py` (whole database searched after a removal, reports and sums unchanged, isolation, refusals, two people, the database's own rules) | **PASS** 20/20 |
| `tests/test_people_concurrency.py` | **PASS** 5/5 |
| Full backend suite (four parallel parts, one database each) | **PASS**: 1189 passed, 69 skipped, 0 failed. One more test was written during the run (a removal that fails stops no other) and run with its file, 20/20 |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 51/51 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0024 on a scratch database and on the data of the full E2E suite (3 834 rows, 136 tables): upgrade, `alembic check`, downgrade to 0023 with the same schema objects, re-upgrade; the rows of every table that exists in both compared before and after | **PASS**, no row changed |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 228/228 |
| E2E `people.spec.ts` (with accessibility in RO and EN) | **PASS** 7/7 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 144/144 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52755331661 | `8cc5173` (R105, R106) | all jobs green: API **PASS** (1161 passed, 57 skipped, coverage 92%; concurrency 47/47), Keycloak **PASS**, E2E **PASS** 137/137 with PDF/A validation, web, agent, Docker builds and release images **PASS** |
| 52767226487 | `f3a1609` (everything else) | all jobs green: API **PASS** (1198 passed, 61 skipped, coverage 92%; concurrency 51/51), Keycloak **PASS**, E2E **PASS** 144/144 with PDF/A validation, web (Vitest 228/228), agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| A removal carried out in the browser tests | **NOT EXECUTED** | the database does not allow a waiting period under one day; carried out in the backend tests |
| Changing the audit log, published reports, texts or files | **NOT IMPLEMENTED** | out of scope (proposal §3); R110 |
| Terms for the audit log and the central archive; changing one's own address; legal texts | **NOT IMPLEMENTED** | out of scope |
| Removals after a restored backup | manual | R108, `docs/OPERATIONS.md` §39 |
| E-mails of a removal through a real mail server | **NOT EXECUTED** | needs an SMTP provider (R32) |
| Upgrade of the pilot to `0024` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
