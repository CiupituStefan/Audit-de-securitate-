# Sprint 20 — The security log says who did what (R114–R118)

**Starting point:** commit `9dba87a` (proposal `SPRINT_20_PROPOSAL.md`), approved by the user
("Aprob Sprint 20") with the default answers Q1–Q6. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.
- The log is a record, **not** a detection of attacks.

**Acceptance:** accepted by the user ("Accept 20") after CI run 52827941901 on `426a053`
finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | What a client sees of the audit firm's actions | What touches the client's data; the team's own work is not shown |
| Q2 | The auditor's identity | Name and firm; no e-mail, IP address or browser |
| Q3 | Platform administrators | "Platform administrator", without a name |
| Q4 | Who reads the log | Who could already read it (`audit_log:read`) |
| Q5 | Notices | In the application for every administrator; e-mail by preference |
| Q6 | Longest period of a file | One year (366 days), a setting |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Defects first | R114, R115, R117 and R118 (found while building), in commit `3bd1cdc` of their own | **PASS** |
| The page | Every event in pages, in plain words RO/EN, with who, on what, the audit, result; search by period, person, kind, audit, result; links where the reader may open the record; the dashboard and the audit's history use the same words | **PASS** |
| The client sees the firm's actions (R116) | From the day of the upgrade on, complete; the page says the day | **PASS** |
| Notices | New administrator, authenticator reset, account locked, many downloads | **PASS** |
| The file | CSV and chained JSON lines; password and code; its taking recorded; described check | **PASS** |
| Platform administrators | The same page for administrative events, removals included; no client audits | **PASS** |
| Catalogue | 306 kinds, each with a rule and a name in both languages | **PASS** |
| DB / API | Migration `0025`; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `docs/SECURITY_LOG.md`; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §40 (and §12 corrected), `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R114–R118 closed, R119–R122), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.20.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **R118 was not in the proposal.** The history of an audit showed the client the audit team's
  internal conversations, tasks and vulnerabilities not yet confirmed. It was repaired with the
  others, because the log would have shown the same.
- **A file has at most 200 000 events** (a setting). The proposal had only a limit on the period.
  More would take longer than the edge server waits. The file is refused with a message, never cut
  short.
- **Only the JSON file is chained.** A CSV file is checked as a whole, by its SHA-256.
- **Notices also go to the administrator who did it:** if their account was taken over, they have
  to know.
- **Locked accounts and many downloads are told once a day** for each person.
- **Links to records** are offered to the client for assets, documents, risks and problems to fix,
  and to everybody who reads the log for audits. Other records are named without a link.
- **Which roles changed:** none. The new tables are append-only, or read-only for the application.
- **Three existing tests were changed.**
  `test_db_roles.py::test_append_only_history_cannot_be_changed` took for granted that every append-only table has a column `id`. It now uses the first column of
  the primary key and checks the same thing, on every table including the new one. In
  `auth.spec.ts` and `workflow.spec.ts` one line each looked for the technical name of an event on
  the dashboard and in the administration page; it now looks for the same event by its technical
  name in the row and by its words in the cell.
- **Defects of this sprint found by its own tests and fixed before the commit:** the link of an
  asset opened a page that does not exist; the number of events of a file did not reach the
  browser; links and "Details" in the table were smaller than the accessibility rules ask.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_security_log.py` | **PASS** 13/13 |
| `tests/test_security_log_kinds.py` (every kind recorded has a rule and words) | **PASS** 4/4 |
| `tests/test_security_log_files.py` (file, limits, chain, notices) | **PASS** 10/10 |
| `tests/test_security_log_concurrency.py` (events written during an export: each exactly once) | **PASS** 3/3 |
| Full backend suite (four parallel parts, one database each) | **PASS**: 1218 passed, 73 skipped, 0 failed |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 54/54 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0025 on a copy of the data of the full E2E suite (1 255 events): upgrade, `alembic check`, downgrade to 0024, re-upgrade; a fingerprint of all events compared before and after | **PASS**, no event changed |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 242/242 |
| E2E `security-log.spec.ts` (with accessibility in RO and EN) | **PASS** 7/7 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | 148 passed, 2 failed, 1 not run, of 151. Both failures looked for the technical name of an event (`auth.mfa_enabled`, `organization.…`), which the pages now show in words; the tests were adapted (section 3) and the three files run again: **PASS** 22/22. The full suite then passed in CI, 151/151 |

**Measured with one million events** (`CA_RUN_VOLUME=1`, `tests/test_security_log_volume.py`):

| What | Time |
|---|---|
| a page of the log, by reader and search | 15–294 ms |
| the number on the dashboard | 18–23 ms |
| recording a download of somebody very busy, with the count for the notice | 12 ms |
| a file of 2 000 / 19 429 events | 0.5 s / 2.2 s, at most 10 MB of memory |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52818111748 | `3bd1cdc` (R114, R115, R117, R118) | cancelled by the next push, **INCOMPLETE**; its full backend suite was run locally: 1205 passed, 72 skipped, 0 failed |
| 52822051914 | `6d2c647` (page, file, notices) | cancelled by the next push, **INCOMPLETE** |
| 52827941901 | `426a053` (everything) | all jobs green: API **PASS** (1226 passed, 65 skipped, coverage 93%; concurrency 54/54), Keycloak **PASS**, E2E **PASS** 151/151 with PDF/A validation, web (Vitest 242/242), agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Events before the upgrade that name neither the client nor its audit | not shown to the client | R119; earlier events are not changed |
| Sending the log to a SIEM by itself; a term for the log; recording every page opened; blocking by itself | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Notices by e-mail through a real mail server | **NOT EXECUTED** | needs an SMTP provider (R32) |
| Upgrade of the pilot to `0025` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
