# Sprint 21 — A person's own account, when something about it changes (R123–R127)

**Starting point:** commit `c5ac32f` (proposal `SPRINT_21_PROPOSAL.md`), approved by the user
("Aprob Sprint 21") with the default answers Q1–Q6. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.
- No real e-mail was sent: messages were read from a test mailbox.

**Acceptance:** accepted by the user ("Accept 21 și 22") after CI run 52872409302 on `f46a26c`
finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | When the new address takes effect | As soon as the link sent to it is confirmed |
| Q2 | Who is told of a new address or name | The administrators of the person's organisations, in the application |
| Q3 | Changing one's own name | Free; the old name stays in the log |
| Q4 | Who can become platform administrator | Only an account without access to an organisation |
| Q5 | Who approves | Another platform administrator; with a single one, only the command line |
| Q6 | Taking the right back | One administrator, with a reason; all are told; never the last one |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Defects first | R123, R124 and R125, in commit `3424eb2` of their own | **PASS** |
| E-mail address (R126) | Asked with password and code; link to the new address, link that stops it to the old one; 24 hours; sessions and links end; organisations told | **PASS** |
| Platform administrators (R127) | A page: who, since when, by whom; proposed, approved, accepted; taken back or given up; never the last one; the command line tells the others | **PASS** |
| Recovery codes | How many are left, new ones, a message when one is used, a warning at two | **PASS** |
| "Account security" | One place in Settings, with the latest security events of the own account | **PASS** |
| DB / API | Migration `0026`; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `SECURITY.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §41, `docs/SECURITY_LOG.md`, `docs/PERSONAL_DATA.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R123–R127 closed, R128–R131), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.21.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **The name is not copied onto each event.** The proposal said the name would be kept with each new
  event. The log already has the changes of name, now with both names, and the name of the moment is
  worked out from them. The result asked for is the same, and no name is written in more places.
- **Where a name changed before this sprint**, the old one was never recorded. The page shows
  today's name and says that it may have been another.
- **The links are confirmed with a click.** Programs that check messages open links by themselves;
  opening alone changes nothing.
- **The link to the old address also closes every session**, because whoever asked for the change
  knew the password and a code.
- **Whoever opens the link to the new address is told if it was taken meanwhile.** They read that
  mailbox. Whoever only asks is never told.
- **An organisation cannot give access to a platform administrator** (`invitation.account_unavailable`).
  It follows from Q4: otherwise the roles could be mixed the other way round. Accounts that
  already have both keep them (R131).
- **After a removal from the platform** the earlier names and addresses are not shown in the log.
  The address used at each sign-in stays in it, as before (`docs/PERSONAL_DATA.md`).
- **Events from before revision `0025`:** somebody is shown as platform administrator for the time
  they had the right. Otherwise giving it up would have named them to organisations.
- **Which PostgreSQL roles changed:** none. The two new tables got their rights;
  `platform_admin_grants` cannot be deleted from by the application.
- **Three existing tests were changed, none weakened.** One line of `test_person_removal.py` looked
  for `user.profile_update` after a change of name; that event is now `user.name_change`. In
  `vuln.spec.ts` (Sprint 05) the browser left the page right after pressing "Request exception", and
  sometimes dropped the request. The test now waits for the answer and checks it. The cause was
  proven by delaying the request: the old test then fails every time, the new one passes. In
  `test_data_export.py` (Sprint 18) the check that a code works only once asked the authenticator
  again, and got a new code when 30 seconds had ended in between. It now sends the very same code.
  Proven by waiting 31 seconds: the old test fails, the new one passes.
- **A new password also ends a change of address that waits**, and so does an authenticator reset by an
  administrator. The first version left that link working for 24 hours; found when the code was read
  again, repaired in a later commit, with tests.
- **Searching the log by a person became slow with one million events** (1.9 s) in the first version,
  because the period of a platform administrator was looked up for every event. Repaired: 0.3 s.
- **Defects found by this sprint's own tests and fixed:** notices that concern no organisation were
  not listed for the person; two administrators acting at once could wait for each other; two
  sign-ins at the same moment could both use one recovery code (from before this sprint).

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_account_changes.py` (R123, R124, R125) | **PASS** 8/8 |
| `tests/test_own_account.py` (address, codes, own events) | **PASS** 20/20 |
| `tests/test_platform_admins.py` | **PASS** 16/16 |
| `tests/test_own_account_concurrency.py` (same address asked by two; two administrators leaving; one code used twice) | **PASS** 7/7 |
| Full backend suite (four parallel parts, one database each) | first run: 1254 passed, 80 skipped, **7 failed**, all in `test_access_after_leaving.py`: the new notices did not say that they concern no organisation. The code was corrected, not the test; that file and those of every part changed later were run again: **PASS**. The full suite then passed in CI |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 61/61 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0026 on a database with 20 administrators: upgrade, `alembic check`, downgrade to 0025, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 255/255 |
| E2E `account.spec.ts` (with accessibility in RO and EN) | **PASS** 4/4 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 155/155 |
| The log with one million events (`CA_RUN_VOLUME=1`) | **PASS**: a page 16–310 ms, a file of 19 429 events 2.3 s |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52848902435 | `3424eb2` (R123–R125) | cancelled by the next push, **INCOMPLETE** |
| 52853928100 | `61f7d03` (everything else) | cancelled by the next push, **INCOMPLETE** |
| 52854540835 | `1a4d8a1` (new password ends a waiting change) | cancelled by the next push, **INCOMPLETE** |
| 52855167363 | `9fd08b6` (search by a person) | **FAIL**: 7 errors in the preparation of `test_own_account_concurrency.py`, which tried to change people removed by an earlier test; the database rightly refused. The preparation now touches only administrators. The full backend suite of this run **PASS** (1272 passed, 72 skipped, coverage 93%); E2E not run |
| 52860268728 | `5bdbff4` (that correction) | API **PASS** (1272 passed, 72 skipped, coverage 93%; concurrency 61/61), Keycloak 3/3, web (Vitest 255/255), agent 147/147, Docker builds and release images **PASS**; E2E **FAIL**: 149 passed, 1 failed, 1 failed only when repeated, 4 not run. A test of Sprint 05 left the page before its request was sent (section 3) |
| 52868634503 | `194872e` (the correction of that test) | API **FAIL**: 1271 passed, 1 failed, 72 skipped. A test of Sprint 18 sent "the same code" after a new 30-second code had begun (section 3). Concurrency and E2E not run; Keycloak, web, agent, Docker builds and release images **PASS** |
| 52872409302 | `f46a26c` (the correction of that test) | **PASS**, every job: API 1272 passed, 72 skipped, coverage 93%; concurrency 61/61; Keycloak, web, agent, Docker builds and release images; E2E 155/155 |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Passkeys and security keys (R34) | **NOT IMPLEMENTED** | proposed as the next sprint |
| An administrator changing somebody's address or name; joining two accounts; codes by SMS | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Messages through a real mail server | **NOT EXECUTED** | needs an SMTP provider (R32) |
| Accounts that are both platform administrator and member (R131) | to be checked at each installation | query in `docs/OPERATIONS.md` §41 |
| Upgrade of the pilot to `0026` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony; pilot certificates that expire on 2027-02-11 and 2027-03-12 (R37) | **NOT EXECUTED** | needs the people who hold the keys |
