# Sprint 22 — Signing in with a passkey or a security key (R34, R132–R135)

**Starting point:** commit `4c42115` (proposal `SPRINT_22_PROPOSAL.md`), approved by the user
("Aprob Sprint 22") with the default answers Q1–Q6. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.
- No real device was used: the keys of the tests are software, and the browser's virtual device.

**Acceptance:** accepted by the user ("Accept 21 și 22") after CI run 52882651653 on `2148554`
finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | A passkey without a password | Yes, if it checked the person; otherwise only in place of the code |
| Q2 | Is the authenticator app mandatory | Yes, for everybody |
| Q3 | May a person turn off codes | Yes, with at least two keys |
| Q4 | Must platform administrators use a key | A setting, off by default |
| Q5 | Synced passkeys | Accepted; the page says which |
| Q6 | Wrong answers that end a session | Five |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Defects first | R132, R133, R134 and R135, in commit `95e971a` of their own | **PASS** |
| Keys in Settings | Add, name, rename, remove; at most 10; identity asked for, told by e-mail | **PASS** |
| Signing in | A key in place of the code; a passkey without a password; every refusal looks the same | **PASS** |
| Confirming the identity | A key in place of the code on every page that asks | **PASS** |
| Only with a key | Codes turned off and on; two keys stay; a recovery code leads back | **PASS** |
| Platform administrators | `CA_PLATFORM_ADMIN_KEY_REQUIRED`; the API refuses to start when nobody could enter | **PASS** |
| DB / API | Migrations `0027`, `0028`; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `SECURITY.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §42, `docs/SECURITY_LOG.md`, `docs/PERSONAL_DATA.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R132–R135 closed, R34 updated, R136–R140), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.22.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **Two migrations instead of one.** The repairs are in a commit of their own and needed two columns;
  the keys came after. Together they are what the proposal called `0027`.
- **Codes are turned off only with a key.** A code is not accepted for that step. It proves that a key
  works before the person depends on it. The proposal did not say so.
- **Removing a key ends the other sessions.** If it was stolen, it may have opened one.
- **After a sign-in with a recovery code**, for 15 minutes, the password alone also adds or removes a
  key and turns codes on, not only replaces the authenticator. Otherwise somebody who lost all keys
  could not come back.
- **A key does not use up the limit of five codes a minute.** The first version did, and a person who
  signed in and confirmed two things with a key was stopped. Found by the E2E test. Keys cannot be
  guessed; they count with the other sensitive actions.
- **An organisation that asks for the company account** stays closed to a passkey, as it is to a
  password. Its own administrators still enter, as since Sprint 13.
- **An administrator without a key**, where the setting is on, still reaches their own account and
  notifications. They need it to add a key.
- **The form for the data export** is now the same as on every other page that asks for the identity.
- **PostgreSQL roles:** none changed. The two new tables got their rights.
- **Existing tests changed, none weakened:**
  - `test_encryption_concurrency.py`: replacing the authenticator now sends a code, as the repair of
    R132 asks for.
  - `test_data_export.py`: "guessing the code locks the account" guesses from several sessions,
    because each one now ends after five wrong answers.
  - `sso-components.test.tsx`: an account without a password can now replace its authenticator (it
    expected the defect R134); a new field in the sessions.
  - `account.test.tsx`: a new field in the test data.
  - `test_route_guards.py`: the new public addresses are in its lists, and are checked by it.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_wrong_answers.py` (R132–R135) | **PASS** 11/11 |
| `tests/test_user_keys.py` (a software key: right, other address, other page, frame, old, used twice, other purpose, other session, somebody else's, counting backwards, nonsense; closed and locked accounts; limits; recovery; administrators) | **PASS** 23/23 |
| `tests/test_user_keys_concurrency.py` (one answer used six times at once; the last two keys removed at once; codes turned off while a key is removed; more than ten at once; twelve guesses at once) | **PASS** 5/5 |
| Full backend suite (four parallel parts, one database each) | **PASS**: 1300 passed, 85 skipped |
| ruff, ruff format, mypy | **PASS** |
| Migrations on a database with 20 accounts and sessions: upgrade, `alembic check`, keys added and codes turned off, downgrade to `0026`, re-upgrade; accounts and sessions the same | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 266/266 |
| E2E `keys.spec.ts` (with accessibility in RO and EN) | **PASS** 5/5 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 160/160 |
| About 970 000 damaged answers given to the library that checks them (50 seconds, not kept as a test) | **PASS**: refused, or accepted only when the change meant nothing; no unexpected error |
| `CA_PLATFORM_ADMIN_KEY_REQUIRED` on a running server: refuses to start with no administrator who has two keys; then only Settings with a code, the administration with a passkey | **PASS**, by hand, not in CI (the rules are, in `test_user_keys.py`) |
| Real phones, laptops and USB keys | **NOT EXECUTED**: needs the devices; steps in `docs/OPERATIONS.md` §42.2 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52882651653 | `2148554` (everything, with `95e971a`) | **PASS**, every job: API 1308 passed, 77 skipped, coverage 93%; concurrency 66/66; Keycloak 3/3; Vitest 266/266; agent 147/147; Docker builds and release images; E2E 160/160. Only documents changed after it |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Real phones, laptops, USB keys, password managers (R139) | **NOT EXECUTED** | needs the devices |
| The address of the production platform (R137) | to be chosen before people add keys | no domain is chosen (R32, R36) |
| `CA_PLATFORM_ADMIN_KEY_REQUIRED` in an installation | off | recommended before production; decision of whoever runs it |
| An organisation that asks its people for keys; approved makes of keys only | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Messages through a real mail server | **NOT EXECUTED** | needs an SMTP provider (R32) |
| Upgrade of the pilot to `0028` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69, R131 | unchanged | product decisions, checks at each installation |
| Vault custody stage C ceremony; pilot certificates that expire on 2027-02-11 and 2027-03-12 (R37) | **NOT EXECUTED** | needs the people who hold the keys |
