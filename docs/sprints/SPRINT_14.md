# Sprint 14 — Following a client's risks across audits (R60)

**Starting point:** commit `95aee7b` (proposal `SPRINT_14_PROPOSAL.md`), approved by the
user ("Aprob Sprint 14") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 14") after CI run 52060814405 on
`b4c8163` finished with all jobs green.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | How risks enter the list | By themselves, when an audit is completed |
| Q2 | Who changes a level | Only an audit team, in an audit |
| Q3 | Does the firm see progress after its audit | No; only what the client shares with a running audit |
| Q4 | Accepted risk past its review date | Marked as expired, with reminders; a new acceptance only in an audit |
| Q5 | Completing with risks still open | Allowed; the list is shown first |
| Q6 | Risks written by the client without an audit | Not in this sprint |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Client's list | `CRK-nnn`; filled in the transaction that completes an audit; earlier audits brought in by a client administrator | **PASS** |
| Between audits | Progress, proposed date with a decision, treatment declared done or resumed, owner, plan and date; append-only history | **PASS** |
| Accepted risks | Reminders 30 and 7 days before the review date, then "acceptance expired"; running audits too, with the lead | **PASS** |
| Next audit | Sharing, withdrawing, taking over as an unrated risk, new assessment on the same entry, unused shares listed | **PASS** |
| Change over time | Level in each audit, methodology change marked, "same risk" mark with undo | **PASS** |
| Reports | "Risk register" template version 3; the client's list as an HTML record (RO/EN) | **PASS** |
| Notifications, dashboards | Eight kinds, four client counters, `client-risks-daily` | **PASS** |
| UI (RO/EN) | "Risks" for the client; "From earlier audits" in the audit; open risks shown before completion | **PASS** |
| DB / API | Migration `0019`: upgrade, `alembic check`, downgrade to 0018 and re-upgrade on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §34, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R60 closed, R79–R81), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.14.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **Report template version 3**, not 2: version 2 has existed since Sprint 10.
- **A closed risk** enters the list only when it answers an existing entry, which is then
  closed. A risk closed in its first audit has nothing left to follow.
- **A risk taken over and left unrated** changes nothing: its entry keeps the last level.
- **The team's view freezes** when its audit ends: it keeps what it saw then.
- **Another firm's level** is shown to the new team with its date only, without the firm, the
  audit or the methodology.
- **"Same risk":** the entry kept has to be the one assessed most recently, otherwise the
  list would show an old level. Entries of the same audit cannot be marked, nor entries
  shared with a running audit.
- **Defects found and fixed on the way:**
  - closing a risk that was never rated failed with an internal error since Sprint 09; it now
    gets a clear refusal (422 `risk.rating_required`), and the page no longer offers it;
  - a change to an audit risk could pass while the audit was being completed; the audit's
    status is now read again under lock.
- **One existing test changed, not weakened:** `test_risks.py` expects the new current
  version of the report template. The older versions are still compared.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_client_risks.py` (what enters, roles, no level from the client, two audits, two firms, isolation, "same risk", acceptances, reminders, report, record, database rules, log) | **PASS** 20/20 |
| `tests/test_client_risk_concurrency.py` (completion, import, sharing and taking over at once; two updates) | **PASS** 2/2 |
| Full backend suite (four parallel parts, one database each) | **PASS** 987 passed, 52 skipped (CI, with S3, ClamAV, Vault and nginx: 995 passed, 44 skipped, coverage 91%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 36/36 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0019: upgrade, `alembic check`, downgrade 0018, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 166/166 |
| E2E `client-risks.spec.ts` (whole cycle over two audits and two firms, both client roles, outsider refused) | **PASS** 4/4 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 100/100 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52060814405 | `b4c8163` | all jobs green: API **PASS** (995 passed, 44 skipped, coverage 91%; concurrency 36/36), Keycloak **PASS** 3/3, E2E **PASS** 100/100 with PDF/A validation, web, agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Risks written by the client without an audit, quantitative analysis, following findings and vulnerabilities after an audit | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Client declarations that are not true (R79), risks not shown to the next team (R80), registers never shared (R81) | mitigated or accepted | `docs/RISK_REGISTER.md` |
| Upgrade of the pilot to `0019` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
