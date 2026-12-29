# Sprint 16 — Following findings and vulnerabilities after an audit (R86)

**Starting point:** commit `9a305d8` (proposal `SPRINT_16_PROPOSAL.md`), approved by the
user ("Aprob Sprint 16") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 16") after CI runs 52526117735 on
`7c5d59d` and 52532805271 on `79b76b7` finished with all jobs green.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | How problems enter the list | By themselves, when an audit is completed |
| Q2 | Who may say "verified" | Only an audit team, with evidence; the client declares |
| Q3 | May the original team verify after its audit | Yes; it sees progress only on its own audit's problems |
| Q4 | The same problem found by another firm | One entry for the client; neither firm is told of the other |
| Q5 | Completing with problems still open | Allowed; the list is shown first |
| Q6 | Files uploaded by the client | Allowed, scanned; a team sees them only for entries it can see |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Ended audits (R86) | Every write inside a completed or cancelled audit is refused, except a short list with a reason for each; the page no longer offers the review | **PASS** |
| Client's list | `REM-nnn`, findings and vulnerabilities together; filled in the transaction that completes an audit; earlier audits brought in by a client administrator; identical problems are one entry | **PASS** |
| Between audits | Owner, plan, due date, progress, proposed date, scanned files, fix declared "not verified"; the vulnerability page of the old audit writes the same record; append-only history | **PASS** |
| Verification | By the original team after its audit and by the team of a running audit, with evidence; "fixed" closes, a later audit that confirms the problem reopens, "not seen" changes nothing | **PASS** |
| Known CVE | KEV told once with a link; CVSS then and now; the priority does not change; matches of completed audits are not marked for review | **PASS** |
| Accepted vulnerabilities | An acceptance that ends reopens the entry; reminders lead to a page where something can be done | **PASS** |
| Before completion | What stays unfixed and what was shared and not verified, for the lead and the reviewer | **PASS** |
| Reports | "Technical" template version 3; the client's list as an HTML record (RO/EN) | **PASS** |
| Notifications, dashboards | Nine kinds, four client counters, `client-fixes-daily` | **PASS** |
| UI (RO/EN) | "To fix" for the client; "From earlier audits" in the audit; optional link to a `CRK` risk | **PASS** |
| DB / API | Migration `0021`: upgrade, `alembic check`, downgrade to 0020 and re-upgrade on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §36, `docs/REPORT_TEMPLATES.md`, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R86 closed, R87–R90), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.16.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **The freeze is wider than the reported defect.** It covers every write under an audit, not
  only the review of findings. What still works is in `app/api/frozen.py`, with the reason.
- **Results that arrive late.** If an agent sends results after the audit ended, they are kept
  as incomplete evidence, create no finding, and the task is blocked.
- **Vulnerabilities of an earlier audit are verified by a retest** on their own page, as
  before. In a completed audit the result "fixed" now needs evidence newer than the audit.
- **Two installations of one product** on the same server, in one audit, are one entry. It is
  declared or verified only when all of them are.
- **What the original team sees stops** when another audit finds the same problem again: what
  follows belongs to that audit.
- **Overdue notices** for vulnerabilities in the list go to the client. The lead of the
  completed audit no longer gets them.
- **The same server registered as two assets gives two entries** (R89). The platform does not
  merge similar problems.
- **Defects found and fixed on the way:** a verification recorded early in an audit could hide,
  in that team's view, that the audit itself found the problem later.
- **Existing tests changed, not weakened:** `test_reports.py` and `test_contestations.py`
  expect the new current version of the technical template, and version 2 is still rendered
  and compared; `test_dashboards_volume.py` now also holds 5 000 problems to fix.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_frozen_audits.py` (every write endpoint on a completed and a cancelled audit; exceptions exist and have a reason; outsiders get 404; late results) | **PASS** 6/6 |
| `tests/test_client_fixes.py` (what enters, identity, roles, no verification by the client, two audits, two firms, KEV, acceptances, files, reminders, report, record, retention, database rules) | **PASS** 27/27 |
| `tests/test_client_fix_concurrency.py` | **PASS** 2/2 |
| Full backend suite (four parallel parts, one database each) | **PASS** 1061 passed, 56 skipped (CI, with S3, ClamAV, Vault and nginx: 1069 passed, 48 skipped, coverage 92%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 39/39 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0021: upgrade, `alembic check`, downgrade 0020, re-upgrade | **PASS** |
| Dashboards at volume (200 audits, 20 000 tasks and findings, 5 000 risks, 5 000 problems) | client: median 83 ms, 27 queries; the number of queries does not grow with the data: **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 187/187 |
| E2E `client-fixes.spec.ts` (whole cycle over two audits and two firms, both roles, outsider refused, accessibility of the new pages in both languages) | **PASS** 5/5 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 126/126 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52526117735 | `7c5d59d` | all jobs green: API **PASS** (1069 passed, 48 skipped, coverage 92%; concurrency 39/39), Keycloak **PASS**, E2E **PASS** 126/126 with PDF/A validation, web, agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Scans outside an audit, automatic verification, merging of similar problems, problems written by the client, tickets in other systems | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| False declarations (R87), problems not shown to the next team (R88), duplicate entries (R89), verification by the original team alone (R90) | mitigated or accepted | `docs/RISK_REGISTER.md` |
| Upgrade of the pilot to `0021` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
