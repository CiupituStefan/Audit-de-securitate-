# Sprint 11 — Formal contestation of findings (R51)

**Starting point:** commit `020f603` (proposal `SPRINT_11_PROPOSAL.md`), approved by the
user ("Aprob Sprint 11") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 11") after CI run 51951371793 on `c7782f9` (all jobs green).

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Who may contest | Client administrators; the owner of a vulnerability's remediation, for that vulnerability |
| Q2 | Due dates | Response within 10 days, decision within 5 days after it; the lead extends each once (at most 30 days, with a reason); nothing happens automatically when a date passes |
| Q3 | Who decides | An independent team reviewer: never the lead, the person who confirmed the item or the responder. No appeal in the platform |
| Q4 | Reports | Approval refused while a contestation is open; contestations listed in the new template versions |
| Q5 | Effect | Remediation continues; an upheld outcome goes through the existing services |
| Q6 | R50, R55, R57, R60 | Unchanged |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Contestations | `CTS-nnn` per audit on confirmed findings and vulnerabilities; six grounds; immutable statement; evidence as scanned files or library versions; one request for more evidence; withdrawal; one open per item | **PASS** |
| Response and decision | Team response (final); reviewer decision upheld / partially upheld / dismissed with exactly one change when upheld: rejected (false positive or out of scope), lower severity, lower remediation priority, exception request | **PASS** |
| Due dates, reminders, dashboards | Reminders from two days before a date, the lead once it has passed; lead, reviewer and client counters; eight notification kinds | **PASS** |
| Reports | Approval gate at request and at completion; a version older than a contestation change must be regenerated; snapshot key `contestations`; technical and executive templates v2 | **PASS** |
| Security | Isolation 404; server-side RBAC; four eyes in the service and the database; append-only history; closed rows frozen; client never sees names or internal notes | **PASS** |
| UI (RO/EN) | "Contest" on findings and vulnerabilities; audit tab "Contestations" with the list and a page per contestation; decision form; badges on findings, vulnerabilities and risk sources; dashboard and notification labels | **PASS** |
| DB / API | Migration `0016`: upgrade, `alembic check`, downgrade to 0015 and re-upgrade verified on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/OPERATIONS.md` §31, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R51 closed, R65–R67), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.11.0] | **PASS** |

## 3. Deviations from the proposal and changes outside the module

- **"Out of scope" has no status of its own.** It is recorded as its own kind of change
  and applied as REJECTED (finding) or FALSE_POSITIVE (vulnerability).
- **Rejection after remediation started.** An upheld contestation may reject an item from
  any client-visible status, because remediation continues meanwhile. Ordinary review
  transitions are unchanged. If the team already rejected the item, the decision is
  recorded without a transition.
- **Lower priority** changes the remediation priority directly (the reviewer's reasoned
  choice). The risk score is not recomputed. It needs an existing remediation.
- **Technical findings have no remediation record**, so only client administrators may
  contest them.
- **The decision is final.** The same item can be contested again only after the team
  reviews it again; a withdrawn contestation may be reopened as a new one.
- **"Report final"** means that the latest version of an executive or technical report is
  approved or later. From then on nothing new can be contested.
- **The team may respond without waiting** for the extra evidence it asked for, so a
  silent client cannot block the flow. The request and the client's answer each restart
  the response date.
- **Completing an audit** is refused while a contestation is open (not in the proposal;
  otherwise it could never be decided).
- **The confirmer is read from the audit log**, because `reviewed_by` moves with later
  reviews.
- **Overdue remediations** no longer count vulnerabilities rejected as false positives.
- **Template version pin (updated, not weakened).** `tests/test_reports.py` pinned the
  technical template at v1 and now asserts v2; the immutability case that forged
  `template_version = 2` now forges `1`, so it still writes a different value. New test:
  each v2 equals v1 plus the contestation section.
- **Existing test made deterministic.** `test_progressive_lockout_and_security_mail` read
  events without `ORDER BY` and failed once in the full run; the query is now ordered and
  the assertion is unchanged.
- **E2E helper moved.** The test agent of `technical.spec.ts` is now in
  `tests/e2e/agent.ts`, shared with the new suite; no test changed.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_contestations.py` (full cycle; dismissed and withdrawn change nothing; rejection under remediation; priority, exception; who may contest, isolation; four eyes; versions, idempotency, evidence; due dates, dashboards; report gate; frozen templates; risk badge; database rules) | **PASS** 12/12 |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`), including `test_contestation_concurrency.py` | **PASS** 23/23 |
| Full backend suite (four parallel parts, one database each) | 845 passed, 1 failed, 34 skipped; the failure was the unordered query of §3, fixed and rerun: **PASS** |
| ruff, ruff format, mypy | **PASS** |
| Migration 0016: upgrade, `alembic check`, downgrade 0015, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 127/127 |
| E2E `contestations.spec.ts` (hostile statement, file and library evidence; the lead responds and cannot decide; the reviewer lowers the severity; a second one blocks the report, is dismissed and changes nothing; a regenerated report is approved; outsider 404) | **PASS** 4/4 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 83/83 |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Appeals; contesting compliance assessments, risk ratings or questionnaire reviews | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| R65 (nobody able to decide), R66 (delay), R67 (no appeal) | accepted | consequences of Q2–Q4; `docs/RISK_REGISTER.md` |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| R50, R55, R57, R60 | unchanged | product decisions (Q6) |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
