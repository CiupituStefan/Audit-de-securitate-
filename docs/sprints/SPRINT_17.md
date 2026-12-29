# Sprint 17 — Compliance that can be proven and followed (R91, R92)

**Starting point:** commit `ac487ad` (proposal `SPRINT_17_PROPOSAL.md`), approved by the
user ("Aprob Sprint 17") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 17") after CI run 52601996650 on
`a59cf3a` finished with all jobs green. The later commits change documentation only.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | When non-compliances reach the client's list | When the audit is completed and the report that contains them is published, whichever comes last |
| Q2 | "Compliant" without a source | Refused by the API and by the database; a written observation counts as a source |
| Q3 | Scope with a framework that has no list | Allowed, with a warning for the lead and the client; the report says it was not assessed |
| Q4 | Who may use a client's own list | Only an audit to which a client administrator offered it |
| Q5 | Where non-compliances are followed | In the existing list "To fix" (`REM-nnn`) |
| Q6 | Completing with controls not assessed | Allowed; the list is shown first |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Framework without controls (R91) | Named to the lead and the client in the scope, on the team's page, before completion and in the report, with the reason | **PASS** |
| Own lists of controls | Import from CSV or JSON with a preview, versions, source, licence statement, review, export; offers of a client's list, audit by audit; the first assessment fixes the list | **PASS** |
| Sources of a conclusion (R92) | Technical evidence, accepted document, reviewed answer or written observation, chosen from lists; a source that is no longer valid is marked; earlier assessments say "no source recorded" | **PASS** |
| Team's pages | One page per framework (progress, seven filters, search, several controls "not applicable" at once) and one per control (form, sources, linked documents and answers, history, related controls) | **PASS** |
| Before completion | Not assessed, without a source, with invalid sources, non-compliances and whether they are published | **PASS** |
| Following non-compliances | Third kind in the client's list; everything of Sprint 16 applies; the next team sees what was shared next to the control and may record its new assessment as the verification | **PASS** |
| Client's page "Compliance" | Published conclusions, audits side by side, versions apart, no score | **PASS** |
| Reports | "Compliance" template version 5 | **PASS** |
| DB / API | Migration `0022`: upgrade, `alembic check`, downgrade to 0021 and re-upgrade, twice, on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §37, `docs/REPORT_TEMPLATES.md`, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R91 and R92 closed, R93–R97), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.17.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **The list of an audit cannot be changed** after the first assessment, not even when it was
  the wrong one. The proposal said only that a newer version does not change it by itself.
- **A rejected list** is not offered to new audits. An audit that already uses it keeps it, and
  the report shows the review status.
- **The same control in two versions** of a known framework is one entry in the client's list
  (R96). For an organisation's own framework the owner of the list also counts, so two
  organisations that use the same name are not mixed.
- **Earlier audits** are not brought into the client's list by the upgrade. A client
  administrator does it, as in Sprint 16.
- **Publishing after completion** of an audit older than Sprint 16 brings in only its
  non-compliances; its technical problems still wait for the client.
- **Not reached by own lists:** questionnaire templates, controls of a risk and document links
  still know only the platform's lists.
- **Identifiers** of up to 60 characters are accepted by the older JSON API; the assessment
  accepts 40. The new import refuses longer ones.
- **An existing database rule was replaced.** The trigger of migration `0009` accepted only
  the client's lists. It now accepts the platform's list or the one fixed for the audit.
- **Defects of this sprint found by the E2E suite and fixed before the first commit:** a
  circular import that stopped the offline import of vulnerability feeds (now refused by
  `tests/test_import_order.py`); a compliance report that could not be generated when a list was
  declared incomplete without saying what is missing; check boxes of the sources too close to
  each other (WCAG 2.2, target size).
- **Existing tests changed, not weakened:** assessments in `test_compliance_catalogs.py`,
  `test_reports.py`, `test_risks.py`, `risks.spec.ts` and `reports.spec.ts` now give the
  recommendation and the source that are required; `test_risks.py` and `test_questionnaires.py`
  expect the new current version of the compliance template.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_compliance_following.py` (import with hostile files, isolation of lists, every rule on sources, what enters the client's list and when, the cycle over several audits, reports made before this sprint, report version 5) | **PASS** 18/18 |
| `tests/test_compliance_concurrency.py` (publication against completion, two lists and two assessments at once, the database rule at commit) | **PASS** 3/3 |
| `tests/test_import_order.py` | **PASS** 1/1 |
| Full backend suite (four parallel parts, one database each) | **PASS** 1082 passed, 59 skipped (CI, with S3, ClamAV, Vault and nginx: 1090 passed, 51 skipped, coverage 92%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 42/42 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0022: upgrade, `alembic check`, downgrade 0021, re-upgrade | **PASS** |
| Dashboards at volume (the data set of Sprint 16) | client: median 69 ms, 27 queries: **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 204/204 |
| E2E `compliance.spec.ts` (whole cycle over two audits, both roles, own lists, outsiders refused, accessibility of the new pages in both languages) | **PASS** 7/7 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 133/133 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52601996650 | `a59cf3a` | all jobs green: API **PASS** (1090 passed, 51 skipped, coverage 92%; concurrency 42/42), Keycloak **PASS** 3/3, E2E **PASS** 133/133 with PDF/A validation, web (Vitest 204/204), agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Lists of controls for DORA, PCI DSS, SOC 2; texts of ISO and CIS | **NOT IMPLEMENTED** | need a licence or a qualified person (proposal §3) |
| Score, certification, automatic conclusions, contestation of a compliance conclusion, signed statement of applicability | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Right to use an imported list (R93), observation as the only source (R94), source lost after publication (R95), identifiers reused between versions (R96), report not published (R97) | mitigated or accepted | `docs/RISK_REGISTER.md` |
| Upgrade of the pilot to `0022` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
