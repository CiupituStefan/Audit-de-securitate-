# Sprint 09 — Organisational risk register

**Starting point:** commit `a98dd94` (proposal `SPRINT_09_PROPOSAL.md`), approved by the
user ("Aprob Sprint 09") with the default answers Q1–Q5. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 09") after CI run 51630359718 on `ebc2e48` (all jobs green).

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Who authors methodologies | Provider organisation administrators and lead auditors (`risk:manage` at organisation level; AUDITOR and COMPLIANCE_SPECIALIST only through an effective team role, inside an audit) |
| Q2 | Starter methodology | One synthetic 5×5 methodology (likelihood and impact scales RO/EN, a monotonic matrix, 5 impact categories, threshold "medium"), written for this platform; it reproduces no standard's text |
| Q3 | Who accepts a residual risk | The client owner of the risk asks. At or below the threshold it is recorded at once; above it, only an independent team reviewer (not the lead auditor) approves or rejects (four eyes) |
| Q4 | Register scope | One register per audit |
| Q5 | R50, R51, R55 | Unchanged |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| §2.1 Methodology | Versioned methodologies; definition JSONB in a closed grammar (3–5 levels per scale, RO/EN labels, matrix of low / medium / high / critical that never decreases to the right or upwards, 1–12 categories, acceptance threshold); DRAFT → PUBLISHED → RETIRED; publication computes the SHA-256 of the canonical JSON and is frozen by the service and the trigger `risk_methodology_version_guard`; new version copied from the latest; archive; append-only history | **PASS** |
| §2.2 Register in an audit | One register per audit on a frozen published version; risks `RSK-nnn` (advisory lock, `Idempotency-Key`); inherent and residual ratings whose level is read from the matrix, every rating appended to `risk_ratings`; status workflow with preconditions (plan, owner, due date, residual, closing reason); sources as links with a frozen label (confirmed vulnerabilities and findings, compliance gaps, reviewed answers) plus suggestions; four-eyes acceptance; append-only history | **PASS** |
| §2.3 Client side | Register visible once shared, assessed risks only; comments from any client member; treatment proposals, progress and acceptance requests from the owner only; the team applies or declines; no internal data (ratings history, rationales, history, internal notes, compliance and answer sources, reviewer identity) | **PASS** |
| §2.4 Reports and dashboards | Snapshot key `risk_register`; new report kind `risk_register` (template v1: methodology, inherent and residual heat maps as tables, risks, treatment, disclaimer) in RO/EN, HTML and PDF/A; compliance template v3 = v2 plus a risk summary (v1 and v2 unchanged); counters for the lead (open, high / critical, overdue treatments), the reviewer (acceptances to approve) and the client (risks owned); treatment due-date reminders in `operations-maintenance`; five notification kinds | **PASS** |
| §2.5 Security | Nothing automatic (tested); tenant isolation 404; server-side RBAC; four eyes in the service and the database; text rendered as text; optimistic versions; concurrency tested | **PASS** |
| §2.6 UI (RO/EN) | `/app/risk-methodologies` library and editor (labels, matrix cell editor with a monotonicity check, threshold, publish, new version, retire); audit tab "Risks" (create and share the register, heat maps, risk list, risk panel with edit, rating with a matrix preview, status, sources from suggestions, acceptance and reviewer decision, client updates, history); dashboard labels | **PASS** |
| §2.7 DB / API | Migration `0014` (upgrade, `alembic check`, downgrade to 0013 and re-upgrade verified on a scratch database); endpoints in `docs/API.md` | **PASS** |
| §2.8 Tests | see §4 | **PASS** |
| §2.9 Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/OPERATIONS.md` §29, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R57–R60), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.9.0] | **PASS** |

## 3. Changes outside the new module

- `app/core/rbac.py`: `risk:manage` (provider, team-gated; LEAD_AUDITOR at organisation
  level; team roles lead auditor, auditor, compliance specialist), `risk:approve`
  (granted only to the team REVIEWER by `engagement_access`, never to the lead, the
  same rule as `audit:review`; the team-role matrix is unchanged), `risk:respond`
  (client administrator and client user).
- `AuditPermissions`: UI hints `manage_risks`, `approve_risks`, `respond_risks`.
- `GET /audits/{id}/client-contacts`: also for `risk:manage` (to name an owner);
  provider side only, as before.
- Reports: `ReportKind.RISK_REGISTER`; compliance template `("compliance", 3)` is now
  current.
- `operations-maintenance`: step 4b, risk treatment reminders (`risk_treatments_due`).
- Web: the audit tabs gain "Risks"; navigation gains "Risk methodologies" for provider
  administrators and lead auditors; report kind `risk_register`.
- **One existing assertion was updated, not weakened:**
  `tests/test_questionnaires.py::test_report_snapshot_keeps_client_information_apart_and_escapes_it`
  pinned the current compliance template to v2. It now asserts v3, and also that v3
  keeps every v2 section, `client_information` included (the only addition is
  `risk_summary`). No test was deleted or skipped.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_risks.py` (grammar and lookup, methodology freeze and DB trigger, full cycle with four eyes, acceptance within the threshold and withdrawal, compliance and vulnerability sources that change nothing, isolation, permissions and team gating, idempotency and stale versions, report sections and escaping, reminders and dashboards) | **PASS** 11/11 |
| `tests/test_risk_concurrency.py` (`CA_RUN_CONCURRENCY=1`; one register per audit, distinct numbers, one rating per version, one pending acceptance, one decision between two reviewers) | **PASS** 2/2; added to CI |
| Full backend suite (with coverage, as in CI) | **PASS** 824 passed, 31 skipped; coverage 90% |
| Concurrency suites together (report, operations, questionnaires, risks) | **PASS** 20/20 |
| ruff, ruff format, mypy | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 103/103 (matrix lookup cases shared with the backend; components) |
| E2E `risks.spec.ts` (methodology from the starter → publish; register; risk with hostile text; rating; plan; compliance-gap source; share; client comment and proposal applied by the lead; acceptance above the threshold refused for the lead, approved by the reviewer; report with the heat map; outsider 404) | **PASS** 4/4 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 75/75 |

**E2E source.** The E2E links a compliance gap, not a vulnerability: a confirmed
vulnerability needs the NVD fixture correlation, already covered in E2E by
`vuln.spec.ts`. Linking a confirmed vulnerability is tested in the backend
(`test_confirmed_vulnerability_is_a_source_and_suggestion_only`).

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| R57: review of the starter methodology by a qualified person | **NOT EXECUTED** | needs a qualified risk professional |
| Cross-audit register (R60), quantitative analysis | **NOT IMPLEMENTED** | out of scope (Q4, proposal §3) |
| R50, R51, R55 | unchanged | product decisions (Q5) |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
