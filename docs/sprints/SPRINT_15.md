# Sprint 15 — Declared security gaps of the web application

**Starting point:** commit `86535cb` (proposal `SPRINT_15_PROPOSAL.md`), approved by the
user ("Aprob Sprint 15") with the default answers Q1–Q5. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched; the pilot's encryption key was not replaced.
- The product is **not production-ready**.
- **No accessibility conformity is claimed.**

**Acceptance:** accepted by the user ("Accept Sprint 15") after CI runs 52125370424 on
`a6e6586` and 52129371278 on `6e54140` finished with all jobs green.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Enforced policy or only reports | Enforced; `CSP_REPORT_ONLY` for an investigation, visible to the platform administrator |
| Q2 | Inline styles | Allowed, declared as a limitation (R82) |
| Q3 | Who starts the re-encryption | A person with access to the server, by command |
| Q4 | Accessibility level | WCAG 2.2, A and AA, automated only |
| Q5 | Volume | 200 audits, 20 000 tasks and findings, 5 000 client risks |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Page policy | Nonce per request on every page, error pages and "not found" included; no `unsafe-inline` or `unsafe-eval` for scripts; reports limited and logged without personal data; report-only switch | **PASS** |
| Key replacement | Earlier keys that only decrypt; `crypto-status`, `crypto-reencrypt`; interrupted and repeated runs; procedures for a planned replacement and for a leaked key | **PASS** (test data) |
| Accessibility | Problems fixed; axe over every kind of page each role can reach, in both languages; keyboard check of sign-in, menu and a form (the interface has no dialogs of its own; confirmations are the browser's) | **PASS** (automated rules only) |
| Dashboards (R53) | Measured before and after; queries that ran once per audit replaced; limit on the number of queries | **PASS** |
| Rules kept by tests | Write endpoint without a rate limit; page or file answer without a policy; report section without a name in the interface | **PASS** |
| DB | Migration `0020`, one trigger function: upgrade, `alembic check`, downgrade to 0019 and re-upgrade on a scratch database | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §35, `SECURITY.md`, `docs/RISK_REGISTER.md` (R53 mitigated, R82–R85), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.15.0]. User guides: no change needed | **PASS** |

## 3. Deviations from the proposal and things to know

- **Key replacement with several processes** needs one more step than proposed: first every
  process must be able to read the new key, then the key is switched (`docs/OPERATIONS.md`
  §35.2). Otherwise a process not yet restarted could not read a value written by another.
- **Accessibility goes further than "the main pages":** the check follows the links each role
  can reach and opens one page of each kind. Up to 62 kinds for one role. Pages that nothing
  links to, and states that need a click (an open form, an error message), are covered only
  where a test opens them; closed sections are opened before the check. The signed-in
  pages are checked at desktop width; the public ones also at 375 px.
- **The checks change the look a little:** darker warning, success and error colours, and
  underlined links inside texts.
- **A new development dependency:** `@axe-core/playwright` (MPL-2.0), used only by tests.
- **Defects found and fixed on the way:**
  - `DELETE /auth/sso/link` had no rate limit;
  - the report form showed raw keys instead of the names of nine sections added since
    Sprint 08;
  - an address that does not exist showed an untranslated page;
  - the raw evidence of a vulnerability could not be scrolled by keyboard.
- **No existing test was removed or weakened.** `test_risks.py`, the E2E specs and the others
  got additions only.

## 4. Cost of the page policy

A nonce must not repeat, so the public pages can no longer be generated at build time.
Measured on the first page (`/ro`), 400 requests, 8 at once, client and server on the same
4-core machine, production build:

| | Before (generated at build) | After (per request) |
|---|---|---|
| Median | 43–47 ms | 145–168 ms |
| 95th percentile | 58–74 ms | 193–224 ms |
| Pages per second | about 170–186 | about 48–53 |

Pages for signed-in people were already generated per request. See R83.

## 5. Dashboards at the declared volume

200 audits, 10 000 tasks, 10 000 findings, 5 000 client risks, 1 000 vulnerabilities with
remediations, 200 contestations, all visible to the same lead, reviewer and client: the worst
case. One request at a time, seven per dashboard, API and PostgreSQL 16 on the same 4-core
machine, through the test client (no network, no web page).

| Dashboard | Median before | Queries before | Median after | Queries after |
|---|---|---|---|---|
| Client | 517 ms | 426 | 88 ms | 26 |
| Lead auditor | 353 ms | 221 | 74 ms | 22 |
| Reviewer | 147 ms | 210 | 31 ms | 10 |
| Platform | 36 ms | 16 | 27 ms | 16 |

The number of queries no longer depends on the number of audits. Not measured: many people at
once, a separate database server, the pilot's machine.

## 6. Tests

| Check | Result |
|---|---|
| `tests/test_encryption_rotation.py` (two keys, interrupted and repeated run, wrong key, trigger rules, commands) | **PASS** 12/12 |
| `tests/test_encryption_concurrency.py` (two replacements at once while six people sign in and six enrol) | **PASS** 1/1 |
| `tests/test_csp_reports.py` (size, limits, nothing personal in the log) | **PASS** 13/13 |
| `tests/test_route_guards.py` (every write endpoint, every answer) | **PASS** |
| `tests/test_dashboards_volume.py` (constant number of queries, right figures; the measurement runs on request) | **PASS** |
| Full backend suite (four parallel parts, one database each) | **PASS** 1025 passed, 54 skipped (CI, with S3, ClamAV, Vault and nginx: 1033 passed, 46 skipped, coverage 91%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 37/37 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0020: upgrade, `alembic check`, downgrade 0019, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 173/173 |
| Full E2E suite with the enforced policy (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 121/121, no violation of the policy |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52122797254 | `aab3466` | API **PASS** (1033 passed, 46 skipped; concurrency 37/37), Keycloak, web, agent, Docker builds and release images **PASS**; E2E cancelled by the next push |
| 52125370424 | `a6e6586` | all jobs green: API **PASS**, Keycloak **PASS**, E2E **PASS** 121/121 with PDF/A validation, web, agent, Docker builds and release images **PASS** |

## 7. Still open

| Item | Status | Reason |
|---|---|---|
| Inline styles in the page policy (R82) | accepted | Q2 |
| Request limit at the edge for public pages (R83) | open | deployment decision; `docs/RISK_REGISTER.md` |
| KMS or HSM; re-encrypting stored documents with a new storage key | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Accessibility audit by a specialist (R85), penetration test by a third party | **NOT EXECUTED** | need external people |
| Replacing the pilot's encryption key, upgrade of the pilot to `0020` | **NOT EXECUTED** | the pilot was not started or changed |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| R50, R55, R57, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
| Pilot certificates of `vault-2` and `vault-3` (**2027-02-11**) and the internal CA (**2027-03-12**, R37) | **NOT EXECUTED** | need the people who hold the Vault keys; `docs/OPERATIONS.md` §25.4 |
