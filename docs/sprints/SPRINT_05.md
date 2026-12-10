# Sprint 05 — Vulnerability Intelligence & Risk Assessment Engine

Branch `claude/awesome-feynman-8tq4ej`. Commits: `a2d6195` (API, risk engine, workflow,
first web pages) and the follow-up commit with the remaining pages, tests and
documentation. Sprint 06 was not started. **The product is not production-ready.**

Legend: **PASS** = implemented and covered by automated tests; **INCOMPLETE** =
partially implemented, limit stated; **NOT IMPLEMENTED**.

Module documentation: `docs/VULNERABILITY_INTELLIGENCE.md`; risk model:
`docs/RISK_SCORING_METHODOLOGY.md`; sources: `docs/CVE_DATA_SOURCES.md`.

## 1. Scope delivered

| Area | Status | Notes |
|---|---|---|
| NVD CVE API 2.0 collector (incremental, bounded paging, optional key, backoff) | PASS | fixtures + opt-in live test |
| CISA KEV collector (added / updated / removed, raw entry kept) | PASS | removal recorded, CVE kept |
| FIRST EPSS collector (batches, date, percentile, history) | PASS | |
| Run provenance, freshness per source, history of important changes | PASS | freshness counts only dataset-wide runs |
| Offline import NVD / KEV file (`vuln-import`) | PASS | used by the e2e stack |
| Offline import EPSS file | NOT IMPLEMENTED | |
| CVSS v3.1 / v4.0 validation and recomputation, UNKNOWN when missing | PASS | v2 kept as source data only |
| CVSS environmental / temporal metrics | NOT IMPLEMENTED | model uses base + own factors |
| Asset business context with history, software inventory with source/verification | PASS | |
| Software inventory collected by the local agent | NOT IMPLEMENTED | scanner banner → POTENTIAL only |
| Correlation `cpe-version-rule/1`, six classes, evidence, confidence | PASS | never auto-confirms |
| Link to existing technical findings (manual, auditor) | PASS | no text-similarity linking |
| Risk model `cyberaudit-risk/1` (versioned, explainable, reproducible) | PASS | internal, not a standard; not calibrated (R18) |
| Auditor workflow, review queue, decisions with justification, reopen | PASS | |
| Remediation, client progress, retest with evidence, closing | PASS | version change never closes |
| Exceptions with four-eyes approval, expiry, review reminders, revoke | PASS | API + DB constraint |
| Evidence documents with antivirus quarantine | PASS | |
| Notifications (5 kinds) | PASS | |
| Web pages A–G, RO default + EN | PASS | e2e against the real stack |
| Report integration | NOT IMPLEMENTED | no report changed; later sprint |
| Phase-1 module catalogue (`src/lib/modules.ts`) still lists vulnerabilities / risk as "planned" | INCOMPLETE | existing unit test `roles.test.ts` requires it; not edited (rule: no existing test changes) |

## 2. Decisions

- False positive is an auditor decision (`finding:review`) with justification and a
  reopen path, not an exception type.
- Exceptions are approved only by a client user with `vuln:exception_approve` who is
  not the requester; a risk acceptance never lowers the score. An active compensating
  control applies the documented factor ×0.8.
- Fix availability is informational only; it does not change the score.
- A COMPLETED audit freezes correlation, decisions and assessments; remediation and
  retests continue.
- External feeds are off by default (`CA_VULN_FEEDS_ENABLED=false`); deterministic tests
  use versioned fixtures captured from the official APIs (`apps/api/tests/fixtures/vuln`),
  served through an in-process HTTP transport so the real parsers and HTTP client run.
  Reason for not calling the services in CI: availability and rate limits of third-party
  services; real calls are in the separate opt-in suite `tests/test_vuln_live.py`.

## 3. Correlation examples (from the tests)

| Software on the asset | CVE | Class | Why |
|---|---|---|---|
| Apache HTTP Server 2.4.49, CPE and version verified by auditor | CVE-2021-41773 | CONFIRMED_MATCH (status DETECTED, still needs auditor confirmation) | exact CPE, version inside the range |
| Same, client document | CVE-2021-41773 | POTENTIAL_MATCH | declared data never confirms |
| Apache HTTP Server `2.4` | CVE-2021-41773 | VERSION_AMBIGUOUS → REQUIRES_REVIEW | incomplete version |
| `2.4.49-1ubuntu1` | CVE-2021-41773 | VERSION_AMBIGUOUS | distribution back-ports possible |
| 2.4.50 / 2.4.58 | CVE-2021-41773 | NOT_AFFECTED (no match created) | precise version outside the range |
| version missing | CVE-2021-41773 | INSUFFICIENT_EVIDENCE | |
| product `httpd` without CPE | CVE-2021-41773 | none | similar name is never a match |
| vendor/product exact, no CPE | CVE-2021-41773 | POTENTIAL_MATCH | `vendor_product_exact` |
| log4j 2.14.1 / 2.17.1 / 2.0-beta9 | CVE-2021-44228 | CONFIRMED / NOT_AFFECTED / VERSION_AMBIGUOUS | pre-releases not compared |
| Siemens firmware in a conditional (AND) configuration | CVE-2021-44228 | REQUIRES_REVIEW | platform condition cannot be evaluated |

## 4. Tests

Results of the final runs are listed in §6.

- `apps/api/tests/test_vuln_engine.py` — matching rule, version helpers, risk engine
  factors, reproducibility, model validation, migration seed = model v1, the documented
  methodology examples.
- `apps/api/tests/test_vuln_feeds.py` — NVD paging / windows / errors / rate limit /
  key header not persisted, envelope validation, CVSS parsing, KEV add/update/remove, EPSS,
  history, freshness, file import provenance and refusals.
- `apps/api/tests/test_vuln_workflow.py` — correlation, decisions, client visibility,
  full lifecycle, failed retest, version change never closes, priority override,
  exceptions (four-eyes in API and DB, validation, expiry), cross-tenant 404, ID
  manipulation, RBAC, evidence access, append-only assessments, tenant field rejected,
  admin-only sync, risk model versioning, dashboard incompleteness, audit log,
  rejected CVE.
- `apps/api/tests/test_vuln_live.py` — real NVD, KEV and EPSS (opt-in,
  `CA_TEST_LIVE_FEEDS=1`; not in CI). Last run 2026-12-10: 3 passed.
- `apps/web/tests/unit/vuln.test.ts` — display helpers: a missing CVSS is never shown
  as 0, EPSS as percentage or unknown, CVE id validation, justification parameters
  rendered without invented values.
- `apps/web/tests/e2e/vuln.spec.ts` — 7 browser tests against the real API and
  database: catalogue and provenance; client software → correlation POTENTIAL, client
  sees nothing; confirm + assessment; four-eyes exception; remediation → evidence upload
  → retest → close with timeline; EN + organisation dashboard marked incomplete;
  outsider gets not-found pages and API 404.

## 5. Security constraints respected

No scan, exploit, brute force or intrusive verification; Greenbone disabled; ZAP off by
default and not used here; no invented CVE data (fixtures are verbatim official
responses, see the fixture README); no automatic confirmation; no report modified;
existing controls unchanged. R1 (HSM/KMS), R4 (ZAP API key in its log), R7 (agent on an
independent VM) and R8 (production deployment) remain **open** (`docs/RISK_REGISTER.md`);
new risks R16–R21.

## 6. Final verification runs

Executed on 2026-12-10 in the development container (PostgreSQL 17, Redis, fake clamd
for the web e2e stack), before the final commit:

| Check | Result |
|---|---|
| API `ruff check .` / `ruff format --check .` / `mypy app` | clean / 139 files formatted / no issues in 103 files |
| API `pytest --cov=app` | **304 passed, 8 skipped** (5 S3 tests without `CA_TEST_S3_ENDPOINT`, 3 opt-in live feed tests), coverage **90 %** |
| `alembic upgrade head && alembic check` on an empty database | 0004 → 0005 applied; no new upgrade operations |
| Live feeds (`CA_TEST_LIVE_FEEDS=1`, real NVD / KEV / EPSS) | 3 passed (earlier the same day; not in CI) |
| Agent `pytest` | 98 passed, 8 skipped (ZAP tests without a local ZAP; real ZAP runs in CI) |
| Web `lint` / `typecheck` / `vitest` / `build` | clean / clean / 26 passed / built |
| Web Playwright (real API + database) | **33 passed** (7 of them Sprint 05) |

CI results for the pushed commit are checked on GitHub Actions (see the final report).

## 7. Verdict

**ACCEPTED CONDITIONALLY**: the conditions are the NOT IMPLEMENTED / INCOMPLETE items in §1,
the uncalibrated risk model (R18), and the open platform risks R1, R4, R7, R8. Not
production-ready.
