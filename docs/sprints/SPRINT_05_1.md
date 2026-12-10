# Sprint 05.1 — Risk Model Validation, Software Inventory & Intelligence Hardening

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 05 (`a2d6195`, `5c1f022`).
Sprint 06 was not started. **The product is not production-ready.**

Legend: **PASS** = implemented and covered by automated tests that were run;
**INCOMPLETE** = partially implemented, limit stated; **NOT IMPLEMENTED**;
**NOT EXECUTED** = exists but was not run in this sprint.

## 1. Scope delivered

| Area | Status | Notes |
|---|---|---|
| R4 — ZAP API key out of logs (secret file, `start-zap.sh`, log check in CI) | PASS | key never on the command line / in the environment; 0 occurrences in logs; ZAP auth kept; ZAP off by default |
| Agent operation `inventory.packages` (dpkg / apk / rpm), local host only, read-only | PASS | 28 agent tests; batches of 1 000; `partial` / `unknown` on unreadable sources |
| Profile `SOFTWARE_INVENTORY_READONLY` (agent-only, server, additional approval) | PASS | same gate as every task; profile misuse refused |
| Windows inventory | NOT IMPLEMENTED | `WindowsInventory` interface only; no PowerShell |
| Ingestion with platform provenance, batch checks, re-collection, retirement | PASS | provenance from the task row, never from the payload |
| Collected rows read-only for the client; provider verification / CPE override | PASS | 403 / 409 guards |
| Matching rule `cpe-version-rule/2` for distribution packages (VERSION_AMBIGUOUS on backport risk) | PASS | explicit map `distro-cpe-map/1` (18 entries) — small (R22) |
| EPSS offline import (API + CLI), validation, history per date, failed import ≠ fresh | PASS | real FIRST file 424 895 rows parsed in 3.2 s; 27 tests |
| CVSS v3.1 temporal / environmental (internal, labelled not-NVD) | PASS | 0 differences vs independent spec implementation on 50 000 vectors |
| CVSS v3.0 / v4.0 / v2 temporal-environmental | INCOMPLETE | refused; v3.0 differs on 98/50 000 vectors by 0.1 |
| Comparison with FIRST's official JavaScript calculator | NOT EXECUTED | running the downloaded calculator was not permitted in this environment |
| Methodological validation: 13 scenarios × models v1 and v2, API + page + test | PASS | **not a calibration**; all 26 results match |
| Risk model `cyberaudit-risk/2` (inactive) — uncertain inputs no longer treated as facts | PASS | v1 unchanged and active; nothing recalculated |
| Auditor verification of compensating controls | PASS | requester cannot verify |
| Module catalogue AVAILABLE / LIMITED / PLANNED / DISABLED | PASS | controlled update of an existing unit test (§3) |
| Web pages A–E (RO default + EN) | PASS | e2e `vuln51.spec.ts` |
| Inventory collection on an independent VM / real client host | NOT EXECUTED | R7 remains open |
| Statistical calibration of the risk model | NOT IMPLEMENTED | no outcome data (R18 open) |

## 2. Decisions

1. **Distribution versions are not upstream versions.** A collected package inside an
   upstream range is VERSION_AMBIGUOUS, never POTENTIAL/CONFIRMED; outside is
   NOT_AFFECTED with *medium* confidence. Unmapped packages are not matched by name.
2. **v2 changes only the handling of uncertain inputs**, not weights or thresholds; each
   change is tied to a scenario (S04, S07, S08, S09, S11, S13) — see
   `docs/RISK_SCORING_METHODOLOGY.md` §7–8. v2 is seeded inactive.
3. **EPSS history is per score date and never rewritten**; an older file never replaces a
   newer current value; a failed file leaves freshness untouched.
4. **Evidence parts.** Inventory results arrive in several signed batches; the evidence
   unique constraint now includes `part`, allowed only for multi-part operations
   (duplicates of other operations: 422 `technical.duplicate_result`).
5. **Catalogue.** Technical audit, vulnerabilities and risk are LIMITED (usable, partial
   scope) — never AVAILABLE; technical audit shows DISABLED when the engine flag is off.

## 3. Changes to existing tests (controlled, explained)

- `apps/web/tests/unit/roles.test.ts`: the test "never claims the audit engines are
  operational" required `technicalAudit`, `vulnerabilities` and `risk` to be *planned*,
  contradicting Sprints 04–05.1 (shipped with tests). Replaced by three assertions:
  unbuilt engines (compliance, AI analysis, reports, signature, questionnaires) are still
  PLANNED; technical audit / vulnerabilities / risk are LIMITED and **not** AVAILABLE;
  only the four states are used and the technical engine becomes DISABLED at runtime
  when its flag is off. No assertion was weakened for the unbuilt engines.
- `apps/api/tests/test_technical.py::test_profiles_are_versioned_and_listed`: the
  expected profile set gains `SOFTWARE_INVENTORY_READONLY`, plus new assertions that it is
  agent-only with the single operation `inventory.packages`.
- `apps/api/tests/technical_helpers.py`: optional `asset_type` parameter (default
  unchanged).

No test was deleted, skipped or converted to a mock; no quality threshold was lowered.

## 4. Verification (run on 2026-12-10)

Results:

- API: full suite 385 passed, 8 skipped, coverage 91%; ruff, ruff format, mypy strict (109 files), Alembic upgrade → check →
  downgrade 0005 → upgrade → check ("No new upgrade operations detected").
- Agent: ruff, mypy, pytest (131 passed, 8 skipped without a local ZAP; the 8 ZAP tests were then run against a real ZAP container — see the final report).
- Web: eslint, typecheck, vitest (28 passed), production build, Playwright e2e
  against the real stack (38 passed, including 5 new Sprint 05.1 tests).
- R4: real ZAP 2.17.1 container started through `start-zap.sh`; key absent from logs,
  requests without key refused, with key accepted; the old start-up method is detected
  by `zap-log-check.sh` (negative control).

## 5. Remaining risks

R1 (no HSM/KMS), R7 (agent not validated on an independent VM), R8 (no production
deployment), R18 (models not calibrated), R20 (inventory validated only in tests and
containers; Windows not implemented), R22 (small CPE map), R23 (no comparison with
FIRST's reference calculator). See `docs/RISK_REGISTER.md`.
