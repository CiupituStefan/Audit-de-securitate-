# Sprint 08 — Questionnaires and evidence feeding compliance

**Starting point:** commit `64f91c8` (proposal `SPRINT_08_PROPOSAL.md`), approved by the
user ("Aprob Sprint 08") with the default answers Q1–Q5. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 08") after CI run 51607406605
passed on `f74c893`.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §3)

| # | Question | Applied |
|---|---|---|
| Q1 | Who authors templates | Provider organisation administrators and lead auditors (`questionnaire:manage` at organisation level; AUDITOR and COMPLIANCE_SPECIALIST only through an effective team role, inside an audit) |
| Q2 | Starter content | One synthetic starter questionnaire (4 sections, 12 questions, 16 control links), written for this platform; it reproduces no standard's text |
| Q3 | Import | None |
| Q4 | R51 (contestation workflow) | Out of scope, unchanged |
| Q5 | R50 (read after suspension) | Unchanged |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| §2.1 Templates | Versioned templates; definition JSONB in a closed grammar (8 types, RO/EN texts, help, required, options, number bounds, display conditions on earlier questions only, control links); DRAFT → PUBLISHED → RETIRED; publication computes the SHA-256 of the canonical JSON and is frozen by the service and the trigger `questionnaire_version_guard`; new version copied from the latest; archive; append-only history | **PASS** |
| §2.2 Questionnaire in an audit | Created from a published version of the audit's provider, due date, optional respondent, instructions, optional immediate send; `QST-nnn` numbering under an advisory lock; `Idempotency-Key`; cancel | **PASS** |
| §2.3 Client completion | Per-answer save with optimistic versions; hidden questions refused; answers that stop applying are cleared (recorded); file answers through the Sprint 07 AV pipeline, counted only when clean; submit refuses missing required visible questions | **PASS** |
| §2.4 Auditor review | Accepted / clarification needed / not verifiable (note required for the last two); a file answer is accepted only with a clean file; optional Sprint 07 clarification request; return with a note; a new answer resets its review; completion only when everything is reviewed and no clarification is open | **PASS** |
| §2.5 Report and dashboards | Snapshot key `client_information`; compliance template v2 with the section "Information provided by the client" and a disclaimer (v1 unchanged, earlier reports render as before); lead and client counters; deadline reminders in `operations-maintenance`; 4 notification kinds | **PASS** |
| §2.6 Security | No compliance status, finding, risk score or verdict from an answer (tested); tenant isolation 404; client never sees drafts, history, internal notes or control views; text rendered as text; audit log without answer values | **PASS** |
| §2.7 UI (RO/EN) | `/app/questionnaires` library and editor (sections, questions, types, conditions with a simple and a JSON mode, control mapping, RO/EN preview, publish confirmation); audit tab "Questionnaires" (send, client form with progress and live conditions, uploads, submit; auditor review, return, complete, history); "Client answers by control" on the compliance page; dashboard and notification labels | **PASS** |
| §2.8 DB / API | Migration `0013` (upgrade, `alembic check`, downgrade and re-upgrade verified on a scratch database); endpoints in `docs/API.md` | **PASS** |
| §2.9 Tests | see §4 | **PASS** |
| §2.10 Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/OPERATIONS.md` §28, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R54–R56), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.8.0] | **PASS** |

**Storage choice.** A version stores its definition as one JSONB document, plus a
`questionnaire_control_links` table, instead of separate section and question tables.
A version is edited and frozen as a whole; the hash covers exactly what the client
saw; the control mapping stays queryable.

## 3. Changes outside the new module

- `app/core/rbac.py`: `questionnaire:manage` (provider, team-gated) and
  `questionnaire:answer` (client).
- `AuditPermissions`: UI hints `manage_questionnaires`, `answer_questionnaires`.
- Reports: compliance template `("compliance", 2)` is now current; v1 is kept.
- `operations-maintenance`: questionnaire deadline reminders (step 4).
- Web: the operations tabs gain `questionnaires`; navigation gains "Questionnaires"
  for provider administrators and lead auditors.
- No existing test was deleted, skipped or weakened. One test helper was added
  (`LoggedIn.put` in `tests/conftest.py`).

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_questionnaires.py` (grammar, normalisation, template freeze and DB trigger, full cycle, report snapshot and escaping, isolation, permissions, idempotency, team gating, reminders, dashboards) | **PASS** 10/10 |
| `tests/test_questionnaire_concurrency.py` (`CA_RUN_CONCURRENCY=1`; concurrent answers one winner per version, distinct numbers) | **PASS** 2/2; added to CI |
| Full backend suite | **PASS** 810 passed, 29 skipped (environment-dependent: S3, Vault, VM, live feeds) |
| ruff, ruff format, mypy | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 90/90 (evaluator cases shared with the backend; components) |
| E2E `questionnaires.spec.ts` (proposal §2.9 scenario 1–6) | **PASS** 7/7 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 71/71 |
| CI run 51607406605 on `f74c893` | **PASS**: API, web, agent, Docker images, release images (SBOM, scan), E2E (with PDF/A validation); GHCR publish skipped (opt-in) |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| R55: review of the starter questionnaire by a qualified person | **NOT EXECUTED** | needs a qualified compliance professional |
| Template import / export, AI assistance | **NOT IMPLEMENTED** | out of scope (Q3) |
| R50, R51 | unchanged | product decisions (Q4, Q5) |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
