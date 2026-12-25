# Sprint 10 — Client document library and evidence reuse

**Starting point:** commit `cd2a9fc` (proposal `SPRINT_10_PROPOSAL.md`), approved by the
user ("Aprob Sprint 10") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 10") after CI run 51803083379 on `fee9d12` (all jobs green).

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Who manages library documents | Client administrators and client users (`document:manage`); viewers have no access. Sharing by administrators (`document:share`) and the document owner |
| Q2 | Four eyes | Only for **restricted** documents: a second client administrator approves (service and database) |
| Q3 | What the provider sees | Only versions shared with the audit, frozen at share time; never the library |
| Q4 | Deleting | No delete endpoint; documents are archived (and can be restored); versions are immutable |
| Q5 | Reuse | A library version may answer a document request or a FILE question |
| Q6 | R50, R51, R55, R57 | Unchanged |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| §2.1 Library | Documents `DOC-nnn` per client organisation (advisory lock, `Idempotency-Key`): title, description, 8 types, 4 classifications, owner, tags, review and expiry dates; DRAFT → ACTIVE ⇄ ARCHIVED; versions uploaded through the existing pipeline (real type, size, SHA-256, quarantine, ClamAV, encrypted tenant prefix); a version is usable only once CLEAN and is immutable (service and trigger `library_version_guard`); append-only history | **PASS** |
| §2.2 Sharing | Share a CLEAN version of an ACTIVE document with an open audit of the same client; the version is frozen; one open share per audit and version; restricted → PENDING_APPROVAL until a second administrator approves (or rejects with a note); revocation while the audit is open, kept in the history; reuse in request and FILE-question answers | **PASS** |
| §2.3 Audit team | Shared versions in the audit tab "Documents"; reviews accepted / outdated / insufficient (note for the client, internal note); links to compliance controls, findings, vulnerability matches and risks (risk source kind `document`); links and reviews change nothing (tested) | **PASS** |
| §2.4 Reminders, dashboards, reports | Review / expiry reminders to the owner (14 days, once per date) and expired shared documents to the lead in `operations-maintenance`; counters `documents_to_review` (lead), `documents_expiring` and `document_approvals` (client); six notification kinds; snapshot key `library_documents`; compliance template v4 and risk-register template v2 (earlier versions unchanged) | **PASS** |
| §2.5 Security | Isolation 404; server-side RBAC (`document:manage`, `document:share`, `document:review` team-gated); restricted visibility in the library; restricted downloads on the provider side only for the lead and team reviewers, every attempt audited; safe download headers; optimistic versions; concurrency tested | **PASS** |
| §2.6 UI (RO/EN) | `/app/documents` (organisation picker, approvals waiting, search, archived toggle, new document), `/app/documents/[id]` (status, versions and upload, share, approve / reject / revoke, edit, history); audit tab "Documents" (reviews, links); "Choose from library" in requests and questionnaires; navigation, notification and dashboard labels | **PASS** |
| §2.7 DB / API | Migration `0015` (upgrade, `alembic check`, downgrade to 0014 and re-upgrade verified on a scratch database); endpoints in `docs/API.md` | **PASS** |
| §2.8 Tests | see §4 | **PASS** |
| §2.9 Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/OPERATIONS.md` §30, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R61–R64), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.10.0] | **PASS** |

## 3. Deviations from the proposal and changes outside the module

- **Document statuses.** The proposal listed DRAFT → ACTIVE → SUPERSEDED / ARCHIVED.
  Supersession is a property of versions (the newest clean version is the current one;
  older versions are kept), so a document has DRAFT / ACTIVE / ARCHIVED only.
- **Snapshot key.** The proposal named it `documents_relied_on`; the key is
  `library_documents` (the section title is "Client documents the audit relied on").
- **Reuse copies the bytes.** A library version used as an answer is copied into a new
  audit file through quarantine and a new scan, with the library document, version and
  share in its provenance. Revoking the share later withdraws the share, its links and
  risk sources, but not answers already given (R62).
- **Restricted downloads.** The proposal said "the users the share names (the lead and
  the reviewer by default)". Implemented as the fixed rule only: the audit's lead and
  team reviewers. Naming other users per share is **NOT IMPLEMENTED**.
- **Vulnerability links** point to a vulnerability match of the audit (not to a
  remediation record).
- **Template version pins (updated, not weakened).** Two existing assertions pinned the
  current templates: `tests/test_questionnaires.py` (compliance v3) and
  `tests/test_risks.py` (compliance v3, risk register v1). They now assert compliance
  v4 and risk register v2, and also that each new template equals the previous one plus
  the `library_documents` section. No test was deleted or skipped.
- **Pre-existing gap fixed.** The web `NOTIFICATION_KINDS` list lacked the questionnaire
  and risk kinds from Sprints 08 and 09, so their preference toggles were not shown; it
  now lists them with the new document kinds.
- **Found by an existing test.** The full backend suite first failed
  `test_db_roles.py::test_functions_are_invoker_rights_with_a_fixed_search_path`: the
  new trigger function had no fixed `search_path`. The migration was fixed; the test was
  not changed.
- `app/core/rbac.py`: `document:manage`, `document:share`, `document:review`.
- `AuditPermissions`: UI hints `manage_documents`, `review_documents`.
- Risk sources: kind `document`.
- `operations-maintenance`: library reminders (`library_reminders` in its counts).
- Worker: `app.worker.library_scan_version`; the quarantine rescan also covers library
  versions.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_library.py` (versions, history and DB immutability; isolation and restricted visibility; freeze and revoke; four eyes and restricted download; reviews and links that never decide; reuse in requests and questionnaires; report section, dashboards and reminders) | **PASS** 7/7 |
| `tests/test_library_concurrency.py` (`CA_RUN_CONCURRENCY=1`; distinct document and version numbers, one open share, one four-eyes decision) | **PASS** 2/2; added to CI |
| Full backend suite (with coverage, as in CI) | **PASS** 833 passed, 33 skipped; coverage 90% (after the migration fix; the first run had 1 failure, see §3) |
| ruff, ruff format, mypy | **PASS** |
| Migration 0015: upgrade, `alembic check`, downgrade 0014, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 115/115 |
| E2E `documents.spec.ts` (client user creates a document with a hostile title, uploads, activates, shares; the lead reviews it and links it to a control: no compliance assessment appears; a restricted share waits for the second administrator, the team auditor cannot download it, the reviewer can; a request answered from the library; outsider 404) | **PASS** 4/4 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 79/79 |

**Bug found by the E2E.** The share form kept the version chosen when it first rendered;
after the first upload became clean, the selection stayed empty and the button disabled.
The form now falls back to the first available version and audit.

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Per-share list of users allowed to download a restricted version | **NOT IMPLEMENTED** | fixed rule (lead and team reviewers) |
| Library retention policy (R64), full-text search, content analysis | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| R50, R51, R55, R57 | unchanged | product decisions (Q6) |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
