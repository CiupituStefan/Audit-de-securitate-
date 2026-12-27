# Sprint 12 — Data retention, legal hold and controlled disposal (R64)

**Starting point:** commit `daa5541` (proposal `SPRINT_12_PROPOSAL.md`), approved by the
user ("Aprob Sprint 12") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched. **Nothing was deleted in the pilot.**
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("Accept Sprint 12") after CI run 52031709117 on `eaafe8a` (all jobs green).

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Who sets the policy | One per provider organisation, approved by a second administrator |
| Q2 | Starting periods | Editable examples: 10 years authorization documents, 5 years the other files and evidence, 1 year read notifications. Not legal advice |
| Q3 | Deletion | Only from a list approved by a second administrator; the automatic job for authorization documents stays and obeys holds |
| Q4 | Reports, signed reports, audit log, histories | Never deleted |
| Q5 | What the client sees | That a hold exists and what was deleted, not the reason; the client cannot place a hold |
| Q6 | R50, R55, R57, R60 | Unchanged |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Retention policy | Versions (draft, in force, replaced), limits per class, four eyes, frozen once approved | **PASS** |
| Eligibility | One service decides: audit closed, period ended, own date passed, no hold; library versions wait for every audit and provider they were shared with | **PASS** |
| Legal hold | `HLD-nnn` on an audit or a client; one administrator places it, two lift it; blocks lists and the automatic purge | **PASS** |
| Disposal | `DSP-nnn` lists, monthly or on demand; exclusions; approval by a second administrator; file-by-file execution with a new check, retries, history, HTML record for provider and client | **PASS** |
| Object storage | Every version of an object removed, or the item fails; SeaweedFS and stub tests: §4 | **PASS** |
| Backup check | Operation files, library versions and vulnerability documents added; disposed evidence ignored | **PASS** |
| Notifications, dashboards | Five kinds, one reminder per list, six counters; read notifications removed after their period | **PASS** |
| Security | 404 / 403 isolation, server-side RBAC, database checks and trigger, append-only events | **PASS** |
| UI (RO/EN) | "Data retention" page (provider and client views), list page, hold badge, "content deleted on" on every kind of file | **PASS** |
| DB / API | Migration `0017`: upgrade, `alembic check`, downgrade to 0016 and re-upgrade on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §3, §4, §32, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R64 closed, R68–R72), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.12.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **The five-year example has no effect with the default platform setting.** Every file
  already carries its own minimum date, 10 years by default
  (`CA_DOCUMENT_RETENTION_DAYS`), and a policy may not shorten it. The page shows this
  minimum. Lowering the setting is a deployment decision and affects only later uploads.
- **No new closing date column.** A closed audit cannot change status again, so
  `status_changed_at` is its closing date. An audit without one is never eligible.
- **A hold does not take files off a list already built.** They are marked "on hold" on the
  list and kept when it runs. New lists do not contain them.
- **Lists can also be built on demand**, not only by the monthly job.
- **A list whose files keep failing** stays open, is retried daily and does not block the
  next list.
- **Library versions shared with several providers** need an approved policy from each; the
  longest period applies and any provider's hold keeps them. Versions never shared are left
  to the client.
- **Evidence stored before this sprint** has no date of its own; only the policy applies.
- **Client view.** Internal files appear without a name, and the client's record leaves out
  the administrators' names.
- **Not covered:** files still in quarantine or in scan error; a client user's read
  notifications that belong to no audit. Infected uploads are still removed at once, even
  under a hold.
- **Three more S3 permissions are needed** (`docs/OPERATIONS.md` §32). Without them deletion
  fails safely, and the existing automatic purge of authorization documents stops as well.
  Before this sprint that purge reported success on a versioned bucket while the content
  stayed readable by version id.
- **Existing tests changed, not weakened.** Two suites that build a production
  configuration now also set `CA_DISPOSAL_MODE=worker`, because the test environment uses
  `inline`, which production refuses. A new case proves that refusal.
- **Existing tests made independent of midnight.** CI run 52028204286 started at 23:59 UTC
  and three older tests (contestations, questionnaires) failed, because six test modules
  read today's date once, when loaded. They now read it when they use it; no assertion
  changed.
- **E2E helper.** `tests/e2e_backdate.py` moves the closing date of one audit back; it
  refuses any database that is not the end-to-end one.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_retention.py` (each class and blocking condition; four eyes; holds on audit and client; automatic jobs; failure and retry; recheck at deletion; library shared with several providers; client view and record; escaping; isolation; database rules; dashboards, reminder) | **PASS** 24/24 |
| `tests/test_retention_concurrency.py` (simultaneous drafts, approvals, lists and workers; a hold placed during a run; release against keep) | **PASS** 3/3 |
| S3 stub tests (all versions removed, only that key, Object Lock and missing permission refused) | **PASS** 4/4 |
| S3 tests on a versioned SeaweedFS bucket and with Object Lock | **PASS** 7/7 in CI (run 52026524044); skipped locally, no S3 server here |
| Full backend suite (four parallel parts, one database each) | **PASS** 876 passed, 39 skipped (CI, with S3, ClamAV, Vault and nginx: 884 passed, 31 skipped, coverage 91%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 26/26 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0017: upgrade, `alembic check`, downgrade 0016, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 138/138 |
| E2E `retention.spec.ts` (policy approved by a second administrator; a list with one file put on hold: one deleted, one kept; record; client view; release by a second person; other roles and tenants refused) | **PASS** 5/5 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 88/88; three texts corrected afterwards, `retention.spec.ts` rerun **PASS** 5/5 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52026524044 | `78e1b9e` | all jobs green except E2E, cancelled by the next push |
| 52028204286 | `7d4040e` | **FAIL**: three older tests, run across midnight UTC (§3) |
| 52029670696 | `cf47cb4` | API **PASS** (884 passed, 31 skipped; concurrency 26/26), E2E **PASS** 88/88 with PDF/A validation, web, agent and Docker builds **PASS**; "Release images" **FAIL**: Docker Hub could not be reached (`i/o timeout`) before anything was built. The same job passed on `78e1b9e` and `7d4040e` |
| 52031709117 | `eaafe8a` | all jobs green: API **PASS** (884 passed, 31 skipped; concurrency 26/26), E2E **PASS** 88/88, release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Erasing or anonymising a person's data; exporting all data of a client | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Legal review of the example periods (R69) | **NOT EXECUTED** | needs a qualified person |
| Deletion against the production S3 provider; permissions of the pilot's S3 identity (R71) | **NOT EXECUTED** | provider not chosen; the pilot was not started |
| Copies in backups (R70), single administrator (R68), needed later (R72) | accepted or mitigated | `docs/RISK_REGISTER.md` |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| R50, R55, R57, R60 | unchanged | product decisions (Q6) |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
