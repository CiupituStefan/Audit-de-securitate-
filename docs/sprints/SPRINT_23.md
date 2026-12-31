# Sprint 23 — Stored files that stay readable, and a new key for them (R141–R144)

**Starting point:** commit `8e94676` (proposal `SPRINT_23_PROPOSAL.md`), approved by the user
("Aprob Sprint 23") with the default answers Q1–Q5. Branch `claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched. No real key was made, replaced or asked for.
- The product is **not production-ready**.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Encrypt the whole file again, or only wrap its data key | The whole file, with a new data key |
| Q2 | Who may start it | Only somebody with access to the server; no page and no API |
| Q3 | How often each file is checked | At least once in 30 days (`CA_STORED_FILE_CHECK_DAYS`) |
| Q4 | Who is told | Platform administrators; the organisation sees it in its security log |
| Q5 | Start refused when a needed key is missing | Yes, in staging and production |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Defects first | R141, R142, R143 and R144, in commit `5d6abea` of their own | **PASS** |
| A new key | `storage-status`, `storage-reencrypt`: every kind of file, while people work, stopped and started again at will | **PASS** |
| Storage with versions and Object Lock | the version of before is removed after the new one was read back; locked ones are counted, with the last date; terms and holds are kept | **PASS** |
| Start of the application | refused in staging and production without a key that files need, or with another key under its name | **PASS** |
| Regular check | nightly, a part of the files, whole and compared with their SHA-256 | **PASS** |
| Page "Stored files" | numbers, names of keys, problems by kind, RO/EN | **PASS** |
| Telling | administrators once for new problems; the organisation's log for each of its files, and when it is over | **PASS** |
| DB / API | Migration `0029`; one read-only endpoint | **PASS** |
| Docs | this file; `ARCHITECTURE.md`, `SECURITY.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` (§3 corrected, §43), `docs/SECURITY_LOG.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R141–R145 closed, R146–R151), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.23.0] | **PASS** |

## 3. Deviations from the proposal and things to know

- **More defects found on the way, all repaired:**
  - Two settings of the company sign-in (`CA_SSO_PROXY_URL`, `CA_SSO_CA_BUNDLE`) were offered in
    `.env.example` and never reached the application under Compose (R145). An installation that relied on
    an egress proxy has to be checked.
  - `backup-verify` did not look at the validations of signatures, and counted a missing file as a
    changed one.
  - The nightly end of a letter's term did not lock its record. Without that lock a letter written again
    at that moment came back; the concurrency test fails when the lock is taken out.
- **`storage-reencrypt` refuses to begin** while the application was never started with the new key.
  Otherwise the running processes could not open the files it moves. The proposal did not say so.
- **When nothing can be read, no file is called missing.** A wrong address, an empty disk or a lost
  permission looks the same as the loss of everything. The check says that it could not read, and stops.
  With a single stored file in the whole platform it therefore cannot say that this one is missing.
- **A second table, `storage_keys`**, was needed for the start: it must know which keys files need without
  reading them all. It knows only the keys seen since the first start with this version (R148):
  `storage-status` is to be run once after the upgrade.
- **`storage-status` reads the beginning of each file**, enough to know its key and that the key opens it.
  Damage further on is found by the regular check and by `storage-reencrypt`; the command also shows
  what the check found last.
- **A damaged file keeps "needing" its key**, so that nobody throws the key away before looking.
  `--leave-damaged` is the way to decide otherwise.
- **More permissions on S3** are needed by the commands (`docs/OPERATIONS.md` §3).
- **PostgreSQL roles:** none changed. The two new tables got their rights.
- **Existing tests:** none removed, skipped or weakened. `test_db_roles.py` has a new test, with a real
  login of the migrator.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_stored_file_repairs.py` (R141–R145) | **PASS** 25/25 |
| `tests/test_stored_files.py` (every kind moved with the same SHA-256; damaged, changed, missing, other key; stopped at each file and gone on; a bad write; a store that does not answer; the start; the regular check; the page) | **PASS** 21/21 |
| `tests/test_stored_files_s3.py`, `tests/test_storage_s3.py` on SeaweedFS 4.57, the version CI uses (versions, Object Lock, legal hold) | **PASS** 13/13 |
| `tests/test_stored_files_concurrency.py` (two runs, the check, a reader, disposals and uploads at once; a letter whose term ends while it is written again) | **PASS** 2/2 |
| `tests/test_stored_files_volume.py`, 2 000 files of 64 KB | **PASS**, times below |
| The commands with the login of the migrator (`test_db_roles.py`) | **PASS** |
| The whole of §43.1 with the real commands on the database of the browser tests: new key, move, old key taken out, and back | **PASS**, by hand |
| Full backend suite (four parallel parts, one database each) | **PASS**: 1347 passed, 95 skipped |
| ruff, ruff format, mypy | **PASS** |
| Migration `0029`: upgrade, downgrade, re-upgrade, `alembic check` | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 273/273 |
| E2E `stored-files.spec.ts` (a file goes missing, is found, told, refused, put back; accessibility in RO and EN) | **PASS** 4/4 |
| Full E2E suite (local, PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 164/164 |

**Times, 2 000 files of 64 KB, on this machine** (local storage service: no network in between)

| | Disk | SeaweedFS with versions |
|---|---|---|
| `storage-status` | 0.2 s | 8–9 s |
| `storage-reencrypt` | 11 s | 77–96 s |
| the same again, nothing to do | 4 s | 25–29 s |
| one night of the check (about 72 files) | 0.3 s | 0.7 s |
| nights until every file had its turn | 28 | 28 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52990287223 | `5d6abea` (the repairs) | **PASS**, every job, E2E included |
| 53001358640 | `38d220b` (everything) | **FAIL**: 3 of the new tests expected a database in which the application had never been started; in CI another test starts it for real before them. The tests were repaired, the application was right. The other jobs passed; E2E did not start |
| 53006132747 | `ad744f6` (the tests repaired) | **PASS**, every job: API 1361 passed, 81 skipped; concurrency 68/68; E2E 164/164. The optional publishing of images was skipped, as always |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Replacing a real key, in the pilot or elsewhere | **NOT EXECUTED** | the pilot was not started or changed; steps in `docs/OPERATIONS.md` §43 |
| Upgrade of the pilot to `0029` | **NOT EXECUTED** | the same |
| An external key service (KMS, HSM) (R1) | **NOT IMPLEMENTED** | needs a provider |
| Amazon S3 or another provider's storage | **NOT EXECUTED** | only SeaweedFS was used; needs an account |
| Repairing a file by itself from a backup | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Versions locked by the storage, old backups (R147) | stay readable with the old key until their date | a lock cannot be shortened |
| Storage without versions and a power cut (R146) | accepted | a bucket with versions is recommended |
| `storage-status` after each upgrade (R148); term of the check below the time backups are kept (R150) | to be done at each installation | |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| R50, R55, R57, R69, R75, R131, R137, R139, SMTP, QTSP | unchanged | product decisions or external resources |
| Vault custody stage C ceremony; pilot certificates that expire on 2027-02-11 and 2027-03-12 (R37) | **NOT EXECUTED** | needs the people who hold the keys |
