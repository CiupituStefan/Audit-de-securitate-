# Sprint 06.1 — Production Hardening & Trust Integration

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 06 (`59b9bb3`, CI green).
Sprint 07 was not started. **The product is not production-ready.**

Legend:

- **PASS**: implemented, and the automated tests that cover it were run and passed.
- **FAIL**: run, and it failed.
- **INCOMPLETE**: partly implemented; the limit is stated.
- **NOT EXECUTED**: exists, but was not run.
- **NOT IMPLEMENTED**.

The report engine, the four-eyes workflow, snapshots and history are kept. No signed
report or stored snapshot is changed.

## 0. Inspection (before any change)

Git: branch `claude/awesome-feynman-8tq4ej`, head `59b9bb3`, clean tree.

| Area | Finding |
|---|---|
| PostgreSQL roles | One role, `cyberaudit` (or `POSTGRES_USER` in Compose and CI), owns the database, the `public` schema and every table, function and trigger. The API, workers, beat and migrations all use it. As owner it can `ALTER TABLE … DISABLE TRIGGER`, drop triggers, `TRUNCATE` and grant anything. In CI and Compose it is even a superuser (`POSTGRES_USER` of the official image). This is **R27** |
| Triggers (`0005`–`0008`) | `audit_events_block_modification`, `vuln_append_only_guard` (risk assessments, match events, EPSS scores, CVSS context, compliance assessments, reports, version events, item decisions), `risk_models_guard`, `report_versions_guard`, `report_signatures_guard`, `report_item_decisions_insert_guard`, `report_signatures_insert_guard`. All are `SECURITY INVOKER`, owned by the single role, with **no fixed `search_path`**. No `SECURITY DEFINER` function exists |
| Deployment | `docker-compose.yml`: `migrate`, `api`, `worker` and `beat` share one `CA_DATABASE_URL`. There is no role bootstrap. CI uses the image's superuser |
| PDF generation | `workflow.approve` renders the HTML and PDF **synchronously** inside the approval request (reportlab, `invariant=1`). Drafts are rendered synchronously per request. There is no job, timeout, memory or CPU limit, or cancellation. This is **R29** |
| PDF format | Plain PDF 1.4: fonts embedded as subsets, generic Info dictionary. No XMP metadata, no OutputIntent, no PDF/A identification, no validation. Not PDF/A |
| Signature | A synchronous `SignatureProvider.sign(hash)`, with `disabled` (the default) and `sandbox` (Ed25519, per process; refused in staging and production by configuration and again at run time). There is no asynchronous transaction, callback, signed-document retrieval or certificate validation. Publication requires `SIGNED`, but `SIGNED` from the sandbox would satisfy that in a test environment. This is **R24** and **R26** |
| Compliance catalogue | `compliance_catalog.json` (`control-catalog/1`): eight frameworks, completeness notes and source URLs. There is no licence field per framework, no source hash, no import date or importer, no verification state, no history, and no separation between official, licensed, client-provided and internal content. This is **R25** |
| Concurrency | `SELECT … FOR UPDATE` on the report row during generation, plus UNIQUE constraints. It was tested only sequentially. This is **R28** |

## 1. Plan

1. **R27: role separation.**
   - Roles:
     - `owner`: NOLOGIN; owns the schema and every object;
     - `migrator`: LOGIN; member of `owner` with `INHERIT FALSE`, so it must `SET ROLE` explicitly;
     - `runtime` (API) and `worker`: LOGIN; no ownership, no `CREATE` on the schema, explicit DML grants per table class.
   - Table classes: append-only tables get SELECT and INSERT only; protected tables get no DELETE.
   - Never granted: TRUNCATE, TRIGGER or REFERENCES.
   - `search_path` is fixed on every function.
   - Tools: a bootstrap CLI with the admin credentials, a grants CLI, and a start-up privilege self-check in staging and production.
   - The whole API test suite runs with the runtime role's privileges. A dedicated test logs in as the real runtime role and checks the negatives.
2. **R28: concurrency.** Integration tests on real PostgreSQL with committed transactions and parallel threads, each using its own connection, plus a controlled load test.
3. **R29: asynchronous rendering.**
   - A `report_render_jobs` table with states QUEUED, RUNNING, COMPLETED, FAILED and CANCELLED.
   - Every job has an idempotency key, attempts and a timeout, and supports cancellation.
   - Rendering runs in a subprocess with memory and CPU limits.
   - Approval becomes a job: the version stays `REVIEWER_APPROVAL` until the worker has rendered and verified the artifacts, then the worker applies the transition after checking state and four-eyes again.
4. **PDF/A.**
   - Profile **PDF/A-2b** (ISO 19005-2, level B) for final artifacts.
   - XMP metadata, an sRGB OutputIntent and embedded fonts.
   - Validation with **veraPDF**; the result is stored, and a failed validation is an error.
   - PDF/UA stays INCOMPLETE.
5. **R24: qualified signature architecture.**
   - An asynchronous provider interface: initiate, external transaction id, authenticated callback, status, retrieval of the signed document.
   - An independent validator (pyHanko) that checks the hash, the trust chain, QC statements and QSCD, the signer, the timestamp and revocation.
   - Publication policy is enforced by the service and by the database.
   - No real provider exists, so this is INCOMPLETE and publication stays disabled outside tests.
6. **R25: compliance catalogue.**
   - Versioned catalogues in the database: source, licence, usage rights, import date, source SHA-256, verification state, language, history.
   - Content classes: official, licensed (per organisation), client-provided, internal mapping, platform-generated.
   - Legal import of licensed content.
   - Sources checked again for NIST, OWASP, GDPR and NIS2.
7. Regression, documentation, CI, final report.

The results are filled in at the end (§2 onwards).

## 2. Results

The product is **not production-ready**. Sprint 07 was not started. No signed report or
stored snapshot was changed: versions approved before revision `0009` keep their plain
PDF and NULL PDF/A columns.

### 2.1 Status per item

| Item | Status | Evidence |
|---|---|---|
| R27: PostgreSQL role separation | **PASS** | `test_db_roles.py` (51 tests, real login roles); the whole API suite runs as the runtime role; bootstrap → migrate → grants → seed → privilege check verified on a fresh database with a non-superuser administrator; Compose `db-roles` and `migrate` wiring (`docker compose config` valid). The Compose stack itself was **NOT EXECUTED** (the images do not build in the development container; see 2.3) |
| R28: concurrency on real PostgreSQL | **PASS** | `test_report_concurrency.py` (11 scenarios, committed transactions, worker processes); one defect found and fixed (concurrent draft requests → 500) |
| R28: load test with measured limits | **PASS** | `docs/OPERATIONS.md` §10.2 (two runs, 4 CPUs) |
| R29: asynchronous rendering in workers | **PASS** | `test_report_jobs.py` (18), concurrency suite, e2e (draft and approval jobs) |
| PDF/A-2b with veraPDF | **PASS** | `test_report_pdfa.py` (8, veraPDF 1.30.4, mandatory in CI); e2e checks `pdfa-status = PASSED` |
| PDF/UA | **NOT IMPLEMENTED** (not claimed) | |
| R24: qualified signature architecture (interface, callbacks, independent validator, publication policy) | **PASS** | `test_report_signature_qes.py` (19, test PKI and fake remote provider) |
| R24: integration with a real QTSP | **INCOMPLETE** | no contract, credentials or documentation; requirements in `docs/REPORTING_ARCHITECTURE.md` §11.2 |
| R24: automatic EU trusted-list loading; signer = approver check | **NOT IMPLEMENTED** | |
| R26: sandbox only in tests | **PASS** | refused by configuration, at run time and by the publication policy outside `test` |
| R25: versioned catalogue with provenance and licence | **PASS** | `test_compliance_catalogs.py` (12); official bundle re-checked with `build_official_bundle.py --check` |
| R25: full content of licensed standards (ISO/IEC, CIS) | **INCOMPLETE** by decision | identifiers only; licensed import per organisation |
| Documentation (§8) | **PASS** | see 2.4 |

### 2.2 Test runs (2026-12-11, development container, 4 CPUs)

| Run | Result |
|---|---|
| API: ruff check, ruff format, mypy (128 files) | PASS |
| API: full suite with veraPDF mandatory (`CA_REQUIRE_VERAPDF=1`) | 604 passed, 20 skipped, 0 failed; coverage 91% |
| API: concurrency suite (`CA_RUN_CONCURRENCY=1`) | 11 passed |
| Alembic: upgrade head → downgrade 0008 → upgrade head → check | PASS, no differences |
| Agent | 131 passed, 8 skipped |
| Web: tsc, eslint (`--max-warnings=0`), vitest, `next build` | PASS (28 unit tests) |
| End-to-end (Playwright, veraPDF) | 48 passed |

The 20 skipped API tests are:

- 11: the concurrency suite, which runs as its own step;
- 5: S3 (needs `CA_TEST_S3_ENDPOINT`);
- 1: VM (needs `CA_TEST_VM_SSH`);
- 3: live feeds (opt-in).

**Problems found and fixed during the regression:**

1. 17 configuration tests failed, locally and in CI on `b48cf8d`. They build production
   and development `Settings`, but the test process exports test-only report settings,
   which the new validation rightly refuses outside `test`. Fix: the tests pass the
   real values. The validation was not weakened.
2. An e2e assertion waited 5 s for an approval that is now asynchronous (render,
   PDF/A and veraPDF took 5.0 s under load). It now waits up to 30 s for the job.
3. `render_isolated` checked cancellation only once a second, so a child that finished
   in under 1 s ignored a pending cancellation (CI, `test_child_process_limits_and_timeout`).
   It now checks once more after the child exits.

### 2.3 Not executed

- **Docker Compose stack started end to end with the role separation.** NOT EXECUTED:
  in this container `uv sync` inside `docker build` fails on the proxy's TLS. The
  images are built in CI ("Docker images build", including `verapdf --version`
  inside the API image).
- S3, VM and live-feed tests: opt-in, not run.
- A real QTSP: none exists.
- veraPDF timings and the load test were measured on a development container, not on
  production hardware.

### 2.4 Documentation

- `docs/DATABASE.md`: PostgreSQL roles and setup procedure; revision `0009`.
- `docs/REPORTING_ARCHITECTURE.md`: §9–§12.
- `docs/OPERATIONS.md` §10:
  - roles;
  - workers and measured limits;
  - veraPDF;
  - the **PDF verification procedure**;
  - catalogues.
- `docs/REPORT_TEMPLATES.md`: PDF/A.
- `docs/EVIDENCE_MODEL.md` §7: catalogue provenance and licences.
- `docs/API.md`: Sprint 06.1.
- `docs/RISK_REGISTER.md`: R24–R29.
- `SECURITY.md`: Sprint 06.1.

### 2.5 CI (GitHub Actions)

| Commit | Result |
|---|---|
| `b48cf8d` | API: 17 failed (the configuration tests in 2.2, item 1). Web, Agent and Docker: success |
| `934f3c4` | API: 1 failed (`test_child_process_limits_and_timeout`, item 3), 608 passed. Web, Agent and Docker: success. The concurrency step and e2e did not run, because they depend on the failed step |
| `c9cfe50` | API: failure **before pytest**, because Docker Hub returned 500/504 on the token request while pulling the SeaweedFS and ClamAV images (infrastructure). Web, Agent and Docker images (including veraPDF in the API image): success |
| this commit | see the final report |
