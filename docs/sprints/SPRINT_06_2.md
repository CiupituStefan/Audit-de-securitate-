# Sprint 06.2 — Qualified Signature Integration & Deployment Readiness

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 06.1 (`d9e8567`). Goal:
prepare a controlled pilot. The product is **not production-ready**, and no QTSP is
integrated.

Status legend:

- **PASS**: implemented, and the checks that cover it were run and passed.
- **FAIL**: run, and it failed.
- **INCOMPLETE**: partly done, or blocked by something outside the repository.
- **NOT EXECUTED**: exists, but was not run.
- **NOT IMPLEMENTED**: does not exist.

## 0. Inspection and CI gate

**Starting state**

- Commit `d9e8567` (Sprint 06.1 docs).
- The latest CI run had failed. Its jobs failed while pulling images from Docker Hub:
  `auth.docker.io/token` answered **500 Internal Server Error** and **504 Gateway
  Timeout**. No test had failed.

**Re-running the failed jobs**

- `POST …/actions/runs/{id}/rerun-failed-jobs` was refused with HTTP 403 ("Resource
  not accessible by integration"). The session token may not re-run workflows.
- No empty commit was pushed to trigger a new run.

**Fix (`97cb48e`)**

- Every third-party image in CI is pinned by digest (`infra/ci/IMAGES.md`).
- `infra/ci/pull-pinned.sh` retries Docker Hub, then falls back to `mirror.gcr.io`.
  The mirror is Google's official Docker Hub mirror, and the pull is by the same
  digest, so the content is identical by construction. Each digest was first checked
  against both registries.
- No other registry is used.

**CI results**

| Run | Commit | Jobs | Result |
|---|---|---|---|
| 48869721611 | `97cb48e` | 5/5 (Web, API, Agent, Docker images, E2E) | **PASS** |
| 48904333390 | `5acbacf` | 5/5 | **PASS** |
| later runs | see §10 | — | see §10 |

Intermediate runs were cancelled by newer pushes. They are not counted as green.

**Risks reviewed:** R1, R8, R10 and R24–R29 (`docs/RISK_REGISTER.md`, updated).

## 1. R24 — QTSP evaluation

`docs/QTSP_EVALUATION.md`. The evaluation starts from the **signed** Romanian trusted
list (sequence 86, verified against the LOTL). It does not use marketing pages.

| Item | Result | Status |
|---|---|---|
| Qualified services by type and status (QC for QES, remote QSCD management, QTST, validation) for certSIGN, DigiSign, Trans Sped, STS, Simplifi and the others in the list | from the list | PASS |
| Remote QSCD management (granted) | certSIGN, Trans Sped (Mobile eIDAS QCA G2/G3), STS, Simplifi | — |
| Remote QSCD management at DigiSign | none in the list | — |
| Public API documentation, sandbox, authentication, signer identification, PAdES profiles, callbacks, prices, SLA, support, contract, GDPR (DPA) | not found publicly for any provider; nothing obtained from the providers | **INCOMPLETE** |

No endpoint, API or credential was invented. A product that a provider sells is not
assumed to be qualified.

## 2. Signing flow

| Requirement | Implementation | Status |
|---|---|---|
| Asynchronous stages APPROVED → SIGNATURE_PENDING (REQUESTED → PROVIDER_AUTHORIZATION → SIGNATURE_PROCESSING) → SIGNED → PUBLISHED | `report_signatures.stage`. The stages move forward only, and the final stage must match the status. Enforced by a database guard (migration 0010) | PASS (tests) |
| Initiated by an authorised user | `report:manage` | PASS |
| Approver and signer checked per policy | `ANY_REPORT_MANAGER` / `APPROVER` / `NOT_APPROVER`, per provider organisation, copied onto the request | PASS (tests) |
| Signer authenticated and identified | the signer authenticates at the QTSP (SCAL2). An administrator registers the signer profile (user ↔ hash of the certificate serialNumber). A different certificate gives `signer_mismatch` | PASS (tests). With a real QTSP: NOT EXECUTED |
| The exact document is confirmed; the hash is fixed before sending | UI checkbox with the SHA-256; the API refuses another hash; the database requires `confirmed_document_sha256 = artifact_sha256` | PASS (API tests + e2e) |
| The returned document is verified | byte coverage, pyHanko and DSS, on exactly the stored bytes | PASS (test PKI). With a real QES: **INCOMPLETE** |
| Callbacks authenticated, replay protection | HMAC, time skew, event id accepted once; the stage always comes from `status()` | PASS (tests) |
| Idempotency | idempotency key on the request; callback event ids | PASS (tests) |
| Errors and cancellations audited | provider outage (503, retry), refused credential (CRITICAL), 72 h expiry, cancellation by the requester, a manager or the provider | PASS (tests) |
| No QTSP private key in the application | none stored | PASS |
| No publication without signature verification | the service and the database trigger both require DSS `TOTAL_PASSED` + `QESig` and the pyHanko pass | PASS (tests) |

## 3. Independent PAdES validation

The validator is the EU DSS 6.5.1 CLI (`apps/validator`). It is packaged in the pilot
API image and launched by `bin/cyberaudit-validator`.

| Check | Status |
|---|---|
| Integrity, coverage, certificate, chain, TL/LOTL (pinned OJ anchors), service status at signing time, revocation, timestamp, profile/LTV: DSS default ETSI policy | implemented |
| Report kept (simple, detailed, diagnostic, ETSI XML with SHA-256), validator version, TL sources, time | PASS (tests) |
| Real EU trusted-list signatures (LOTL 399; CZ, EE, ES, HU) | PASS (`TOTAL_PASSED`) |
| Test PKI not trusted; modified file fails | PASS (real DSS, opt-in tests) |
| Expired, revoked, non-qualified, incomplete chain, invalid timestamp, coverage of an earlier revision | PASS with the test PKI through pyHanko (Sprint 06.1 tests). With DSS on real qualified material: NOT EXECUTED |
| **A real QES made by a QTSP** | **INCOMPLETE**: none available. The implementation is not declared complete |

## 4. Automatic trusted-list service

| Requirement | Status |
|---|---|
| Download the LOTL and the TLs; verify the signatures (LOTL against the OJ anchors, each TL against the LOTL); keep the versions; check validity, sequence and expiry; audit every update; identify qualified services by type and status | PASS (tests; pilot offline import: LOTL 399 and RO 86, 190 services ACCEPTED; altered RO list REJECTED `signature_invalid`; re-import UNCHANGED) |
| Online sync from the pilot | NOT EXECUTED: the sandbox containers have no egress. The failure was correctly recorded as REJECTED `network` and audited |
| A provider name in the list is not proof; the Trusted List Browser is not the validator | PASS (by design, documented) |

## 5. R27 — PostgreSQL administration

| Requirement | Status |
|---|---|
| Separate roles (owner, migrator, runtime, worker, read-only backup) | PASS |
| The application never runs as owner or migrator; no administrator credential in the API or worker | PASS (pilot: privilege self-check; the administrator URL only in the `db-roles` job) |
| Backup role CONNECT, checked to be read-only (`CA_DB_BACKUP_ROLE`) | PASS (new test; a pilot defect fixed) |
| Alerts on trigger, function and privilege changes | watchdog: PASS (11 tests + pilot drill). Alert **routing**: NOT IMPLEMENTED |
| Auditing of privileged operations | PostgreSQL `log_statement=ddl` + watchdog audit event: PASS on the pilot |
| Limited administrator, break-glass, rotation, recovery | documented (`OPERATIONS.md` §11.2–11.3) |
| Secret manager | **NOT IMPLEMENTED** (file secrets) |
| MFA for administrators | platform administrators: PASS (pilot over HTTPS). Database administrators: left to the access path, NOT IMPLEMENTED in the pilot |

## 6. R10 — Centralised logs

| Requirement | Status |
|---|---|
| JSON with UTC timestamps, service, environment and correlation id (request → Celery) for the API, Celery, beat, CLI, backup and edge | PASS (11 tests; pilot logs) |
| Audit separated from technical logs | PASS (`stream`, hash-chained `audit-export` / `audit-verify`) |
| Token and secret masking; no document content or private keys | PASS (tests) |
| Agent, scanner and QTSP logs | the same logger when run by the platform. The agent's journald logs are not shipped: INCOMPLETE |
| Central shipping, tamper-proof storage, retention, access separation, alerts | **NOT IMPLEMENTED** (procedure and alert rules documented, `OPERATIONS.md` §12–13) |

## 7. R8 — Pilot, backup, restore, DR

| Item | Status |
|---|---|
| Separate pilot (staging mode, own project, networks, volumes, secrets) | PASS |
| HTTPS | PASS (TLS 1.2/1.3, HSTS). Valid **public** certificate: NOT EXECUTED (needs a domain) |
| Secrets manager | NOT IMPLEMENTED (file secrets, 0600, per uid) |
| PostgreSQL roles, private Redis, worker + beat, ClamAV (EICAR detected), private encrypted object storage (bucket-scoped identity; `public-read` and anonymous reads refused) | PASS |
| Monitoring, central logs | NOT IMPLEMENTED |
| Automatic backup, retention | backup job + 35-day retention: PASS. Scheduling: NOT IMPLEMENTED in Compose |
| DB restore, document restore, hash verification, recovery of signed reports | PASS: local drill with real documents and a signed report; pilot drill with the DB and a synthetic encrypted object |
| Worker restart, leftover-job recovery | PASS (pilot SIGKILL/restart; lease recovery tests) |
| QTSP loss, credential expiry | PASS (tests: 503 + retry, CRITICAL, 72 h expiry). Against a real QTSP: NOT EXECUTED |

Defects found by the pilot drills, all fixed:

1. The role bootstrap revoked CONNECT, so the backup role could not connect.
2. The application's S3 identity could not create the bucket. Bucket creation moved to
   a separate `storage-init` job.
3. Every upload sent `ACL: private`, which needs ACL-write rights, and those also
   allow `public-read`. The header was removed and the identity reduced to
   bucket-scoped Read/Write/List/Tagging.
4. The pilot CA had no `keyUsage`, so strict TLS clients rejected it.
5. `create-platform-admin` accepted an email address that the login form refuses.
6. A new backup volume was owned by root, so the job could not write. It now has an
   image-owned mount point.

## 8. Demo audit (synthetic data)

| Part | Status |
|---|---|
| Full audit flow up to APPROVED (authorisation, evidence, findings, report, four-eyes approval, PDF/A) | PASS in the test environment (Playwright e2e, 48 tests) |
| Sandbox signing and publication | test environment only (by design). **Qualified signing and publication: INCOMPLETE** (no QTSP) |
| On the pilot: administrator, HTTPS login, MFA enrolment, authorisation enforced, ClamAV, encrypted storage, signing disabled | PASS |
| Full audit on the pilot (organisations, invitations, four-eyes report) | NOT EXECUTED: needs mail delivery for invitations and several MFA users. Repeat at pilot start |

No real client data was used anywhere.

## 9. Documentation

- `docs/QTSP_EVALUATION.md` (new)
- `docs/REPORTING_ARCHITECTURE.md` §11.3 and §13
- `docs/DATABASE.md` (0010, watchdog, backup role)
- `docs/API.md`
- `docs/OPERATIONS.md` §11–14
- `SECURITY.md` (Sprint 06.2)
- `docs/RISK_REGISTER.md`
- this file

## 10. Test results and acceptance

Local runs, development container, 2026-12-12:

| Check | Result |
|---|---|
| API: ruff, ruff format, mypy (140 files) | PASS |
| API: full suite on PostgreSQL 16 with runtime privileges | **673 passed, 21 skipped** (opt-in: live feeds, S3 without an endpoint, real DSS without a cache, VM agent), 0 failed |
| Real DSS tests (offline LOTL cache) | 2 passed |
| Web: tsc, eslint, vitest (28) | PASS |
| Playwright e2e (whole application, test environment) | 48 passed |
| Local restore drill (development data) and pilot restore drill | PASS (`docs/OPERATIONS.md` §14) |
| Pilot checks (HTTPS, Redis, roles, ClamAV, storage privileges, trusted lists, watchdog, MFA, worker restart) | PASS (§7, §8) |

CI: `97cb48e` and `5acbacf` green on all 5 jobs. Commits after `5acbacf` cancelled each
other's runs (concurrency group). The result for the final commit is given in the
sprint's final report, not here.

**Acceptance (§10 of the brief)**

| Criterion | Result |
|---|---|
| Provider integrated (real tests with an official sandbox) | **NOT DONE**: no sandbox or API documentation available. The provider is not considered integrated |
| R24 closed (validation of a real qualified signature) | **NOT CLOSED: INCOMPLETE** |
| Pilot validated with a real restore | restore executed and verified on the pilot (synthetic data): PASS. The pilot as a whole is **INCOMPLETE** (no secret manager, public certificate, central logs, monitoring or scheduled backups) |
| R8 closed | **NOT CLOSED: partially mitigated** |
| Production-ready | **NO** |

Sprint 07 not started.
