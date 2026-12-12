# Sprint 06.3 — Pilot Completion & Operational Security

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 06.2 (`c6738ce`). Goal: complete
the pilot with real operational security: secret manager, central logs, administrator
MFA and break-glass, scheduled backup with a disaster-recovery drill, TLS and monitoring,
e-mail, online trusted lists, and the full demo audit. The product is **not
production-ready**. R24 stays **INCOMPLETE**: no QTSP is integrated and no real qualified
signature has been validated. Sprint 07 has not been started.

Status legend: **PASS** (implemented, and the checks that cover it were run and passed),
**FAIL**, **INCOMPLETE** (partly done, or blocked by something outside the repository),
**NOT EXECUTED** (exists, but was not run), **NOT IMPLEMENTED**.

All data in the pilot is synthetic (`*.example.com`, generated names). No real client
data was used. Evidence files named below (`063-*.txt`) are the raw outputs of the pilot
runs. They are kept outside the repository because they contain synthetic credentials
and session identifiers.

## Summary

| # | Objective | Status |
|---|---|---|
| 1 | Secret manager (Vault): runtime injection, per-service access, rotation, audit, availability, fail-closed, no secrets in logs | **PASS** (pilot). Limitations: single node, custodian shares on the pilot host, `vaultctl finalize` not yet run (manual step) |
| 2 | R10 central logs | **PASS** for the pilot sources. Local Agent logs are not shipped: **NOT IMPLEMENTED** (by design, client host). QTSP: none to log |
| 3 | Administrator MFA, break-glass, separate admin roles, lost-device recovery | **PASS** |
| 4 | R8 scheduled backup + DR on new infrastructure | **PASS** (drill executed in full: RPO 51 s, RTO 2 min 42 s / 4 min verified). R8 is **mitigated for the pilot, not closed** for production (same physical host, synthetic data) |
| 5a | Internal TLS, automatic renewal, expiry alerts | **PASS** |
| 5b | Publicly trusted certificate | **NOT EXECUTED** (no real domain) |
| 5c | Monitoring and alerts; no public admin or metrics endpoints | **PASS** |
| 6a | E-mail, application side (TLS, auth, DKIM signing, retry, idempotency, rate limit, RO/EN, content-free log) | **PASS** against the pilot relay |
| 6b | Real SMTP provider | **INCOMPLETE** (no provider account) |
| 6c | SPF / DKIM DNS record / DMARC | **NOT EXECUTED** (no sending domain) |
| 7 | Online trusted-list sync | **PASS** (real LOTL + RO, BG, HU, AT; altered list and network loss refused and alerted) |
| 8 | Full 15-step demo audit in the pilot | steps 1–14 **PASS**; step 15 (client download) **INCOMPLETE**: publication needs a qualified signature (R24) |
| 9 | Tests (API, Web, Agent, E2E, migrations, Docker, isolation, authorization, backup/restore, failover, secrets, log integrity) | **PASS** (see §10) |
| — | R24 qualified signature | **INCOMPLETE** |
| — | Production-ready | **NO** |

## 1. Secret manager — HashiCorp Vault

Details: `docs/OPERATIONS.md` §15, `SECURITY.md` "Sprint 06.3".

* Vault 1.21.4: raft storage, TLS, Shamir 5/3, two audit devices. No secret in Compose
  files, images or versioned configuration. Services get secrets at start-up through
  `app.core.vault_env`; infrastructure secrets and PKI certificates come from
  `app.core.secrets_agent` (tmpfs).
* One AppRole per service (api, worker, beat, migrate, db-roles, secrets-agent,
  archive-agent, archive-init, backup). Each has its own policy, and its secret ID is
  bound to the service's fixed address.
* Database secrets engine: static roles (migrator, runtime, worker, backup, monitor);
  dynamic roles `bootstrap`, `dba` (individual, 1 h) and `breakglass` (quorum only).

| Test (pilot) | Result |
|---|---|
| Service isolation: api reads the backup passphrase or the migrator password, worker reads the PG superuser, migrate reads SMTP | refused (403), exit 78, no value logged — PASS |
| API credentials used from another address (bastion, worker container) | refused — PASS |
| Infra administrator: DB credentials, break-glass role, policies, new admin accounts, disable audit, destroy versions | refused — PASS |
| DBA: application keys, break-glass role; psql without TLS | refused — PASS; individual dynamic login works over `verify-full` and disappears when the lease is revoked |
| Controlled rotation of the runtime DB password | old password refused, new accepted, `/health/ready` 200 — PASS |
| Secret-ID rotation | **defect found:** the previous secret ID stayed valid; **fixed** (every previous ID destroyed), retest: old ID refused — PASS |
| Vault sealed / restarted | secrets agent and api refuse to start (exit 78, CRITICAL line without values); unseal with 3 of 5 shares — PASS |
| Audit trail | 854 entries, every administrative action attributed (user, policy, address); 42 permission-denied responses recorded; 0 clear-text secrets — PASS |
| Secret scan over the log exports, raw Docker logs and the Vault audit log (56 secret values and their encodings) | 0 hits — PASS |

Manual steps: `vaultctl.py finalize` (revoke the initial root token, delete legacy
secret files); hand each unseal share to a different custodian; HA cluster with auto-unseal
for production (R30).

## 2. R10 — Central logs

Vector → Loki (gateway with TLS, auth and RBAC) and a WORM archive (separate Compose
project, object lock COMPLIANCE). Logs are JSON and UTC, carry a `correlation_id`, and are
masked twice. The `audit` and `tech` tenants are separate; retention is 30 / 400 days, and the
archive keeps logs 400 days and backups 35 days. Details and the full test table:
`docs/OPERATIONS.md` §17.

| Test | Result |
|---|---|
| Collector stopped / Loki down / network loss (5 000 events each) | 5 000/5 000 each time — PASS |
| Collector SIGKILL during 50 000 lines | 67 965 received (at-least-once); export removes the duplicates → exactly 50 000 — PASS (R33) |
| Volume | 200 000 and 300 000 events complete — PASS |
| Lost events | **defect found:** rotated Docker log files were not read (174 966 lines lost); **fixed**, retest complete — PASS |
| Export integrity | Loki export SHA-256 = archive export SHA-256 — PASS |
| RBAC | ops cannot read audit even with a forged tenant header; no delete / rules / push via the gateway — PASS |
| Tamper protection | delete, shorten retention and overwrite of locked versions refused for every identity — PASS. **Finding:** the archive administrator can remove the bucket's *default* retention rule (existing versions stay locked); credential isolated (R31) |
| Alerts | `CriticalLogEvent`, `SecretsUnavailable`, audit rules (root token, break-glass, permission-denied burst, integrity drift, MFA reset) fired on the pilot |

## 3. Administrator MFA and break-glass

* Application: MFA is mandatory for platform administrators and privileged roles. An
  administrator without MFA only reaches `mfa_enrollment_required`. Every account is
  individual; there is no permanent bypass.
* **New:** replacement of the authenticator after a lost device (`POST /auth/mfa/replace`
  plus confirmation; no moment without MFA) and an MFA reset by a platform administrator
  with a reason (`POST /admin/users/{id}/mfa-reset`). Both are audited, send security
  e-mails (RO/EN), revoke the user's sessions, and raise `MfaResetByAdministrator`. UI in
  Settings → Security and Administration → Users.
* Vault: userpass with mandatory TOTP for `infra-*` and `dba-*`; tokens last 1 h. A lost
  device is reset by another administrator, never by oneself (tested).
* Break-glass: Vault root by quorum (3 of 5), with alert `VaultRootTokenGenerated`; the
  database superuser comes only from the `breakglass` role (1 h, root only), with alert
  `BreakglassDatabaseCredential`; both were revoked after use, including in the DR drill.
* Separation: application, infrastructure, database and archive administrators are
  distinct identities with distinct policies.

Tests: `tests/test_mfa_recovery.py` (4), auth/admin suites. Pilot over HTTPS
(`063-mfa-loss.txt`, `docs/OPERATIONS.md` §16): recovery code → replacement; the old
authenticator and old recovery codes were refused; administrator reset → 200, a second
reset → 409; the alert and both e-mails were delivered — PASS.

## 4. R8 — Scheduled backup and disaster recovery

The scheduler (15 min in the pilot, 24 h by default) writes one set per run. It contains
the database dump, a hot copy of objects with an index of hashes, a Vault raft snapshot
and the configuration. Every file is encrypted, and the set carries a MANIFEST with an
HMAC. The set is uploaded to the separate WORM archive. Monitoring: `BackupFailed`,
`BackupMissing`. DR kit for the custodians: 3 shares, the backup passphrase and a
read-only archive credential.

**DR drill on new infrastructure, executed in full** (`docs/OPERATIONS.md` §21,
`063-dr.txt`). It ran in a new Compose project with empty volumes for Vault, PostgreSQL,
Redis, object storage and Loki, and used only the archive and the DR kit. It restored
from the **scheduled** set `cyberaudit-20261212T171501Z`.

| Check | Result |
|---|---|
| Hashes / HMAC of the set | verified before decryption — PASS |
| DB relations | 67/68 tables identical to the pre-disaster fingerprint (counts + content hash); 68th = start-up baseline row (same digest); `db-integrity-check` OK — PASS |
| Documents, evidence, reports | `backup-verify`: authorisation documents 3/3, report PDF 2/2, HTML 2/2 — PASS; report PDF downloaded over HTTPS has the same SHA-256 as before the disaster; `verify`: snapshot ok, reproducible, PDF/A PASSED |
| Signed reports | none exist (no QTSP) — **not verifiable** (R24) |
| MFA login (admin, lead auditor) | PASS |
| Worker and scheduler resume | ClamAV scan through the restored queue 0.30 s; beat tasks every minute — PASS |
| Multi-tenant isolation after restore | other organisation → 404 — PASS |
| **RPO** | **51 s** measured (exactly the post-backup activity lost); design RPO = backup interval |
| **RTO** | **2 min 42 s** to healthy, **4 min 0 s** to verified (scripted; custodian call-out not included) |
| Defect | `dr-vault` left Vault with the temporary seal configuration in memory (original shares refused); **fixed**: `vaultctl.py dr-vault --container` restarts it |

Unplanned host restart (16:52) also exercised recovery. Vault came back sealed until
unsealed. PostgreSQL and Redis raised crash-recovery alerts. The archive storage did not
start on the first attempt and `ProbeFailed` fired. The archive came back intact on the
second start. There are no restart policies yet (manual step).

Not done: restore on another **physical** host or site, production-size data, S3
replication.

## 5. TLS and monitoring

* TLS everywhere inside the pilot (PostgreSQL `verify-full`, Redis, S3, Vault, Loki,
  archive, SMTP) from the Vault PKI, rendered and renewed by the secrets agent. The edge
  runs TLS 1.2/1.3 with HSTS.
* Automatic renewal tested with a 10-minute TTL: serials rotated three times, the edge
  reloaded each time, and `CertificateExpiresSoon` was e-mailed. The TTL was then
  restored to 720 h.
* Public CA certificate: **NOT EXECUTED** (needs a real domain and ACME).
* Monitoring with Prometheus, Alertmanager, blackbox probes and exporters (alerts in
  `docs/OPERATIONS.md` §18). It covers availability, latency, 5xx, workers, the queue,
  Redis, PostgreSQL, ClamAV, storage, archive, Vault, backups, certificates, log
  delivery and trusted lists. Alerts observed firing and e-mailed on the pilot are listed
  in §18 (plus `MfaResetByAdministrator`, `ProbeFailed` for the archive, and
  `CriticalLogEvent` after the host restart).
* Only the edge is published (`127.0.0.1:8443`). `/metrics`, the Vault, Loki and
  Prometheus paths only reach the web application (404); Prometheus, Alertmanager, Loki
  and Vault are on internal networks only.

## 6. E-mail

Implemented and tested against the pilot relay (Mailpit with STARTTLS and auth, which
delivers nothing outside). It covers TLS with verification, authentication, DKIM signing
(verified by `dkimpy`), idempotent Message-ID, retry with backoff, rate limit, RO/EN
templates, and a delivery log without content. The demo sent and checked invitations,
notifications, password reset (EN), approvals, the attempt at audit completion and MFA
security notices.

* **Real provider: INCOMPLETE.** No provider account or credentials exist, and none were
  invented.
* **SPF / DKIM DNS / DMARC: NOT EXECUTED.**

## 7. Online trusted lists

The LOTL and national lists are downloaded twice a day, only through a dedicated egress
proxy. Authenticity comes from the XML signatures (LOTL pinned to the Official Journal
certificates, national lists checked against the certificates the LOTL announces), never
from TLS. The full history keeps provenance; rollback, expiry, alteration and network
errors are refused and alerted (`TrustedListRefused`, `TrustedListSyncMissing`). Pilot
results: LOTL 399 and RO 86 identical to the 06.2 offline import; BG 65, HU 100 and AT
76 accepted; the altered RO list was refused (`InvalidDigest`); with the egress cut, the
sync was refused, the alert fired and the e-mail was sent — PASS.

## 8. Demo audit in the pilot (15 steps, synthetic data)

`063-demo-final.txt` (14:00 UTC). It was repeated after the host restart (16:58 UTC) with
the same result.

| Step | Result |
|---|---|
| 1 login | PASS: wrong password 401; an administrator without MFA cannot use the API (403) |
| 2 MFA | PASS: wrong code 401, 10 recovery codes, mfa_required → authenticated, notification e-mail |
| 3 organisation | PASS: provider / client / other organisation; 3 invitations delivered by SMTP and accepted (RO links); each user enrolled TOTP |
| 4 audit | PASS |
| 5 scope approval | PASS: provider approving its own scope → 403; client approved |
| 6 authorisation | PASS: EICAR → 415; signed PDF scanned clean by ClamAV; client approved; audit IN_PROGRESS |
| 7 inventory | PASS: declared by the client, verified by the auditor |
| 8 evidence | PASS: ClamAV-scanned, encrypted storage |
| 9 vulnerability analysis | PASS: CVE-2021-41773 proposed as POTENTIAL_MATCH (never auto-confirmed), KEV |
| 10 risk | PASS: assessment (INSUFFICIENT_DATA, as the data are synthetic) and remediation |
| 11 auditor review | PASS: report snapshot, item decisions |
| 12 four-eyes | PASS: lead auditor approving → 403; independent reviewer approved |
| 13 PDF/A | PASS: APPROVED, the PDF's SHA-256 equals the stored value |
| 14 validation | PASS: snapshot hash ok, reproducible, PDF/A PASSED; signature request → 409 `report.signature_unavailable` |
| 15 client download | **INCOMPLETE**: publication without the required signature refused (409); the client sees no report; another organisation gets 404. Nothing is presented as signed |

Also: password reset in EN, with the old session invalidated and MFA still required.
Audit completion before publication → 403.

## 9. Documentation

Updated: `docs/OPERATIONS.md` (§11.1 and §15–§22), `SECURITY.md` (Sprint 06.3),
`docs/RISK_REGISTER.md` (R1, R8, R10, R12, R27; new R30–R36), `docs/API.md` (MFA
replace / reset), `docs/DATABASE.md` (no schema change; credentials from Vault; restore
into an empty database), `infra/pilot/egress-ca/README.md`, and this file. Alembic head is
unchanged (0010).

## 10. Tests

Local runs (development container, PostgreSQL 16, 2026-12-12). The results for the final
commit are given in the sprint's final report.

| Check | Result |
|---|---|
| API: ruff, ruff format, mypy | PASS |
| API: full suite on PostgreSQL 16 (runtime privileges) | **697 passed, 22 skipped** (opt-in: live feeds, S3 without an endpoint, real DSS without a cache, VM agent), 0 failed |
| New tests | MFA recovery (4), trusted lists over the egress proxy (2), configuration validation |
| Web: tsc, eslint, vitest | PASS (28/28) |
| Agent: ruff, tests | 131 passed, 8 skipped (**test defect fixed:** the hung-rpm check matched an unrelated `sleep` on the host; no assertion removed) |
| E2E Playwright, Docker image builds, migrations | CI jobs (see the final report) |
| Pilot: secrets, failover (sealed Vault, collector / Loki / network loss), log integrity, backup / restore, DR, isolation, authorisation | PASS (§1–§8) |

No test was deleted, skipped or replaced by a mock to obtain a green CI.

## 11. Open risks and manual steps

* R24: no QTSP, so no qualified signature. Client delivery (step 15) is blocked by design.
* R30: Vault is a single node; custodian shares sit on the pilot host; `finalize` has not been run.
* R31: the archive administrator can remove the default retention rule.
* R32: no real e-mail provider; SPF, DKIM DNS and DMARC are missing.
* R33: log delivery is at-least-once (duplicates are removed at export).
* R34: MFA is optional for client users.
* R35: the rate limit on the recovery class.
* R36: no public certificate.
* R8: restore on another physical host or site; production-size data; restart policies
  and an unseal runbook for host reboots.
* Manual steps:
  - `vaultctl.py finalize`;
  - distribute the unseal shares and the DR kit to the custodians;
  - real SMTP provider and DNS records;
  - domain and ACME certificate;
  - restart policies;
  - a DR drill on a second host.
