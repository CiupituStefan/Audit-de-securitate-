# Sprint 06.6 — External Infrastructure, Archive Resilience & Trust Integration

**Starting point:** commit `9b3218c` (Sprint 06.5, CI 6/6 green), branch
`claude/awesome-feynman-8tq4ej`.

**Statuses** are strictly PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.
The product is **not production-ready**. Sprint 07 was not started.

## Summary

| Priority | Item | Status |
|---|---|---|
| 1 | Independent, recoverable WORM archive (R38) | secondary copy, replication, detection, alerts, restore: **PASS** (on the pilot host). Independence (another account/provider/administrator): **NOT EXECUTED** |
| 2 | DR on separate physical infrastructure (R8/R39) | **NOT EXECUTED** (no second host). Multi-host readiness check: **FAIL** on the pilot (single machine), as expected |
| 3 | Real QTSP for QES (R24) | **NOT EXECUTED** (no contract, sandbox or credentials). QES overall **INCOMPLETE** |
| 4 | Secure registry and signed images (R45) | pilot registry + signing + fail-closed deploy gate: **PASS** (local registry on the pilot host). GHCR publishing: **NOT EXECUTED** (opt-in) |
| 5 | Public domain, TLS, real SMTP (R36) | **NOT EXECUTED** (no domain or SMTP provider). Delivery-failure alerts: **PASS** (unit test); pilot check, see §5 |
| 6 | HIGH vulnerabilities without a fix (R44) | per-CVE analysis: **PASS**. All 49 HIGH: *no fix available, temporarily accepted*, with compensating measures applied |
| 7 | Internal CA rotation (R37) | isolated drill **PASS** (21/21). Pilot rotation **NOT EXECUTED** (deadline 2027-02-12) |

## 0. Inspection

* HEAD = origin = `9b3218c`; working tree clean.
* The pilot was restored after the container restart:
  - edge ready 200;
  - `db-integrity-check` OK;
  - one-shot backup `cyberaudit-20261217T213146Z` archived, `backup-verify` with no
    mismatch.
* External resources available in this environment:
  - GCP connector: `compute.googleapis.com` answers `CREDENTIALS_MISSING` and has no
    project;
  - AWS: credentials invalid;
  - GHCR: reachable, but no push token;
  - **no** second host, QTSP, domain or SMTP provider.

  Nothing was invented or simulated in their place.

## 1. Independent WORM archive (R38)

**New:** `infra/archive-replica/` (`docs/OPERATIONS.md` §25.1).

* A separate SeaweedFS S3 Object Lock store (COMPLIANCE) in its own Compose project
  and network. It has its own TLS CA, and its own identities (`replica-admin`,
  `replica-writer`, `replica-reader`), none of them in the pilot Vault.
* Pull-model replicator (`replicate.py`):
  - it reads the primary with the primary's **read-only** identity;
  - it copies every version with its metadata and a COMPLIANCE lock, then reads it
    back (lock, size, SHA-256, metadata);
  - it records every copy in a hash-chained ledger stored in the locked bucket;
  - it repairs damaged copies from the primary;
  - it re-hashes both sides every day;
  - it emits events and alerts (`ArchiveReplicationFailed/Integrity/Stale/Lag`).

| Test | Result |
|---|---|
| Isolated acceptance test `replica_test.sh` (two real stores), 17 cases (initial copy, missing, modified, wrong hash, corrupt, premature delete, delete marker, forged ledger, primary/secondary outage, credential refused/lost, restore of corrupt set refused, repair, …) | **PASS 17/17** (`r38-replica-test.json`, re-run after the last change) |
| First replication on the pilot | **PASS**: 1,135 objects, 3.80 GB, 136 s, deep verify OK |
| WORM test on the secondary (`worm_test.py`) | **PASS 30/30** |
| Credential separation (pilot identities on the secondary, secondary identities on the primary, deletes, retention changes) | **PASS 6/6 refused** |
| Secondary outage | **PASS**: runs failed, `ArchiveReplicationFailed` fired, catch-up after restore |
| PITR restore **from the secondary** | **PASS**: set verified (HMAC + hashes), 7 WAL authenticated, chain complete; the recovered database is identical to the live one (alembic 0011, row counts, report hashes) |
| Independence (another account / provider / administrator) | **NOT EXECUTED**: same host |

**Defects found and fixed:**

* The first version of the replicator dropped the source metadata, so WAL restore from
  the secondary failed authentication. Metadata is now preserved and verified, and
  legacy copies were re-copied (1,188).
* `ArchiveRetentionDrift` (Sprint 06.4) could never fire, because of a text match
  against compact JSON. It was rewritten (R46).
* The probe and test objects (`_watch/`, `_wormtest/`) that the WORM test wrote on the
  secondary were reported as `replica_unrecorded`. That would have kept the run
  `degraded` permanently, because the objects are locked. The same prefixes are now
  excluded on both sides.
* The replicator is PID 1 in its container, so SIGTERM was ignored and a stop ended
  in SIGKILL, possibly between a copy and its ledger batch. Changes:
  - SIGTERM/SIGINT now stop the run between objects and write the ledger batch
    (graceful stop measured at 0 s, exit 0; `stop_grace_period: 120s`);
  - a copy left unrecorded by an older interruption is **adopted** only if its
    metadata names a known primary version and its hash matches. Injected or forged
    objects stay reported (unit test);
  - the replicator image is the gate-verified digest (`CA_API_IMAGE`).

## 2. DR on a second host (R8/R39) and Vault HA

**NOT EXECUTED.** No second machine is available, and containers on the same machine
were not used as hosts.

* **New:** `infra/pilot/dr-site/multihost_check.py`:
  - inputs: the raft voters plus the operator's host/site inventory, or local
    detection by machine-id;
  - checks: quorum after the loss of each host and each site, health, failure
    tolerance.
  - Pilot result: **not ready** (3/3 voters on one machine-id,
    `r39-multihost-check-pilot.json`).
* Unit tests cover the 1-host, 3-host, 2-sites-of-3 and 5-voter cases.
* `hosts.example.json` and `docs/DR_SECOND_HOST.md` are updated.
* Not executed: host loss, PITR/WAL on host B, Vault quorum loss across hosts, worker
  reconfiguration, MFA login, tenant isolation and RPO/RTO on host B.

## 3. QTSP (R24)

**NOT EXECUTED.** There is no contract, sandbox or credential, so no adapter could be
written against real documentation.

* `docs/QTSP_EVALUATION.md` §6 adds:
  - the re-inventory (the Trusted List entries are unchanged);
  - the mapping from each Sprint 06.6 adapter requirement to the control and test that
    enforce it: callback HMAC, replay, idempotency, signer identity vs approver, DSS
    chain/timestamp/revocation, `qualified=true` not trusted, audit trail;
  - a go-live checklist.
* QES is never declared without a real qualified signature validated by EU DSS.

## 4. Registry and signed images (R45)

* `infra/registry/`: pilot registry behind nginx (TLS, own CA). Identities:
  - `release-publisher`: push;
  - `deployer`: pull only. Every write method and every DELETE is refused, and
    storage deletion is disabled.
* `infra/release/promote.sh`:
  - re-checks the CI artifact (SHA256SUMS, scan gate, image IDs);
  - pushes by digest;
  - signs with **cosign through Vault transit** (`cyberaudit-release`, ECDSA P-256,
    non-exportable, deletion not allowed, policy `release-signer`);
  - attaches the SPDX SBOM and release-gate attestations;
  - writes `releases/<tag>.json`.
* `infra/release/verify_deploy.sh` (deploy gate) **fails closed**. It checks:
  - digest pin;
  - signature by a trusted key;
  - both attestations;
  - commit;
  - revocation list;
  - image ID.
* A defect made the first version fail **open** (a quoting error meant no image was
  checked). It was fixed and covered by regression cases.

| Test | Result |
|---|---|
| `release_test.sh`: signed release accepted. Refused: unsigned, untrusted key, missing attestations, tag reference, revoked digest, other commit, revoked key, wrong image ID, empty or unreadable manifest. Registry: anonymous 401, deployer push 403, publisher DELETE 403, deployer pull 200 | **PASS 15/15** |
| Pilot redeployed from registry digests through the gate (release `264cdcbe9832`): containers on the verified image IDs, db-integrity OK, runtime privileges only, MFA admin login 200 | **PASS** (`r46-deploy-from-registry.log`) |
| Release `f8edc49bd7c6` (this sprint: setuid-free API image, mail alerts) promoted (gate re-checked, pushed, signed, attested) and deployed through the gate: all 7 application containers on the verified image IDs, 0 setuid files in the running API container, CapBnd 0, NoNewPrivs 1, uid 10001, db-integrity OK, runtime privileges only, alembic 0011, admin MFA login 200 | **PASS** (`r46-promote-f8edc49.log`, `r46-deploy-f8edc49.log`) |
| Rollback `f8edc49bd7c6` → `264cdcbe9832` → `f8edc49bd7c6`, each step through the gate: image IDs as recorded, db-integrity OK, edge 200, MFA login 200 | **PASS** (`r45-rollback.log`) |
| GHCR publishing (CI job `publish-images`, opt-in through `vars.PUBLISH_GHCR`) | **NOT EXECUTED** (packages would belong to the owner's account; no decision or token) |

## 5. Domain, TLS, SMTP (R36)

**NOT EXECUTED**: no public domain, public ACME run or SMTP provider.

* Already prepared in 06.4 and unchanged:
  - ACME overlay;
  - HTTP→HTTPS redirect and HSTS on the edge;
  - SPF/DKIM/DMARC check;
  - bounce/complaint suppression.
* **New:** delivery-failure detection:
  - `send_email` logs every failed attempt (WARNING) and the final failure (ERROR),
    without address, subject or body;
  - Loki rules `MailDeliveryFailing`, `MailDeliveryFailed`, `MailPartlyRefused`;
  - unit test **PASS**.
* Pilot check **PASS** (`r47-mail-outage.log`):
  - the relay (local Mailpit catcher) was stopped and one message was queued to a
    synthetic `example.com` address;
  - the logs show 5 WARNING attempts and 1 ERROR, without address, subject or body;
  - `MailDeliveryFailing` (warning) and `MailDeliveryFailed` (critical) became
    active in Alertmanager, and `ProbeFailed` fired for the relay probe;
  - after the relay was restored, delivery succeeded.
* No message was sent to a real recipient.

## 6. HIGH vulnerabilities without a fix (R44)

* `docs/VULNERABILITY_EXCEPTIONS.md` covers the 49 HIGH (13 CVEs, all Debian OS
  packages of the base image, `affected` or `fix_deferred`). For each one it records:
  - package and version, component;
  - run-time reachability, checked in `/proc/*/maps`: sqlite is loaded by **beat**
    only (Celery schedule), without FTS5, session or CLI;
  - patch or workaround, exploitability, exposure, impact;
  - compensating measures, owner role, re-evaluation date (2027-01-31).
* Classification: **no fix available, temporarily accepted** for all 49. None fixed;
  none needs investigation.
* Compensating measures applied and verified on the pilot:
  - `cap_drop: [ALL]` and `no-new-privileges` on every application container
    (CapBnd 0, NoNewPrivs 1), with backup, WAL shipping and worker re-checked;
  - **setuid/setgid bits removed** from the API image (11 before, 0 after). The build
    fails, and the CI release job fails, if one remains.
* No package was removed, and Trivy output is unchanged.

## 7. Internal CA rotation (R37)

* `infra/pilot/ca-rotation/ca_rotation_drill.py` runs on a throw-away Vault (same image
  as the pilot, removed afterwards). Result: **PASS 21/21**
  (`r37-ca-rotation-drill.json`). It covers:
  - new root generated inside Vault (key not exported);
  - cross-signature by the old root;
  - trust bundle;
  - real TLS handshakes for old, transition and new clients against old and new
    servers;
  - offline agents: they fail closed after the old root expires unless they hold the
    bundle;
  - old leaf revocation with a CRL check;
  - the old CA kept, neither revoked nor deleted;
  - rollback and roll forward;
  - audit log completeness, with no key in clear.
* Pilot procedure: `docs/OPERATIONS.md` §25.4. **The pilot rotation is NOT EXECUTED**:
  it needs custodians, and the bundle must reach every service and agent before
  2027-02-12.

## 8. Tests

Pilot-level results of this sprint (release promotion, rollback, mail outage) are
recorded in the section *Final verification* below.

| Suite | Result |
|---|---|
| API (local, PG16 + Redis): `pytest` | **PASS**: 764 passed, 22 skipped (opt-in live/VM/real-DSS tests) |
| API lint/format/types | **PASS** (ruff, ruff format, mypy: 150 files) |
| New API tests: `test_infra_tools.py` (ledger chain, multi-host quorum, manifest refs), mail delivery failure test | **PASS** 12 + 1 |
| Agent (local) | **PASS**: 139 passed, 8 skipped (no local ZAP/targets); ruff and mypy clean |
| Web (local): vitest, tsc, lint | **PASS**: 28/28 |
| E2E (Playwright, local, production build, veraPDF) | **PASS**: 48/48 |
| Replicator acceptance | **PASS 17/17** |
| Release gate | **PASS 15/15** |
| CA rotation drill | **PASS 21/21** |
| CI | see *Final verification* (GitHub Actions, 6 jobs) |

No existing test was deleted, skipped or weakened.

## 9. Documentation

Updated:

* `docs/RISK_REGISTER.md`: R8, R24, R36, R37, R38, R39, R44 updated; R45–R48 added;
* `docs/OPERATIONS.md` §25;
* `SECURITY.md`;
* `docs/DR_SECOND_HOST.md`;
* `docs/QTSP_EVALUATION.md` §6;
* `docs/VULNERABILITY_EXCEPTIONS.md` (new);
* `infra/release/README.md`, `infra/archive-replica/README.md`.

## 10. Missing external resources (owner action)

1. A second physical host or cloud account in another zone: DR multi-host and Vault HA
   across hosts.
2. An account at another provider, with an independent administrator, for the
   secondary archive.
3. A QTSP contract plus sandbox (certSIGN / Trans Sped / STS, …), then one real
   qualified certificate for one signer.
4. A public domain, a DNS zone, and an SMTP provider account (with DKIM key and
   bounce mailbox).
5. A decision on registry publishing (GHCR visibility/billing), or another registry.
6. Custodians (3 of 5) for:
   - the pilot CA rotation (before 2027-02-12);
   - the rotation of the primary archive read-only credential (R48).

## Final verification

Pilot, release `f8edc49bd7c6` deployed from registry digests
(`infra/release/releases/f8edc49bd7c6.json`):

| Check | Result | Evidence |
|---|---|---|
| Promotion + release gate + deploy from digests | **PASS** | `r46-promote-f8edc49.log`, `r46-deploy-f8edc49.log` |
| Running api image: no setuid/setgid files, CapBnd 0, NoNewPrivs 1, uid 10001 | **PASS** | `r46-deploy-f8edc49.log` |
| db-integrity-check, runtime privileges, alembic 0011, MFA login | **PASS** | `r46-deploy-f8edc49.log` |
| Rollback 264cdcb ↔ f8edc49 through the gate | **PASS** | `r45-rollback.log` |
| Mail outage: failures logged without PII, `MailDeliveryFailing` / `MailDeliveryFailed` fired, delivery recovered (local catcher, synthetic recipient) | **PASS** | `r47-mail-outage.log` |
| Replicator on the release image: graceful stop, run outcome `ok` | **PASS** | `r38-replica-test.json` |
| Post-deploy backup `cyberaudit-20261217T231802Z` + `backup-verify --expected-revision 0011` | **PASS** | `r46-postdeploy-backup.log` |

CI on commit `3460d02` (part 4) and on the commit that adds this section: see
the GitHub Actions run of the branch; the final report gives each job's result.
