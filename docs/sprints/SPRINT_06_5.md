# Sprint 06.5 — Final Deployment Verification & Resilience

Reference commit: `abc6ee9` (end of Sprint 06.4). Branch `claude/awesome-feynman-8tq4ej`.
Date: 2026-12-17. The pilot holds synthetic data only.

The product is **not production-ready**:

* QES stays disabled until a real QTSP is integrated (R24);
* DR on a second physical host was NOT EXECUTED (R39);
* the WORM archive has no second copy (R38).

## Summary

| Area | Status | Evidence |
|---|---|---|
| 1. CI, all jobs (reference `abc6ee9`, then every 06.5 commit) | PASS: 5/5 on `abc6ee9`; 6/6 (new release job) on `bf9e44b` and `264cdcb`; final commit: see the final report | GitHub Actions runs 49167795243, 50117629635, 50120656633 |
| 2. Real RPO: WAL archiving + PITR | PASS (pilot): worst-case RPO **64.5 s** measured; missing/corrupt WAL detected; forged WAL rejected; S3 objects restore 2015/2015 | `r8-pitr-run1.log`, `r8-pitr-run2-worstcase.log`, `r8-pitr-run3-post-deploy.log`, `r8-wal-forged-objects.log`, `r8-s3-objects-restore.log` |
| 3. Reproducible deployment (R40) | PASS (pilot): clean CI build, digests, SBOM, scan; deployed from the artifact; health, migrations, auth, worker, integrity verified | `r40-release-*`, `r40-deploy-verify*.txt` |
| 4. DR on a second host (R8/R30/R39) | **NOT EXECUTED**: procedure and configuration prepared | `docs/DR_SECOND_HOST.md`, `infra/pilot/dr-site/` |
| 5. Archive protection (R38/R31) | PASS for the software controls; **NOT IMPLEMENTED**: recovery after loss of the archive (no second copy) | `r38-*.json`, `r38-archive-outage-*.log`, OPERATIONS §24.4 |
| 6. Lockout DoS (R42) | PASS: implemented, unit/API tests and a controlled pilot attack | `r42-pilot-attack.log` |
| 7. Synthetic data (R41) | Inventory PASS; deletion plan prepared; deletion **NOT EXECUTED** (nothing past retention) | `docs/SYNTHETIC_DATA_PLAN.md` |
| 8. Operational validation | PASS 14/15 steps; publication/client download INCOMPLETE by policy (QES disabled) | `ops-demo-audit.log` |
| 9. Tests and docs | API suite locally 752 passed / 22 skipped; CI per job green; docs updated | §9 |

Defects found and fixed during the sprint:

1. **WAL size.** Uncompressed 16 MiB segments (≈ 23 GB a day) were shipped at first.
   Fix: gzip and `wal_recycle=off`. Twelve early objects (≈ 200 MB) stay locked for
   35 days.
2. **Silent shipper.** Long boto3 retries hid an outage of 2 min. Fix: 3 attempts and
   short timeouts; a failure is now logged after about 25 s.
3. **Release scan gate.** It failed on fixable CRITICAL findings:
   * `cross-spawn` in the npm bundled with the web image: npm, corepack and yarn removed;
   * Go stdlib in `gosu` in the backup image: gosu removed.
4. **Fixable HIGH in pilot-api.** The system pip vendored old urllib3, msgpack and
   pkg_resources. Fix: pip removed; the app runs from `/opt/venv`.
5. **Clean deploy stopped at `db-roles`.** The REPLICATION attribute added for
   `pg_basebackup` broke the R27 backup-role check. The check was kept; a separate
   REPLICATION-only login was created (`cyberaudit_basebackup`).
6. **Monitoring rules on job counters were ineffective** (R43): label renaming,
   counter expiry and sample timestamps. Fixed and verified.
7. **`SHA256SUMS` in the release artifact** listed files that are not shipped. Fixed.

## 0. Inspection

* The pilot was restarted after the host reboot.
* Verified backup **before any change**: set `cyberaudit-20261217T165036Z`,
  `backup-verify` ok.
* Backups before 06.5:
  * daily logical dump plus objects, Vault snapshot and configuration;
  * encrypted, MANIFEST + HMAC, uploaded to the WORM archive (35 days);
  * **no WAL archiving**, so the real RPO was up to the backup interval (24 h). The
    "RPO 59.7 s" of Sprint 06.4 was the gap to the last backup in one drill, not a
    guaranteed objective.

## 1. CI

| Commit | Run | Web | Agent | API | Docker images | Release images | E2E |
|---|---|---|---|---|---|---|---|
| `abc6ee9` | 49167795243 | success | success | success (751 passed, 16 skipped) | success | — | success (48) |
| `12edd84` | 50112408772 | success | success | success | success | **failure** (web gate: fixable CRITICAL) | success |
| `7148464` | 50116136616 | success | success | cancelled (newer push) | success | **failure** (backup gate: fixable CRITICAL) | cancelled |
| `bf9e44b` | 50117629635 | success | success | success | success | success | success |
| `264cdcb` | 50120656633 | success | success | success | success | success | success |

No test was removed, skipped or weakened. Each failing gate was fixed by removing the
vulnerable component, never by lowering the gate.

## 2. Real RPO (R8)

Configuration and procedure: OPERATIONS §24.2; DATABASE "Sprint 06.5".

| Test | Result |
|---|---|
| PITR to the end of the WAL (base `165613Z`) | 8/8 markers; last transaction 17:02:12.5 |
| Targeted PITR (17:00:20) | exactly the 4 markers before the target |
| Missing segment (5A) | without a target, replay stops **silently** at 16:58:19; with a target, FATAL "recovery ended before configured recovery target was reached"; `verify-wal` detects it |
| Corrupt segment (5B, byte 1000) | "incorrect resource manager data checksum"; same behaviour; detected by `verify-wal` |
| Worst case (base `170647Z`, loss 2 s after the last commit) | 7/10 markers; **RPO 64.5 s** (last recovered commit 17:11:27.66, loss 17:13:03.27); fetch + verify + replay 23 s |
| Forged WAL objects (renamed, altered, forged) | 4/4 rejected; the genuine copy accepted |
| S3 objects restore into an isolated store | 2015/2015 objects identical (SHA-256) |
| Post-deploy restore (set `181241Z`, base backup by the new login) | the demo audit created after the base backup was recovered; replay 24 s |
| Storage connection lost (archive outage) | WAL pending grew to 3, `wal shipping failed` logged; caught up in 36 s after recovery |

Design bound: open segment ≤ 60 s + shipping ≤ 20 s + upload ≈ 85 s. RTO for the
database alone at this volume: under 30 s from the archive. The full DR RTO
(Sprint 06.4) was 3 min 12 s.

## 3. Reproducible deployment (R40)

Procedure: OPERATIONS §24.1.

* **Base digests:**
  * `python:3.13-slim@sha256:168d3a5d…82a7`
  * `ghcr.io/astral-sh/uv:0.11@sha256:77280f2f…2eb7`
  * `node:22-alpine@sha256:83d923b3…6400`
  * `maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a…d237`
  * `postgres:16-alpine@sha256:38fc304a…79d6`
* **Tools:**
  * syft 1.58.0 `@sha256:1be4f32a…9fda03`
  * trivy 0.77.0 `@sha256:6c905f47…f54a36`
* **Images deployed on the pilot** (from the CI artifact; IDs equal to `BUILD-RECORD.txt`):

| Image | `bf9e44b` (first deploy) | `264cdcb` (current) |
|---|---|---|
| pilot-api | `sha256:fda39d87aaab426c48189f7dfd815eee3fc73577b4e75b67b4eba973324f2e6a` | `sha256:62075cd34eb3184b899600473dd416c070dbae95cca64b93d15abcc4e833270a` |
| pilot-web | `sha256:33ee86255f20e5640f7a6f15e906219565cd6e7d901ed8f62ea9376f59a088b8` | `sha256:280c73548d199bd3df1c0a85ea5584fdcec858167b2de7c40119908a36fb4999` |
| pilot-backup | `sha256:40193953e3f1c439f02c01bdbeb6d10bced998777a9782acff51eada54b11b52` | `sha256:f7ec8c1db670ca1d5e71952fea16759716c32285495a197cffa0613ac8caf573` |

These are local image IDs (config digests). There is no registry, so there are no
registry digests. The registry was not modified.

* **Scan** (trivy, `264cdcb`):
  * pilot-api: 49 HIGH, 0 CRITICAL, **0 fixable HIGH/CRITICAL**, 0 secrets;
  * pilot-web: 0;
  * pilot-backup: 0.
* **SBOM:** SPDX JSON per image, in the artifact. Hashes are in `SHA256SUMS`.
* **Deploy checks**, on both deploys:
  * edge ready 200;
  * `alembic_version` 0011;
  * `db-check-privileges` OK (api, worker);
  * login + MFA authenticated;
  * worker ping;
  * `db-integrity-check` matches the baseline;
  * `backup-verify`: report PDF/HTML 4/4, documents 5/5, 0 mismatches.
* **Not available:**
  * image signing and SLSA provenance attestation (not implemented);
  * the full API build in this environment, because the veraPDF download fails
    locally. Builds run in CI.

## 4. DR on a second host

**NOT EXECUTED.** No second host and no valid cloud credentials were available. It was
not simulated with containers on the same machine.

Prepared in `docs/DR_SECOND_HOST.md`:

* topologies A/B/C;
* resources: host, network, DNS, custodians, archive access;
* a 10-step procedure;
* expected objectives.

Configuration examples are in `infra/pilot/dr-site/`.

## 5. Archive protection (R38/R31)

Role matrix and limits: OPERATIONS §24.4.

| Test | Result |
|---|---|
| premature deletion, shortened retention, governance bypass, downgrade, versioning suspend, bucket delete (`worm_test`) | 30/30 PASS (break-glass by custodians 2, 4, 5; revoked) |
| hash verification of the archive (`s3_tool archive-verify`) | 23 sets, 0 failed |
| archive unavailable (2 outages) | backup kept the set locally with an ERROR and uploaded it later; WAL caught up; `ProbeFailed` fired |
| admin compromise | application admin: no credential; retention admin: cannot destroy locked data (tested); storage admin: can destroy (limit, not testable without destroying the pilot archive) |
| archive recovery | objects and database restored from the archive (§2); recovery **of** the archive after its loss: **NOT IMPLEMENTED** (no second copy) |

## 6. Lockout DoS (R42)

Design: SECURITY.md "Sprint 06.5"; OPERATIONS §24.5. Brute-force protection is kept.

Tests:

* `tests/test_account_protection.py`: 7 new tests and 1 rewritten;
* `tests/test_auth.py`: 1 adapted.

Controlled pilot attack on the synthetic accounts `outsider.9d8f61` and
`reviewer.9d8f61`:

| Step | Result |
|---|---|
| 5 wrong passwords from .60, then the right one | 401 × 6; `auth.source_locked` (15 min); `login_source_blocked` mail |
| owner from the known source .50 at the same time | 200 → MFA → authenticated |
| unknown address / blocked source / wrong password | identical 401 `invalid_credentials`, 81–93 ms |
| 24 sources × 1 wrong password on B | attack mode after the 20th (`auth.distributed_attack_detected`, 60 min); the next 4 denied `attack_mode_unknown_source` |
| right password from a new source during attack mode | 401 (same answer) |
| owner of B from the known source | 200 → MFA → authenticated |
| alert / mail | `DistributedLoginAttack` firing 5 s after detection; `login_attack_detected` mail |
| account state | `locked_until` NULL, `failed_login_count` 0 for both accounts |

A repeated owner sign-in within the same 30 s window was refused at MFA. That is
TOTP replay protection, not lockout; the next window succeeded.

## 7. Synthetic data (R41)

The inventory and the plan are in `docs/SYNTHETIC_DATA_PLAN.md`.

* Nothing was deleted.
* WORM sets are locked until 2027-01-21 at least, and logs until 2028-01-21.
* Docker volumes of unknown origin were left in place.

## 8. Operational validation

Demo audit (`infra/pilot/demo/demo_audit.py`, once, on the deployed images), 49 s:

| Step | Status |
|---|---|
| login | PASS |
| MFA | PASS |
| organizations + invitations | PASS |
| audit | PASS |
| scope approval | PASS |
| authorization (EICAR refused, ClamAV) | PASS |
| inventory | PASS |
| evidence | PASS |
| vulnerability analysis | PASS |
| risk | PASS |
| auditor review | PASS |
| four-eyes (self-approval 403) | PASS |
| PDF/A report (veraPDF PASSED, stored hash) | PASS |
| hash verification (snapshot, artifacts, reproducible) | PASS |
| client download | **INCOMPLETE**: publication refused without the required signature (409); QES disabled; no bypass |

Also checked:

* password reset (EN): old password refused, new password needs MFA, the old session
  is revoked;
* audit completion by the lead auditor: 403, because completion needs review
  permission (separation of duties).

Backup and restore after the deploy: §2 (post-deploy restore) and §3.

## 9. Tests

| Suite | Where | Result |
|---|---|---|
| API (pytest, real PostgreSQL + Redis) | local, at `7148464` | 752 passed, 22 skipped (576 s) |
| API lint/types (ruff, ruff format, mypy) | local | clean |
| API, Web, Agent, Docker, Release images, E2E | CI `264cdcb` | all success |
| Pilot drills | pilot | §2–§8 |

Not executed:

* the Agent and Web suites locally: run in CI only;
* DR on a second host;
* the archive-loss recovery;
* a live QTSP signature;
* real e-mail and DNS providers;
* public ACME.

## 10. Risks

Register: `docs/RISK_REGISTER.md`.

**Mitigated for the pilot:**

* R8: PITR in place; second host not executed;
* R40;
* R42;
* R43: monitoring defect found and fixed in this sprint.

**Open:**

* R24: no QTSP;
* R37: CA expiry 2027-03-12;
* R38: host administrator, no second archive copy;
* R39: single host;
* R44: unfixed upstream vulnerabilities.

**Accepted:** R41 (synthetic data).

## 11. Needs an external contract or credentials

* a QTSP contract (QES);
* a second host or a cloud account (DR, independent archive);
* an e-mail provider and domain (SPF/DKIM/DMARC);
* a public DNS name for ACME;
* a container registry with signing.
