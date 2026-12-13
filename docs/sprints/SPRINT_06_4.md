# Sprint 06.4 — Final Pilot Hardening & Production Readiness Gates

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 06.3 (`a700cb6`).

**Goal:** close or measure the remaining production-readiness gates of the pilot:
- Vault HA and key protection (R30);
- WORM administration (R31);
- mandatory MFA (R34) and rate limiting (R35);
- real e-mail and public TLS (R32/R36);
- DR with a representative volume (R8);
- log integrity including the Local Agent (R10);
- one demo audit run.

The product is **not production-ready**. R24 stays **INCOMPLETE**: no QTSP is
integrated and no real qualified signature has been validated. A separate security and
operational assessment is required before production. Sprint 07 has not been started.

**Status legend:**
- **PASS**: implemented, and the checks that cover it were run and passed;
- **FAIL**;
- **INCOMPLETE**: partly done, or blocked by something outside the repository;
- **NOT EXECUTED**: exists, but was not run;
- **NOT IMPLEMENTED**.

**Data:** all pilot data is synthetic (`*.example.com`, generated names, and the
synthetic volume of §6). No real client data and no real accounts or credentials were
used.

**Evidence:** `docs/evidence/sprint-06-4/` holds the raw outputs without secrets.
Synthetic credentials stay outside the repository.

## Summary

| # | Objective | Status |
|---|---|---|
| 0 | Inspection | **PASS** |
| 1a | R30 Vault HA: 3 raft nodes, client failover, node loss, leader kill, quorum loss (fail-closed), node disk loss | **PASS** (on one host) |
| 1b | R30 key protection: shares encrypted per custodian (OpenPGP), rekey, initial root revoked, break-glass by quorum and revoked | **PASS**; one defect found and fixed during R8 (lost break-glass token) |
| 1c | R30 loss of the main host / real multi-host HA | **NOT EXECUTED** (no second host). R30 is **INCOMPLETE** |
| 2 | R31 WORM: separate roles, protection against early deletion, policy-change detection and alerts, existing locks, expiry, repair after misconfiguration | **PASS** (30/30). Residual: the retention admin can lower the default rule (detected, repairable); the host or storage admin can destroy the archive (R38) |
| 3 | R34 MFA mandatory for every role; recovery codes; lost device; controlled admin reset; notification; brute force; revocable sessions | **PASS** |
| 4 | R35 rate limits per IP and identity on every flow, no enumeration, progressive backoff, logs, alerts, distributed attack | **PASS** |
| 5a | R32 e-mail, application side: bounces and complaints, suppression, Return-Path, SPF/DKIM/DMARC generator and checker | **PASS** (tests) |
| 5b | R32 real provider, sending domain, DNS validation | **INCOMPLETE** (no account or domain provided) |
| 5c | R36 ACME integration (issue, renew, alerts), tested with Pebble | **PASS** (test CA) |
| 5d | R36 public domain and publicly trusted CA | **INCOMPLETE** (no domain provided) |
| 6a | R8 DR with a representative volume (655 MB database, 975 k rows, 200 MB objects), new infrastructure on the same host | **PASS**: RPO 59.7 s, healthy in 2 min 40 s, verified in 3 min 12 s |
| 6b | R8 DR on another physical host or site | **NOT EXECUTED**. R8 is **not closed** |
| 7 | R10 log integrity incl. Local Agent (opt-in, outbound only, dedup, ids, order, retry, retention, tamper evidence, alerts, verifiable export) | **PASS** (pilot; agent path tested through the real mTLS gateway) |
| 8 | Demo audit, single run `s06470312e` | steps 1–14 **PASS**; step 15 (client download) **INCOMPLETE**: publication is blocked without a qualified signature (R24), as the policy requires |
| 9 | Tests | see §9 |
| — | R24 qualified signature | **INCOMPLETE** |
| — | Production-ready | **NO** |

## 0. Inspection

Starting point: Sprint 06.3 at `a700cb6` with CI green.

Gaps found:
- single Vault node, with the shares and the initial root token on the host;
- the archive retention administrator could lower the default rule unnoticed;
- MFA optional for client users;
- the recovery limit was per IP only, and there was no per-account lockout backoff;
- no bounce handling or mail DNS tooling;
- no ACME client;
- the DR had only been run on a 21 MB database;
- Local Agent logs were not centralised;
- the demo script ran on import.

## 1. Vault HA and key protection (R30)

The details are in OPERATIONS §23.1; the evidence is in `r30-*.log`.

**What was built:**
- Three raft nodes (`vault`, `vault-2`, `vault-3`), each with its own volumes and TLS.
- Clients (`vault-env`, the secrets agent) take a list of addresses and fail over. The
  first leader-loss test showed that services restarted during the outage could not
  start. Failover was fixed, and the test was repeated and passed.
- `pg_hba.conf` accepts the DB engine login from all three nodes.

**Rekey to OpenPGP-encrypted shares:**
- 5 shares, threshold 3, one per custodian.
- Old shares are retired, and they were refused after the rekey.
- One custodian cannot decrypt another custodian's share.

**Root tokens and restart:**
- The initial root token was revoked; all three nodes refuse it.
- Break-glass root needs 3 custodians and raises an alert.
- `start-after-reboot.sh` is the runbook for a host restart.

| Test | Result |
|---|---|
| graceful stop of the active node | new leader in 14.4 s, services restarted during the outage healthy — **PASS** |
| SIGKILL of the active node | 3.8 s — **PASS** |
| quorum loss (2 of 3 nodes down) | services refuse to start (fail-closed); running API keeps serving; recovery after unseal — **PASS** |
| disk loss of one node | rebuilt and joined in 19 s — **PASS** |
| loss of the main host | **NOT EXECUTED** |

**Defect (found in §6, fixed):**
- **Problem:** `generate-root` overwrote an outstanding break-glass token. The overwritten
  token was still valid but no longer known.
- **Fix:** `generate-root` now refuses while a token is outstanding.
  `revoke-breakglass --all-root` revokes every other root token by accessor.
- **Result:** applied on the restored and on the primary Vault; one lost token was revoked
  on each.

**Limitation:** the custodians' OpenPGP private keys sit on the pilot host, only to
simulate the custodians.

## 2. WORM archive (R31)

The details are in OPERATIONS §23.2; the evidence is in `r31-worm-test.json`.

**Who holds what:**
- Application administrators hold no archive credential.
- The writer, reader and monitor identities cannot delete or weaken locks.
- The retention administrator is the `archive-init` job. Humans can use it only through
  the Vault quorum, and reading the credential raises an alert.

**The retention administrator:**
- cannot delete or shorten locked versions;
- cannot bypass governance or downgrade to GOVERNANCE;
- cannot suspend versioning or delete a bucket;
- cannot administer another bucket;
- **can lower the default rule.**

**Detection and repair of a lowered rule:**
- `archive-watch` writes a canary object every hour and checks the lock it actually
  receives. A drift raises the `ArchiveRetentionDrift` alert.
- `archive-init` restores the rule.
- `--repair-since` extends the retention of objects written during the drift.

**Result:** **30/30 PASS**, including existing locks unchanged, early delete refused,
delete after expiry allowed, and repair.

**The archive is not protected against the host or storage administrator** (R38).

## 3. MFA for every account (R34)

The details are in OPERATIONS §23.3.

- `requires_mfa` is true for every interactive account. A user without an authenticator
  can only enrol one.
- Enrolment gives 10 single-use recovery codes.
- Lost device: sign in with a recovery code, then enrol a new authenticator. Other
  sessions are revoked and the user gets an e-mail.
- Every factor lost: a platform administrator with MFA resets it, with a reason. The reset
  is audited, alerted and has its own rate budget; the user is notified and their
  sessions are revoked.
- There is no permanent bypass.

Tests:
- `test_account_protection.py`: client user and user without membership must enrol;
  single-use codes; wrong MFA codes lock the account.
- `test_mfa_recovery.py`: lost device; replacement needs an MFA session; admin reset;
  the reset endpoint requires a platform admin with MFA.
- `test_auth.py`, `test_tenancy.py` (adapted to mandatory MFA).
- Demo steps 1–3: every role is enrolled at first login.

## 4. Rate limiting (R35)

The limits and their justification are in OPERATIONS §23.4.

- Limits per identity and per IP on login, MFA, recovery codes, MFA reset, password reset
  (per token across IPs), invitations, administrative and sensitive actions, and the
  e-mail webhook.
- Progressive lockout: 15, 30, 60 … minutes, capped at 24 h. The account's sessions are
  revoked and the owner is e-mailed.
- Wrong password, unknown account and locked account give identical answers, including
  the hashing cost.
- Redis-backed and fail-closed.
- Five Loki alerts.

Tests (`test_account_protection.py`):
- an attack spread over 20 IPs is still limited per account;
- 40 users behind one NAT sign in;
- one IP cannot spray 70 accounts;
- MFA limits per minute and per IP;
- a legitimate typo does no harm;
- reset tokens are limited across IPs;
- forgot-password does not reveal accounts;
- MFA resets have their own budget.

## 5. E-mail and public TLS (R32, R36)

The details are in OPERATIONS §23.5–23.6.

**E-mail (R32):**
- Signed webhook for bounces and complaints, and parsing of DSN (RFC 3464) and ARF
  (RFC 5965).
- Suppression list (hash only) and an admin lookup/lift.
- Return-Path envelope sender.
- `mail-dns-records` and `mail-dns-check`: the generated DKIM record was verified with
  dkimpy against a signature.
- Tests: `test_email_events.py` (13), `test_mail_dns.py` (4), `test_mailer.py`.
- **Without a provider account and a domain, real delivery, SPF/DKIM/DMARC alignment
  and bounces were not observed: INCOMPLETE.**

**Public TLS (R36):**
- `infra/edge/acme` (certbot 5.1, hardened container) and the overlay
  `compose.public.yml`.
- Tested against Pebble: issue in 8 s; the chain is trusted only with Pebble's root;
  natural renewal; the CA being down raises an alert; the certificate survives a
  restart.
- CI builds and smoke-tests the image.
- **Without a public domain: INCOMPLETE.**

## 6. DR with a representative volume (R8)

The details are in OPERATIONS §23.8; the evidence is in `r8-dr-drill.log`.

**Volume:**
- Generated by `infra/pilot/drill/synthetic_volume.py`: 975 633 rows, a 655 MB database,
  and 2 000 objects (200 MB).
- Scheduled backup: 35 s; the set is 215 MB.

**Drill:**
- Script: `infra/pilot/drill/dr_drill.sh`.
- Runs in a new Compose project with empty volumes and the three-node Vault.
- Reuses only the archive and the DR kit.

| Measure | Value |
|---|---|
| RPO measured | **59.7 s** (design: backup interval) |
| Time to healthy | **2 min 40 s** after the loss (3 min 03 s from the start of the disaster) |
| Time to verified | **3 min 12 s** (3 min 36 s) |
| Data | 69/70 tables identical (70th: start-up baseline row); `db-integrity-check` OK; `backup-verify` ok (3/3 documents, 2/2 PDF, 2/2 HTML); report SHA-256 identical; 2 000 synthetic objects byte-for-byte identical; MFA login; worker scan; isolation 403 |

**Script mistake (not a product defect):**
- The wrapper started two checks with a pre-Vault path. They failed to start and were
  re-run 18 s later; the re-run time is included above.

**Not executed:**
- a different physical host or site;
- production-size data.

## 7. Log integrity (R10)

The details are in OPERATIONS §23.7 and `docs/AGENT.md`.

**Sources:**
- api, worker, beat, PostgreSQL, storage, archive, Vault, edge, scanner and audit engine
  go through Vector to Loki and the WORM archive.
- Delivery uses a disk buffer and acknowledgements, with alerts.
- Export is hash-manifested and de-duplicated; the audit trail is hash-chained.

**Local Agent:**
- Off by default. It must be enabled by **both** the host operator
  (`CA_AGENT_LOG_FORWARDING=on`) and a client administrator (reason required, audited;
  web card on Technical → Agents, RO/EN).
- It uses only the existing outbound mTLS + signed channel, with no inbound port.
- It sends only its own operational log lines, masked.
- Persistent spool (0600) with sequence numbers and SHA-256 event ids. Events wait in the
  spool and are re-sent after a lost connection, deduplicated by the platform.
- An altered event is refused. Gaps and dropped events are reported and alerted
  (`AgentLogGap`, `AgentLogDropped`).
- Receipts are kept for 30 days. On opt-out, the spool is emptied.

**Schema:** revision **0011** (`docs/DATABASE.md`).

**Tests:**
- `test_agent_logs.py` (8);
- `test_agent_e2e.py::test_local_agent_log_forwarding_through_mtls_gateway`, through the
  real nginx mTLS gateway: consent, 3 events, dead endpoint then resend, opt-out empties
  the spool;
- agent `test_logship.py` (8).

## 8. Demo audit

`infra/pilot/demo/demo_audit.py`:
- importing it has no side effects (tested);
- it refuses an invalid run id;
- a run directory must be new.

Single run `s06470312e` on the pilot over HTTPS (evidence `demo-s06470312e.log`):

| Step | Status |
|---|---|
| 1 login (wrong password 401; MFA enrolment required; API 403 before MFA) | PASS |
| 2 MFA (wrong code 401, 10 recovery codes, notification) | PASS |
| 3 organisations, invitations by SMTP (RO), each role enrols TOTP | PASS |
| 4 audit | PASS |
| 5 scope (provider cannot approve its own scope; client approves) | PASS |
| 6 authorization (EICAR refused; signed PDF scanned clean; client approves) | PASS |
| 7–8 inventory, evidence (ClamAV, encrypted storage) | PASS |
| 9 vulnerabilities (CVE-2021-41773 proposed, never auto-confirmed) | PASS |
| 10 risk, remediation | PASS |
| 11 auditor review, snapshot | PASS |
| 12 four-eyes (lead cannot approve; independent reviewer approves) | PASS |
| 13 PDF/A report (hash = stored) | PASS |
| 14 verification (snapshot, reproducible, PDF/A PASSED; signature request → 409, no QTSP) | PASS |
| 15 client download | **INCOMPLETE**: publication refused without the required signature; the client sees no report |

**Demo script bug:** step 13 printed `X-Content-SHA256 match False`. This came from a
case-sensitive header lookup in the demo script, which is now fixed. An independent check
found the header present and equal to the hash.

**Authorized active scans** were not part of this run (the demo uses a declared
inventory). Scans through the agent are covered by the e2e tests: **NOT EXECUTED in the
demo**.

**Qualified signature:** blocked. No status or rule was changed.

## 9. Tests

| Suite | Result |
|---|---|
| API (pytest, PostgreSQL 16) | **745 passed, 22 skipped** (skips: opt-in live feeds and environment-specific) — PASS |
| Agent (pytest) | **139 passed, 8 skipped** — PASS |
| Web (vitest / tsc / eslint) | **28 passed** / clean / clean — PASS |
| Migrations 0001 → 0011 (tests + pilot upgrade with the synthetic volume) | PASS |
| Tenant isolation (tests + demo + DR) | PASS |
| MFA, rate limiting | PASS |
| Vault recovery (node, leader, quorum, disk, DR restore) | PASS; host loss NOT EXECUTED |
| WORM | 30/30 PASS |
| Logs (agent e2e through the mTLS gateway) | PASS |
| Backup / restore | PASS (DR drill) |
| E2E Playwright | **48 passed** in CI (run 49152511633, commit `54cca8d`); locally 47/48, and the remaining intermittent `public.spec` language test passed when re-run alone — PASS |
| Docker images build (API, web, agent, ACME, …) | CI success — PASS |
| CI per job (`54cca8d`) | API, Agent, Web, Docker, E2E: **success** |

No test was removed, skipped or turned into a mock to get a green run.

**Defects found by CI during the sprint, and fixed:**
- A mypy error in DSN parsing (`get_param` can return an RFC 2231 tuple). This made the
  API job fail from part 4 on; it was not run locally before.
- Mandatory MFA (R34) broke the E2E sign-in of client users, who now land on `/mfa`. The
  E2E tests now enrol and enter fresh TOTP codes like a real user
  (`tests/e2e/mfa.ts`); no assertion was relaxed.
- One CI Docker build failed because a Maven artifact (EU DSS BOM) could not be fetched.
  This was transient, and the next run succeeded.

## 10. Risks

See `docs/RISK_REGISTER.md`.

**Updated:**
- R8, R30: partially mitigated, still open;
- R10, R34, R35: mitigated;
- R31: mitigated with a residual risk;
- R24, R32, R36: INCOMPLETE.

**New:**
- R37: the pilot CA expires on 2027-03-12;
- R38: the archive host or storage administrator;
- R39: a single physical host;
- R40: a pilot image built by overlay;
- R41: synthetic volume in the pilot and its archive;
- R42: lockout used as denial of service.

## 11. Needs an external contract or credentials

- **QTSP** (R24): contract, API credentials, sandbox.
- **Transactional e-mail provider** and a **sending domain** with DNS control (R32).
- **Public domain** pointing at the edge (R36). A public ACME CA needs no contract.
- **Second physical host or site / cloud account** for DR and multi-host Vault
  (R8, R30, R39).
- **Independent archive account or provider** (R38).
