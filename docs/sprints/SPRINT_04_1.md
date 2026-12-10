# Sprint 04.1 — Operational verification and security validation

Date: 2026-12-09 · Version 0.4.1 · No migration · No new feature (fixes only)

Scope: verify that the hybrid engine (cloud scanner + local agent) of Sprint 04 works
operationally and that its security controls hold. Problems found were fixed without
changing the architecture. Sprint 05 was not started.

## Environments used

| Id | Environment | Notes |
|---|---|---|
| CI | GitHub Actions (ubuntu runners) | API with real PostgreSQL, ClamAV, SeaweedFS, nginx; agent with real nmap; Docker builds; Playwright |
| LOCAL | Sandbox container (Ubuntu 24.04), PostgreSQL 16, nginx, nmap 7.95 | pytest suites |
| COMPOSE | Docker Compose project `ca-s041`, profile `technical` | postgres, redis, SeaweedFS, ClamAV, mailpit, migrate, api, worker, beat, agent-gateway (nginx mTLS), cloud-scanner, plus a local agent container and an nginx test target on the Compose network |
| LINUX | Debian 13 container with **systemd 257 as PID 1** (`--privileged`, host network) | stands in for a client Linux host; only the local platform was reachable |

All targets were local and isolated (Compose network `172.18.0.0/16`, loopback test
alias `10.99.0.10`). No third-party or client infrastructure was contacted.

Images in COMPOSE were built from the repository Dockerfiles; because the sandbox egress
proxy needs its CA, the CA was added to the *build* stage of a scratch copy only (not the
runtime image). After the agent fix, Docker Hub rate-limited base image pulls (HTTP 429),
so the scanner image was refreshed by overlaying the fixed `cyberaudit_agent` package on
the image built from HEAD (same dependencies and nmap). The LINUX host image used
`mirror.gcr.io/library/debian:trixie`; `pip` there used the sandbox proxy
(`HTTPS_PROXY`, `PIP_CERT`) — `install.sh` itself was run unmodified.

## Results

Legend — **E**: verified effectively (real run of the component), **A**: verified by
automated tests, **S**: static only, **N**: not verified.

| # | Check | Method | Env | Result | Evidence | Problem found | Fix |
|---|---|---|---|---|---|---|---|
| 1.1 | CI ran for the last Sprint 04 commit `4b8de72` | GitHub API | CI | PASS (E) | run 48398022958: API 161 passed, Agent 64 passed/2 skipped, Web 22 passed + build, Docker 3 images, Playwright 26 passed | — | — |
| 1.2 | CI for the Sprint 04.1 commits | GitHub API, job logs | GitHub Actions | PASS | run 48407246079 on 51a329e: all 5 jobs green | — | — |
| 2.1 | Compose core services healthy | `docker compose up`, `ps` | COMPOSE | PASS (E) | postgres/redis/clamav/mailpit/api/worker healthy; migrations 0001→0004 applied | — | — |
| 2.2 | Gateway mTLS | curl from host | COMPOSE | PASS (E) | no client cert → 403; foreign-CA cert → 400; untrusted server cert → curl exit 60; TLS 1.1 → refused; non-agent path → 404 | — | — |
| 2.3 | API bypass without gateway | curl to API port | COMPOSE | PASS (E) | `/api/v1/agent/heartbeat` without the gateway secret (also with a forged cert header) → 401 `agent.unauthorized` | — | — |
| 2.4 | Cloud scanner enrol + run as documented | docs/AGENT.md commands | COMPOSE | **FAIL → PASS** (E) | after the fix: enrolled, signed heartbeats and claims through the gateway (HTTP 200) | `enroll` stored the path of `--server-ca`, a file mounted only in the one-off enrol container → `FileNotFoundError`, scanner down | CA bundle copied into the state dir (`gateway-ca.pem`, 0600) at enrolment; regression assertion in `test_agent_e2e.py` |
| 2.5 | Gate refuses cloud scan of a private target | eligibility API | COMPOSE | PASS (E) | only `cloud_target_public` fails | — | — |
| 2.6 | Full engagement through the real API | HTTP script (seeded orgs, MFA, scope, authorization, PDF scanned by real ClamAV via Celery, IP attestation by a 2nd admin) | COMPOSE | PASS (E) | document `clean`, audit `IN_PROGRESS` | — | — |
| 2.7 | Local agent task end to end | API task → gateway → agent container → nginx target | COMPOSE | PASS (E) | `HTTP_SECURITY` COMPLETED, 2 evidence `success`, SHA-256 `intact`, cookie value not recorded; HTTP-only target → `PARTIAL` with `incomplete` evidence (`no_https`) | — | — |
| 2.8 | Real nmap in a hardened container | `LIMITED_TCP_CONNECTIVITY` after client consent | COMPOSE | PASS (E) | nmap 7.95, only profile ports, 80/443 open, rest closed; lead cannot self-consent (403) | — | — |
| 2.9 | Emergency stop during execution | target paused, task stop | COMPOSE | PASS (E) with limitation | task `STOPPED`, agent `stopped=True`, 2 evidence `incomplete`, no findings | an HTTP read already blocked is not interrupted (results arrived 8 s later, at unpause) | documented (TECHNICAL_ENGINE, SECURITY); bounded by per-check timeout |
| 2.10 | Audit stop / lift | API | COMPOSE | PASS (E) | task creation 403 while stopped; client user cannot lift (403); client admin lifts; creation 201 | — | — |
| 2.11 | Controlled restart | `restart api`; `stop` / `start` | COMPOSE | PASS (E) with doc fix | executors log `HTTP 502`/`unreachable` and resume; after full stop/start both heartbeat again | bare `docker compose start` fails ("missing dependency web") for a partial stack | documented service-list commands (AGENT.md §6, OPERATIONS §6) |
| 2.12 | Container privileges | `/proc/1/status`, inspect | COMPOSE | PASS (E) | uid 10002, CapEff/CapPrm 0, NoNewPrivs 1, read-only rootfs, no published port, state dir 0700 | `nonces.sqlite` 0644 (inside a 0700 dir) | forced 0600 + test |
| 2.13 | Revocation | client admin / platform admin revoke | COMPOSE | PASS (E) | next request 401, both executors exit 3; audit events `agent.auth denied agent_revoked` | — | — |
| 2.14 | Secrets in logs, token storage | grep of 1777 log lines; DB | COMPOSE | PASS (E) | tokens, passwords, private keys: 0 occurrences; tokens stored as 64-hex hashes; reused token → 401 | — | — |
| 3.1 | `install.sh` | run as documented | LINUX | PASS (E) | user created, venv, enrolment as agent user, unit enabled and started | — | — |
| 3.2 | systemd service and privileges | `systemctl`, `/proc`, `systemd-analyze security` | LINUX | PASS (E) | active, User=cyberaudit-agent (uid 996), CapBnd 0, NoNewPrivs, seccomp 31 filters, exposure **1.2 OK**; files 0600, dirs 0700/0750 | — | — |
| 3.3 | `status` and heartbeat | CLI + platform API | LINUX | PASS (E) | `platform_status: active`; agent `online`, last heartbeat updated | — | — |
| 3.4 | `renew` | CLI | LINUX | **FAIL → PASS** (E) | after the fix: root refused (exit 2, no file changed); agent user renews (new serial, 0600) and the running service reloads it ("certificate replaced on disk") | (a) `renew` as root rewrote key/cert/state as root → service crash-looped with `PermissionError`; (b) a manual renew made the running service exit 3 (old cert refused, treated as revocation) | (a) `enroll`/`run`/`renew` refuse users other than the state-dir owner; (b) on 401 the runner reloads a certificate replaced on disk; tests in `test_runner.py` and `test_agent_e2e.py` |
| 3.5 | Revocation on systemd | platform revoke | LINUX | PASS (E) | exit 3, `NRestarts=0`, unit stays `failed` | — | — |
| 3.6 | `uninstall.sh` | run | LINUX | PASS (E) | service, unit, `/opt`, `/etc`, `/var/lib` and user removed | used token file is left for the operator (installer prints a reminder) | — |
| 4.1 | Invalid task signature | unit + runner tests | LOCAL/CI | PASS (A) | `test_tampered_or_badly_signed`; new `test_tampered_task_is_never_started_or_executed` (no start call, nothing executed) | — | — |
| 4.2 | Expired task | API + agent tests | LOCAL/CI | PASS (A) | `test_operational_limits_and_task_expiry` (never delivered, `EXPIRED`); agent `expired_or_not_yet_valid` | — | — |
| 4.3 | Reused nonce (task / request) | tests | LOCAL/CI | PASS (A) | agent `nonce_reused` (persists across restart); API `replayed_nonce` | — | — |
| 4.4 | Task for another agent | tests | LOCAL/CI | PASS (A) | foreign agent claims nothing, start → 404; agent `wrong_executor`/`wrong_organization` | — | — |
| 4.5 | Revoked certificate | tests + E (2.13, 3.5) | all | PASS | 401 `agent_revoked`, `certificate_superseded` | — | — |
| 4.6 | Authorization expired after creation | test | LOCAL/CI | PASS (A) | queued task → `BLOCKED`; running task → `go=false` | — | — |
| 4.7 | Authorization revoked after claim | **new** test | LOCAL/CI | PASS (A) | `test_authorization_revoked_after_claim_blocks_start`: start `go=false`, results refused, never started | — | — |
| 4.8 | Emergency stop during execution | tests + E (2.9) | all | PASS | `test_local_agent_end_to_end_guard_and_stop`, Compose | see 2.9 | — |
| 4.9 | Cross-organisation access | **new** test | LOCAL/CI | PASS (A) | rival firm and other client: 11 reads and 9 writes → 403/404/422; nothing changed | — | — |
| 5.1 | Scope, authorization, asset, profile, user, executor checked at create | gate checks | all | PASS (A/E) | 20 gate checks listed by eligibility (Compose 2.5) | — | — |
| 5.2 | Re-checked at claim / start / progress | tests | LOCAL/CI | PASS (A) | same `_execution_checks` in every phase; **new** `test_requester_is_rechecked_when_the_task_is_claimed` (removed from team → `BLOCKED`, `requester_assigned`) | — | — |
| 5.3 | Re-checked in the agent | tests | LOCAL/CI | PASS (A) | signature, issuer, executor, organisation, location, profile registry/version/operations, limits, targets, nonce, networks (guard) | the agent cannot itself know authorization validity: it relies on the platform go/no-go before start and every 3 s | by design (documented) |
| 6.1 | SSRF / metadata / loopback / link-local | agent + **new** API test | LOCAL/CI | PASS (A) | guard tests; **new** `test_forbidden_targets_refused_even_inside_an_approved_local_scope`: scope + authorization + attestation of `169.254.169.0/24` accepted by every earlier layer, gate refuses with `target_not_forbidden` | — | — |
| 6.2 | DNS rebinding / resolved IP not allowed | agent tests | LOCAL/CI | PASS (A) | `test_resolution_is_validated_and_pinned`, `test_authorised_name_resolving_to_forbidden_address_is_refused` | — | — |
| 6.3 | Redirect to private / link-local / metadata | agent tests (**6 new cases**) | LOCAL/CI | PASS (A) | `test_redirects_to_internal_addresses_are_not_followed`: metadata, 127.0.0.1, ::1, private, link-local, scheme-relative → `off_target_host`, one request only | — | — |
| 6.4 | Target outside scope | tests + E (2.5) | all | PASS | gate `asset_in_scope`/discovery ranges | — | — |
| 7.1 | Private key protection / permissions | E + tests | COMPOSE/LINUX/LOCAL | PASS | agent key 0600 in 0700 dir (container and systemd); `technical-keys-init` files 0600 in 0700 dir | nonce db 0644 (2.12) | fixed |
| 7.2 | Rotation (renewal) | E + tests | LINUX/LOCAL | PASS | 3.4; automatic renewal at 2/3 of lifetime (unit test) | 3.4 (a)(b) | fixed |
| 7.3 | Revocation | E | COMPOSE/LINUX | PASS | 2.13, 3.5 | — | — |
| 7.4 | Expiry | **new** test | LOCAL/CI | PASS (A) | `test_expired_agent_certificate_is_refused`: valid CA signature and serial, clock past `not_after` → 401 `certificate_expired` | no test existed | added |
| 7.5 | Offline agent | E + **new** test | COMPOSE/LOCAL | PASS | Compose: `unreachable` then resumes; `test_running_task_stops_when_the_platform_cannot_confirm` | — | — |
| 7.6 | Dev keys refused in production | real settings load | LOCAL | PASS (E) | production + dev keys → refused (`CA_TASK_SIGNING_KEY …`); test CIDR override → refused; real keys → accepted | — | — |
| 7.7 | HSM/KMS | review | — | NOT IMPLEMENTED | risks and recovery documented in SECURITY.md | keys are environment secrets | documented |
| 8 | Greenbone / OpenVAS | code review + **new** tests | LOCAL/CI | **INCOMPLETE** (confirmed) | stub only; not in any profile or agent registry; flag on exposes nothing | — | status pinned by tests |

## Classification

**Verified effectively:** CI run; Compose stack (all services, gateway mTLS, API bypass
attempts, cloud scanner enrol/run, local agent tasks with real HTTP/TLS and nmap,
evidence integrity, emergency stop during execution, audit stop/lift, controlled
restarts, container privileges, revocation, secrets in logs); Linux/systemd lifecycle
(install, service, status, heartbeat, renew, revocation, uninstall, privileges, file
permissions); production refusal of development keys.

**Verified automatically:** task security cases (signature, expiry, nonce, other agent,
authorization expired/revoked, cross-organisation), mandate re-checks (requester at
claim), network security (SSRF, rebinding, redirects, forbidden targets in scope),
certificate expiry, offline behaviour, Greenbone status.

**Verified statically only:** none of the checks above (the Sprint 04 static-only items
— install.sh, systemd unit, Compose profile — were run in this sprint).

**Not verified:** installation on a physical or virtual client machine (only a systemd
container); production deployment (real certificates from a public CA, secret manager,
egress-restricted network for the cloud scanner); ZAP inside Compose (ZAP tested
separately against a real ZAP in Sprint 04, disabled by default); Greenbone (INCOMPLETE).

## Tests added (no existing test removed or weakened)

- `apps/api/tests/test_technical_verification.py` (6): authorization revoked after
  claim; expired certificate; cross-organisation access; forbidden targets inside an
  approved scope; requester re-check at claim; Greenbone with the flag on.
- `apps/api/tests/test_agent_e2e.py`: assertions added (gateway CA copied; renewal by
  another process is reloaded through the real gateway).
- `apps/agent/tests/test_runner.py` (+4): identity commands refuse other users; nonce
  store 0600; tampered task never started; stop when the platform cannot confirm.
- `apps/agent/tests/test_operations.py` (+6): redirects to internal addresses.
- `apps/agent/tests/test_integration_status.py` (1): Greenbone not executable.

| Suite | Result |
|---|---|
| API pytest (LOCAL) | **162 passed, 5 skipped** (S3 without `CA_TEST_S3_*`) |
| Agent pytest (LOCAL) | **75 passed, 2 skipped** (ZAP without `CA_TEST_ZAP_URL`) |
| ruff / format / mypy (API, agent) | clean |

## CI after the fixes

Run 48407246079 on commit `51a329e`, all jobs successful:

| Job | Result |
|---|---|
| API (pytest, real PostgreSQL) | 167 passed |
| Agent (pytest) | 75 passed, 2 skipped (ZAP binary not on the runner) |
| Web (vitest + `next build`) | 22 passed, build OK |
| Docker images | api, web, scanner built |
| End-to-end (Playwright) | 26 passed |

## Not production-ready

Critical checks not executed: installation on a real client host, a production
deployment with real certificates and secret management, and HSM/KMS key protection.
The system must not be declared production-ready until these are done.
