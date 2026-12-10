# Sprint 04.2 — Operational hardening, cancellation safety and deployment validation

Branch `claude/awesome-feynman-8tq4ej`. Commits: `453e3da` (cancellation, ZAP tests, key
hardening, audit trail) and the follow-up commit with the Compose/Linux findings, fixes
and this report. Sprint 05 was not started. **The product is not production-ready.**

Legend: **REAL** = executed against real components (processes, sockets, containers,
ZAP, systemd); **AUTO** = automated test in the suites; **NOT EXECUTED**; **INCOMPLETE**.

## 1. Cancellation safety (§2)

Implemented in the agent (`operations/base.py`, `runner.py`, operation modules) and the
platform (`halt_state`, `termination`). Model and bounds: `docs/TECHNICAL_ENGINE.md` §11.

| Requirement | Implementation | Verification |
|---|---|---|
| Per-operation timeout + global deadline | `OpContext.timeout()`, per-operation budget, task deadline watchdog | AUTO (real tarpit sockets) |
| Cooperative checks before/after each operation | `check()` in the runner and inside operations | AUTO |
| Close sockets | `CancelScope` + watchdog (TLS socket registered before the handshake) | AUTO: blocked HTTP read stopped in < 1.5 s, peer sees the close |
| Kill processes | nmap in its own session, `killpg(SIGKILL)` | AUTO: process group gone (`pgrep`) |
| Unresponsive worker | 10 s grace → `worker_unresponsive`, exit 4, systemd restart | AUTO |
| Evidence incomplete, never complete | interrupted/unfinished → `incomplete`; SUCCESS downgraded on interruption | AUTO + REAL (Compose) |
| Stop at task / audit / agent / organization / platform | existing stops + `halt_state` | AUTO (all 5 levels); REAL: audit level in Compose |

Required tests: cancel during HTTP request ✔, TLS timeout ✔, DNS timeout ✔ (bounded, not
abortable mid-flight — documented), Nmap cancel ✔, cancel after claim ✔, cancel racing
completion ✔, unresponsive worker ✔, incomplete evidence after interruption ✔ — all AUTO
in `apps/agent/tests/test_cancellation.py` and `apps/api/tests/test_halt_state.py`.

REAL in Compose: target paused (`docker pause`), TLS_SECURITY running, audit stop →
`STOPPED/awaiting_executor` at once → `executor_confirmed` after 3.2 s (2.5 s in the
audit log, stop → `technical.task_halt`), evidence `incomplete`, `aborted_io: ["stopped"]`.

Limits (not hidden): a DNS query in flight runs to its 5 s bound; delivery of a stop
depends on the 3 s go/no-go polling; Python cannot kill a thread — a stuck one is
abandoned and the process is restarted.

## 2. ZAP passive (§3)

| Check | Result |
|---|---|
| ZAP 2.17.1 in CI (agent job), passive only | REAL in CI and locally (agent suite 106 passed, 0 skipped) |
| Missing headers / weak HTTPS / hardened app / out-of-perimeter / expired-stopped task / stop during fetch | AUTO against real ZAP and local targets |
| End-to-end WEB_PASSIVE_ANALYSIS in Compose | REAL: hostname asset, domain verified by a real DNS TXT lookup (local authoritative test DNS on the isolated network), scope v3 + new authorization (PDF scanned clean by real ClamAV), task COMPLETED, 1 evidence, 8 findings all `DETECTED` (human review), cookie value not stored, raw report with ZAP version, calls and timestamps |
| Endpoints used | version, setMode=safe, accessUrl, recordsToScan, alerts — no spider, no active scan |

Findings during the run: (1) ZAP resolves names itself → first run `unavailable`
(`zap_unavailable`, correctly not reported as success); fixed in the test stack by giving
ZAP the scanner's resolver, documented. (2) ZAP contacted `cfu/news/tel.zaproxy.org` →
`-silent` added to Compose and CI, verified no more lookups. (3) ZAP logs its API key at
start-up (also with `-configfile`) → documented risk R4.

## 3. Linux agent (§4)

Debian 13 (trixie) **container** with systemd 257 as PID 1 — **not a VM**. Independent
VM: **NOT EXECUTED** (no VM infrastructure available). No client infrastructure used.

REAL: install.sh (dedicated `cyberaudit-agent` user, venv, enrolment with a single-use
token), process runs as the agent user, state dir 0700 and files 0600 owned by the agent
user, `/etc/cyberaudit-agent` 0750 root:agent, `systemd-analyze security` exposure 1.2,
heartbeat online, gateway down → `agent.offline` / back → `agent.online`, key chmod 644 →
refused (exit 2), state dir 0755 → reset to 0700 by systemd / refused when run manually,
revocation → exit 3 and no restart, uninstall removes files, unit and user. Journal and
`agent.log` contain no token and no private key.

Defect found and fixed: with an exposed key systemd restarted the agent every 30 s
forever → `RestartPreventExitStatus=2 3` (verified: stays `failed`, `NRestarts=0`).
Certificate renewal: AUTO (agent suites, S04.1 REAL run); not re-run on systemd this
sprint.

## 4. Keys and certificates (§5)

AUTO (`test_key_hardening.py`, `test_key_files.py`): generation, 0600/0700, dev keys
refused in production, invalid/mismatched/expired/non-CA material refused, reuse between
roles refused, errors without secrets, rotation/renewal, revoked certificate refused,
agent certificate capped at CA expiry, `kms`/`hsm` refused. KMS/HSM: **interface only**
(`KeyProvider`), not implemented — risk R1. Real leak found and fixed: a validation error
printed part of a secret (`hide_input_in_errors=True`). No private key in the repository,
images or versioned configuration.

## 5. Greenbone (§6)

**INCOMPLETE**, unchanged in substance: stub only, `CA_GREENBONE_ENABLED=true` now refused
at start-up, UI text corrected to "not implemented", no button, no results.

## 6. Docker Compose technical (§7)

REAL on an isolated project (fresh volumes, random temporary secrets, dev CA/keys —
**not a production deployment**): start from zero, migrations 0001→0004, health checks,
API/worker/beat/Redis/PostgreSQL/ClamAV/S3/gateway/cloud scanner/ZAP, persistence after
`down`+`up`, outages and recovery (table in `docs/OPERATIONS.md` §7), container users,
secret search in logs.

Defects found and fixed:

| Defect | Fix | Verification |
|---|---|---|
| Gateway kept the API's old IP after `api` was recreated → HTTP 502 for all agents | nginx `resolver` + `server api:8000 resolve` | REAL (recovered without gateway restart) + AUTO (`test_agent_e2e.py` uses the template) |
| PostgreSQL down → connection dropped with no HTTP response | handler: 503 `server.unavailable`, no driver details | REAL + AUTO (`test_dependency_outage.py`, real closed port) |
| Redis down → login 500 | limiter fails closed with explicit 503, 2 s timeouts | REAL + AUTO |
| ZAP unsolicited outbound requests | `-silent` | REAL |

Not defects but documented: ClamAV down → uploads `error`, download/submit refused,
automatic rescan when back; `/health/ready` checks only the DB; container logs lost on
recreation; SeaweedFS logs its access key ID.

## 7. Observability (§8)

AUTO (`test_observability.py`) + REAL (Compose audit log): created, gate per phase,
claimed+signed (key id, payload hash), started, emergency stop, result, halt
(confirmed/unconfirmed), agent offline/online, revoke — correlated by task id,
`execution_id`, executor id, UTC timestamps. No secrets in audit details or logs. Change
in the follow-up commit: the signing facts moved from a separate `signed` task event into
the `claimed` event (CI on `453e3da` failed because the existing lifecycle test pins the
event kinds; the existing test was not modified).

## 8. Tests (§9)

| Suite | Result |
|---|---|
| API pytest + coverage | 198 passed, 5 skipped, 0 failed; coverage 91% (no threshold configured — none lowered) |
| — skipped | 5 × `test_storage_s3.py`: `CA_TEST_S3_ENDPOINT` not set locally; they run in CI against SeaweedFS |
| Agent pytest (with real ZAP 2.17.1) | 106 passed, 0 skipped |
| Web Vitest | 22 passed |
| Playwright | 26 passed (§8.1) |
| ruff / mypy (API, agent), tsc, eslint | clean |
| Docker build | API and web images built locally; agent image: local build NOT EXECUTED (sandbox has no PyPI access inside `docker build`), built by the CI job |
| Docker Compose technical | REAL (§6) |
| ZAP integration | REAL (§2) |

Existing tests: none deleted, no assertion weakened. One harness line of
`tests/test_agent_e2e.py` was adapted: the string it substitutes in the production nginx
template (`server api:8000;` → `server api:8000 resolve;`), because the template changed.

### 8.1 Playwright

26 passed locally (production build `next build` + `next start`, real API on the e2e database, EICAR-only clamd test double locally; CI uses real ClamAV). The halt-state alert on the task page is not covered by an e2e test (type-checked only).

## 9. Status summary

| Item | Status |
|---|---|
| Cancellation | implemented with documented bounds; REAL + AUTO |
| ZAP passive | works (REAL), off by default |
| Linux agent | REAL in a systemd container; VM NOT EXECUTED |
| Compose technical | REAL (test stack); production deployment NOT validated |
| HSM/KMS | not implemented (interface only), risk R1 |
| Greenbone | INCOMPLETE |

**Forbidden in production until fixed:** development CA/task key (refused by code),
`CA_TECHNICAL_TEST_PUBLIC_CIDRS` (refused), SeaweedFS/Mailpit dev services, deploying the
agent to client hosts before a VM validation, ZAP without an egress-restricted network
and shared resolver, any reliance on Greenbone. Risk register: `docs/RISK_REGISTER.md`.
