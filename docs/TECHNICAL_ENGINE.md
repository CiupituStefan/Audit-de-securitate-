# Technical audit engine (Sprint 04)

The hybrid engine runs **authorized, low-impact** technical checks either from the
platform's **cloud scanner** (public targets) or from a **local agent** installed in the
client's infrastructure (internal targets). It never exploits vulnerabilities, never
brute-forces, never fuzzes and never accepts commands, ports, scripts or scanner
arguments from users.

## 1. Architecture

```
 Browser ──HTTPS──> Next.js ──> FastAPI (orchestrator, gate, evidence, findings)
                                   │  PostgreSQL: technical_tasks (queue), events,
                                   │  evidence metadata, findings, stops, agents
                                   │  DocumentStore "evidence" area (encrypted raw JSON)
                                   ▲
                 nginx agent gateway (mutual TLS, infra/agent-gateway/nginx.conf)
                   ▲                                   ▲
   cloud scanner (apps/agent, mode=cloud)    local agent (apps/agent, mode=local)
   platform-owned, public targets only        client-owned, approved networks only
```

* **Queue.** Tasks are rows in `technical_tasks` (PostgreSQL), claimed with
  `SELECT … FOR UPDATE SKIP LOCKED`. There is no Redis queue an attacker could write to:
  executors can only *pull* through the authenticated agent API, and every claim
  re-runs the authorization gate.
* **Executors.** One runtime (`apps/agent`, Python, no third-party agent framework) with
  two modes. Kind `cloud` executors belong to the platform (no organization); kind
  `agent` executors belong to exactly one client organization (optionally one audit).
* **Pull only.** Executors open outbound HTTPS connections to the gateway; nothing on
  the executor listens on the network.

### Task lifecycle

```
create (gate) ─> QUEUED ─claim (gate, sign)─> CLAIMED ─start (gate)─> RUNNING ─results─> COMPLETED | PARTIAL | FAILED
                   │                             │                       │ progress (gate) ─ denied ─> STOPPED
                   └─ gate denied ──> BLOCKED     └─ lease lapsed ─> QUEUED (new nonce, ≤3 attempts) / FAILED
 any active state ─ stop / revocation / emergency stop ─> STOPPED (never restarted)
 not started before expires_at ─> EXPIRED
```

## 2. Central authorization (`require_active_testing_allowed`)

`app/services/testing_gate.py` stays the **only** authorization point. It is evaluated,
with an `ExecutionRequest`, in the phases `eligibility` (dry run for the UI), `create`,
`claim`, `start` and `progress`. Each decision is written to the audit log
(`technical.gate`, denials included). The checks, all required:

| Group | Checks |
|---|---|
| Engagement (Sprint 02/03) | `organizations_active` (Sprint 18), `audit_status`, `scope_approved`, `authorization_valid`, `asset_same_organization`, `asset_authorized`, `asset_has_identifier`, `asset_in_scope`, `asset_not_excluded`, `asset_control_verified` |
| Requester | `requester_active`, `requester_permission` (`technical:execute`), `requester_assigned` (team member of the audit) |
| Engine / profile | `engine_enabled`, `profile_known`, `profile_enabled` (feature flags), `profile_location`, `profile_target_type`, `profile_needs_hostname`, `profile_client_consent` |
| Target | `cloud_target_public` (cloud: every address public), `target_not_forbidden` (never loopback, link-local, metadata, multicast, reserved), `network_target_approved` (network profiles: inside the approved scope **and** a confirmed IP attestation) |
| Executor | `executor_assigned`, `executor_active`, `executor_kind`, `executor_organization`, `executor_audit`, `executor_profile` |
| Execution | `operational_limits` (live tasks per audit, tasks per day), `task_not_expired`, `task_authorization_current` (the task's scope version and authorization are still the current, valid ones), `no_emergency_stop` |

A task denied at claim/start becomes `BLOCKED` (reasons stored); a denial while running
makes the executor stop at its next progress call. Revoking an authorization, approving
a new scope version, expiring the authorization, revoking the agent or creating an
emergency stop therefore makes queued tasks non-executable and running tasks stop.

There is no alternative path: the browser can only call `POST
/audits/{id}/technical/tasks` (gate), executors can only claim through the agent API
(gate again, then signing), and executors verify the signature themselves.

## 3. Signed tasks

At claim time the API signs the task **for the claiming executor** with Ed25519
(`CA_TASK_SIGNING_KEY`, key id `CA_TASK_SIGNING_KEY_ID`):

```json
{"version": 1, "alg": "Ed25519", "key_id": "t1", "payload": {…}, "signature": "…"}
```

Payload: `iss, task_id, execution_id, nonce, organization_id, provider_organization_id,
audit_id, executor_id, executor_kind, location, profile{key,version,operations}, limits,
targets[{asset_id,hostname,ip}], network, allowed_networks, excluded_networks,
excluded_hostnames, scope_version_id, authorization_id, requested_by, issued_at,
not_after` (integers only, canonical JSON). The SHA-256 of the payload is stored on the
task.

The executor (`apps/agent/cyberaudit_agent/envelope.py`) rejects, without executing:
unknown key id or bad signature, wrong issuer, a different executor id / kind / mode /
organization, an expired or not-yet-valid task, a nonce already seen (persistent SQLite
store), a profile/version it does not know **in its own registry**, operations that do
not match that registry, limits above the registry's maxima, ports outside the profile.

## 4. Profiles (fixed, versioned)

| Profile | Where | Impact | Operations | Notes |
|---|---|---|---|---|
| `PASSIVE_RECON` v1 | cloud, agent | passive | `dns.records`, `tls.certificate` | |
| `DNS_SECURITY` v1 | cloud, agent | passive | `dns.records`, `dns.security` (SPF, DMARC, CAA, DNSSEC) | needs a host name |
| `TLS_SECURITY` v1 | cloud, agent | low | `tls.certificate`, `tls.protocols` | one handshake per protocol version |
| `HTTP_SECURITY` v1 | cloud, agent | low | `http.headers`, `http.redirects` | GET only, same-host redirects, ≤5, ≤1 MiB, cookie values never stored |
| `LIMITED_TCP_CONNECTIVITY` v1 | cloud, agent | low | `tcp.connect` (nmap `-sT` connect scan, fixed ports) | **client consent required** |
| `WEB_PASSIVE_ANALYSIS` v1 | cloud | low | `web.passive` (OWASP ZAP, safe mode, passive rules) | feature flag `CA_ZAP_ENABLED` (off) |
| `INTERNAL_ASSET_DISCOVERY` v1 | agent only | low | `discovery.sweep` (TCP connect to 7 ports, ≤256 hosts of an approved network) | **client consent required** |

Fixed TCP ports (`LIMITED_TCP_CONNECTIVITY`): 21, 22, 23, 25, 53, 80, 110, 143, 443,
445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017.
Discovery ports: 22, 80, 135, 139, 443, 445, 3389.

Limits per profile (timeouts, targets, hosts, connections per second, redirects,
response bytes) are defined in `app/core/technical.py` and duplicated as **maxima** in
the agent registry; the agent refuses anything larger. No profile is aggressive; there
is no "full", "UDP", "OS detection", "version detection", "script" or "vulnerability"
profile.

## 5. Network guard (SSRF / DNS rebinding)

`apps/agent/cyberaudit_agent/netguard.py`:

* names are resolved **once** by the guard; **every** returned address is validated; if
  any address is forbidden the name is refused; the validated address is **pinned** and
  the connection goes to that IP (TLS SNI / HTTP `Host` carry the name);
* always forbidden: loopback, link-local (incl. `169.254.169.254`), metadata addresses,
  multicast, reserved, unspecified, IPv4-mapped forms of those;
* cloud mode: only global (public) addresses; local mode: only `allowed_networks`
  (scope ∩ confirmed attestations, sent signed) minus exclusions;
* redirects are re-validated hop by hop and limited to the same host;
* test-only overrides (`CA_AGENT_TEST_ALLOW_CIDRS`, `CA_AGENT_TEST_PORT_MAP`) are refused
  unless `CA_AGENT_ENVIRONMENT=test`. On the API, `CA_TECHNICAL_TEST_PUBLIC_CIDRS` is
  refused in staging/production.

## 6. Scanner integrations — status

| Integration | Status | How it was tested |
|---|---|---|
| DNS (dnspython) | working | local DNS test server (`apps/agent/tests`) |
| TLS (Python `ssl`) | working | local TLS listeners on 10.99.0.10 |
| HTTP (http.client, manual redirects) | working | local HTTP/HTTPS listeners, redirect to metadata blocked |
| nmap TCP connect | working | real nmap 7.95 against local listeners; fixed command line `-sT -Pn -n --max-retries 1 --host-timeout … --max-rate ≤50 -p <profile ports> -oX - <IP>`; forbidden flags rejected; cancellation kills the process |
| OWASP ZAP (passive) | working, **off by default** | real ZAP 2.17.1 daemon: agent tests in CI (`apps/agent/tests/test_zap.py`, ZAP started by the workflow) against local targets, and an end-to-end WEB_PASSIVE_ANALYSIS run in Compose (S04.2: domain verified through a real DNS TXT lookup, 8 findings `DETECTED`, cookie values redacted). Endpoint allowlist: version, setMode=safe, accessUrl, pscan recordsToScan, alerts. No spider / active scan |
| Greenbone / OpenVAS | **INCOMPLETE** | adapter stub only (`operations/greenbone.py`), not registered; `CA_GREENBONE_ENABLED=true` is refused at start-up (S04.2); the UI says "not implemented" and offers no action; never tested against a real instance |

ZAP residual risk: ZAP resolves the host name itself. The adapter validates the address
before and after; a change marks the result `incomplete` (never evidence). Run ZAP on an
egress-restricted network next to the cloud scanner, bound to localhost, with an API key,
`-silent` (no update/news/telemetry calls) and the **same DNS resolver** as the scanner.

## 7. Evidence

Each check result is stored as canonical JSON, encrypted (DocumentStore area
`evidence`, AES-256-GCM envelope), with the SHA-256 recomputed by the API and compared
with the executor's `raw_sha256` (mismatch → rejected). Metadata: audit, organization,
asset, task, source (cloud/agent), check type, target, collection and reception time,
scanner name and version, profile and version, outcome (`success`, `failed`,
`incomplete`, `unavailable`, `unknown`), size, validation (`received` / `reviewed` /
`rejected`), provenance (executor id, kind, certificate serial, execution id, payload
hash), error code, reviewer and note. If a task was stopped, `success` results are
downgraded to `incomplete`. Raw evidence is visible to the provider side only;
`/verify` recomputes the hash from storage; downloads are logged.

## 8. Findings

Only `success` evidence is normalized (`app/services/technical/findings.py`, 28 rules:
TLS, HTTP headers/cookies/redirect, SPF/DMARC/CAA/DNSSEC, open and risky ports, ZAP
passive alerts, unknown hosts). Fingerprint = SHA-256(rule | asset | target |
discriminator): re-detection increments occurrences; a `RESOLVED` finding re-detected
becomes `REOPENED`; `REJECTED` stays rejected.

Statuses: `DETECTED`, `NEEDS_REVIEW`, `CONFIRMED`, `REJECTED`,
`REMEDIATION_IN_PROGRESS`, `RESOLVED`, `REOPENED`. Confirming or rejecting requires a
note and the `finding:review` permission. The client sees only `CONFIRMED`,
`REMEDIATION_IN_PROGRESS`, `RESOLVED`, `REOPENED`. No CVE or CVSS is generated: a CVE can
only be entered by a reviewer (validated format), severities come from the rule table or
the reviewer, ZAP alerts keep ZAP's own name/CWE/WASC references.

## 9. Emergency stop

Scopes: **task**, **audit**, **agent**, **organization**, **platform**. A stop marks
active tasks `STOPPED` (executors are told at their next progress call and abort running
checks as described in §11), and the gate check `no_emergency_stop` blocks new tasks in that
scope until the stop is **lifted** (lifting never restarts a stopped task). Agent
revocation creates an agent stop automatically. Heartbeats return `stop_all` during a
platform stop. See `docs/OPERATIONS.md` for the procedure.

## 10. Production configuration

| Variable | Purpose |
|---|---|
| `CA_TECHNICAL_ENGINE_ENABLED` | global switch (default true) |
| `CA_TASK_SIGNING_KEY`, `CA_TASK_SIGNING_KEY_ID` | Ed25519 seed (base64) and its id — required in staging/production |
| `CA_AGENT_CA_KEY`, `CA_AGENT_CA_CERTIFICATE` | internal CA issuing executor certificates — required |
| `CA_AGENT_GATEWAY_SECRET` | ≥32 chars, also configured in the gateway — required |
| `CA_AGENT_CERTIFICATE_DAYS` (30), `CA_AGENT_REGISTRATION_TOKEN_MINUTES` (60) | certificate lifetime, token lifetime |
| `CA_AGENT_HEARTBEAT_SECONDS` (30), `CA_AGENT_OFFLINE_AFTER_SECONDS` (120), `CA_AGENT_REQUEST_MAX_SKEW_SECONDS` (300) | |
| `CA_TASK_TTL_MINUTES` (60), `CA_TASK_LEASE_SECONDS` (180) | task expiry and lease |
| `CA_TECHNICAL_MAX_LIVE_TASKS_PER_AUDIT` (3), `CA_TECHNICAL_MAX_TASKS_PER_AUDIT_PER_DAY` (100) | operational limits |
| `CA_ZAP_ENABLED` (false), `CA_GREENBONE_ENABLED` (false) | integrations |
| `CA_TECHNICAL_TEST_PUBLIC_CIDRS` | **test only** — refused in staging/production |

Generate key material with `python -m app.cli technical-keys-init --out-dir <dir>`
(files mode 0600, nothing printed) and move it to the secret manager. Development uses
deterministic, clearly insecure keys and logs a warning.

## Known limitations (verified in Sprint 04.1)

* **Stop latency.** Superseded in Sprint 04.2 by the cancellation model in §11: sockets
  waiting on the network are aborted; only a DNS query in flight runs to its 5 s bound.
* **Greenbone / OpenVAS: INCOMPLETE.** Stub only; no profile references it, the agent
  registry has no such operation and enabling `CA_GREENBONE_ENABLED` exposes nothing
  (asserted by tests).
* **Key storage.** Task-signing key and agent CA key are environment secrets, not in an
  HSM/KMS (see SECURITY.md).


## 11. Cancellation model (Sprint 04.2)

What is guaranteed, and what is not. Nothing here claims an instantaneous stop.

| Mechanism | Where | Bound / behaviour |
|---|---|---|
| Stop delivery | agent polls go/no-go every 3 s while running | ≤ 3 s + network round trip |
| Cooperative check | `OpContext.check()` before and after every operation and between calls | nothing new starts after a stop |
| Socket abort | `CancelScope` registers every socket (HTTP, TLS — registered *before* the handshake, TCP probes, ZAP client); a watchdog thread (0.1 s) calls `shutdown()`+`close()` | blocked `recv`/handshake returns at once; measured < 1.5 s in tests |
| Process kill | nmap runs in its own session; `killpg(SIGKILL)` on stop/timeout | process group gone (asserted with `pgrep`) |
| DNS | dnspython query, `lifetime ≤ 5 s` | **not abortable mid-flight**; at most 5 s; never reported as "no record" |
| Per-operation deadline | `OPERATION_BUDGET_CALLS × per_check_timeout` | operation marked `incomplete` / `operation_timeout` |
| Task deadline | watchdog + check at `not_after` | task interrupted with reason `deadline` |
| Unresponsive worker | runner waits 10 s (`WORKER_STOP_GRACE`) | `worker_unresponsive`: agent process exits with status 4, systemd starts a clean one (the abandoned thread dies with the process) |
| Partial results | every interrupted/unfinished operation | `incomplete`, never `success`, never findings |

The executor reports `termination` with the results (`cancel_requested`, `reason`,
`worker_stopped`, `stop_latency_ms`, `aborted_io`). The platform derives **`halt_state`**
(task API and task page):

| `halt_state` | Meaning |
|---|---|
| `not_applicable` | task not stopped/interrupted |
| `nothing_started` | stopped before any execution |
| `awaiting_executor` | stop recorded; the executor has not reported yet — **do not assume it stopped** |
| `executor_confirmed` | the executor reported that the worker stopped |
| `operation_abandoned` | the worker did not stop within 10 s; the agent process was restarted |
| `unconfirmed` | results arrived without a confirmed stop |

Measured end to end in the Compose stack (target paused, so the TLS checks hung):
audit-level stop → `STOPPED/awaiting_executor` immediately → `executor_confirmed` after
2.5–3.2 s; evidence `incomplete`, `aborted_io: ["stopped"]`.

## 12. Feature status matrix (Sprint 04.2)

| Feature | Status | Verification |
|---|---|---|
| Gate, signed tasks, mTLS, executor binding, nonces | implemented | automated (API/agent) + real Compose runs |
| PASSIVE_RECON, DNS_SECURITY, TLS_SECURITY, HTTP_SECURITY | implemented | automated against local listeners; Compose |
| LIMITED_TCP_CONNECTIVITY (nmap -sT) | implemented | real nmap in tests |
| INTERNAL_ASSET_DISCOVERY (local agent) | implemented | automated |
| WEB_PASSIVE_ANALYSIS (ZAP passive) | implemented, **off by default** | real ZAP in CI and Compose |
| Cancellation / `halt_state` | implemented, with the bounds of §11 | automated (real sockets, processes) + Compose |
| Emergency stop (5 levels) | implemented | automated + Compose (audit level) |
| Linux agent (systemd) | implemented | Debian 13 **container** with systemd as PID 1; **not run on a VM** |
| Greenbone / OpenVAS | **INCOMPLETE** | stub only; flag refused |
| KMS / HSM key storage | **not implemented** (interface only; refused) | risk documented in SECURITY.md |
| Automatic agent updates | not implemented (by design) | — |

## 13. Observability (Sprint 04.2)

The lifecycle can be reconstructed from the append-only audit log, correlated by task id,
`execution_id`, executor id and UTC timestamps: `technical.task_create`, `technical.gate`
(each phase), `technical.task_claim` (signing key id, payload SHA-256, `not_after`),
`technical.task_start`, `technical.emergency_stop`, `technical.task_result`
(`interrupted`, evidence ids, error codes), `technical.task_halt` (termination,
`halt_state`), `agent.offline` / `agent.online` (beat job, once per period),
`agent.revoke`. Task events: `created`, `claimed` (with the signing facts), `started`,
`results`, `halt_confirmed` / `halt_unconfirmed`. Tokens, passwords, private keys and
certificates are never written (asserted by `tests/test_observability.py`).
