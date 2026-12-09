# Sprint 04 — Hybrid technical audit engine (cloud scanner + secure local agent)

Date: 2026-12-09 · Version 0.4.0 · Migration `0004`

Design: `docs/TECHNICAL_ENGINE.md` · Agent: `docs/AGENT.md` · Procedures:
`docs/OPERATIONS.md` §6 · Endpoints: `docs/API.md` (Sprint 04).

## Scope delivered

| Component | Delivered | Tested by |
|---|---|---|
| A Orchestrator | Task creation only through `require_active_testing_allowed()`; gate re-run at claim, start and each progress report; every decision logged | `test_technical.py`, `test_agent_e2e.py`, e2e |
| B Cloud workers | `apps/agent` in cloud mode (non-root image, Compose profile `technical`); only public, validated targets | `test_agent_e2e.py` (real nginx mTLS + real agent) |
| C Local agent | Same runtime in local mode; private ranges only inside the approved network; systemd unit, install/uninstall | `test_agent_e2e.py`, agent tests; packaging checked statically |
| D Agent management | Single-use hashed tokens, CSR enrolment, automatic certificate renewal, revocation, heartbeats | `test_technical.py`, `test_agent_e2e.py`, e2e |
| E Task queue | PostgreSQL table with `SKIP LOCKED`, leases, max 3 deliveries, expiry; no Redis path | `test_technical.py` |
| F Scanners | DNS, TLS, HTTP, Nmap TCP connect (fixed profile ports), local discovery; ZAP passive (off by default); Greenbone **INCOMPLETE** | agent tests (real nmap 7.95, real ZAP 2.17.1 opt-in) |
| G Evidence | Canonical JSON + SHA-256, verified on download and on demand, review, `incomplete` outcome | `test_technical.py`, `test_agent_e2e.py`, e2e |
| H Findings | 28 deterministic rules, 7 statuses, mandatory human note; no invented CVE/CVSS | `test_technical.py`, e2e |
| I History | Task events with reasons, execution history page | e2e |
| J Dashboard | Technical audit pages (ro/en) | Playwright (8 new tests) |
| Emergency stop | Task, audit, agent, organisation, platform; lift never restarts | `test_technical.py`, `test_agent_e2e.py`, e2e |

## Tests and results (all run in this sprint)

| Suite | Result |
|---|---|
| API pytest (real PostgreSQL, nginx mTLS gateway, real agent) | **156 passed, 5 skipped** (S3 tests need `CA_TEST_S3_*`), coverage 90 % |
| of which `test_technical.py` / `test_agent_e2e.py` | 15 passed / 2 passed |
| Agent pytest | **64 passed, 2 skipped** (ZAP without `CA_TEST_ZAP_URL`); with a real ZAP 2.17.1 container: 2/2 passed |
| ruff / ruff format / mypy strict (API and agent) | clean |
| alembic upgrade → check | no drift |
| ESLint / TypeScript / Vitest | clean / clean / 22 passed |
| Next.js production build | OK |
| Playwright (full stack) | **26 passed** (8 new) |
| `docker compose --profile technical config` | valid |
| **GitHub Actions** (run 48396931712, commit `3dcac7c`) | API **161 passed, 0 skipped** (incl. `test_agent_e2e.py` 2 passed through real nginx mTLS; real ClamAV + SeaweedFS); Agent job (real nmap) passed; Web passed; Docker images (incl. `cyberaudit-scanner`) built and smoke-tested; Playwright passed |
| Scanner image | built locally (with the sandbox proxy CA added to a scratch copy of the Dockerfile only): runs as uid 10002, nmap 7.95 |

All network tests use local isolated targets only (loopback, the test alias
`10.99.0.10` on `lo`, a local DNS server and a local HTTP/TLS server). No third-party
infrastructure was scanned.

### Existing tests changed (with reason)

- `test_security_primitives.py`: the production settings fixture includes the settings
  that became mandatory (task-signing key, agent CA, gateway secret); seven negative cases
  added. Nothing removed or relaxed.
- `tests/e2e/workflow.spec.ts`: one text assertion. The gate panel no longer says that no
  scanners exist; it says that technical checks run only through the authorized engine.
- `technical_helpers.ready_engagement` (Sprint 04 helper) gained optional parameters.
- `apps/agent/tests/test_operations.py::test_nmap_connect_scan_on_profile_ports` (new in
  this sprint) asserted that port 22 is closed; on GitHub runners sshd listens there, so
  nmap correctly reported it open. The test now compares every profile port with a direct
  TCP connect (ground truth) and still requires the two test listeners to be open and at
  least one port closed.

## Not verified / incomplete

- **Greenbone/OpenVAS: INCOMPLETE.** Stub adapter only; it is not presented as working.
- ZAP: works against a real ZAP (opt-in test), disabled by default (`WEB_PASSIVE_ANALYSIS`).
- `install.sh` and the systemd unit were not run on a real systemd host (only `bash -n`
  and `systemd-analyze verify`).
- The Compose `technical` profile was not started end to end (config validated).
- The Playwright tests simulate the gateway with its secret header; the real nginx mTLS
  path is covered by `test_agent_e2e.py`.
- No HSM/KMS for the signing and CA keys; no agent auto-update.
