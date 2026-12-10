# Sprint 05.2 — Independent Agent Validation, FIRST Verification & Intelligence Integrity

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 05.1 (`7184df8`, `12c94bd`,
`0cd3c27`). Sprint 06 was not started. **The product is not production-ready.**

Legend:

- **PASS**: implemented and covered by automated tests that were run.
- **FAIL**: run, and the result is wrong.
- **INCOMPLETE**: partially done; the limit is stated.
- **NOT EXECUTED**: exists but was not run.
- **NOT IMPLEMENTED**.

## 1. Scope delivered

| Area | Status | Notes |
|---|---|---|
| Agent on a Linux VM — Debian 13.8 (dpkg) | PASS | QEMU VM with its own kernel and systemd, on the development host (§4) |
| Agent on a Linux VM — AlmaLinux 10.3 (rpm) | PASS | same harness; §4.2 |
| VM independent of the development infrastructure (separate host / cloud) | NOT EXECUTED | no cloud credentials in this environment (Compute API answered 401); R7 is not closed |
| Timeout / cancellation on the VM | NOT EXECUTED on the VM | covered by agent unit tests (300 s limit, stop and grace period); not exercised on the VM |
| Windows agent / inventory | NOT IMPLEMENTED | unchanged |
| CVSS v3.1 compared with FIRST's official calculator (base, temporal, environmental) | PASS | 22 612 vectors, 62 094 scores, **0 differences**; runs in CI (§5) |
| CVSS v3.0 / v4.0 / v2 contextual scores | INCOMPLETE | still refused |
| EPSS history immutable at the database level (migration `0007`) | PASS | 10 tests; negative control (§6) |
| CPE map `distro-cpe-map/2`: provenance for every entry, 20 new verified entries | PASS | 38 entries / 84 names; 3 unverifiable items removed (§7) |
| Risk scenarios in RO/EN with values unchanged | PASS | values digest unchanged; number/code parity tested (§8) |
| Security regressions | PASS | full API suite re-run (§9) |
| Statistical calibration of the risk model | NOT IMPLEMENTED | methodological validation only (R18) |

## 2. Decisions

1. **The QEMU VM is not independent infrastructure.** It has its own kernel, systemd,
   package database and network stack (user-mode NAT, addressed from the guest as
   `10.0.2.2`). It runs on the same host as the platform under test, so R7 and R20 are
   reported as *partially mitigated*, not closed.
2. **FIRST's calculator is the reference, our code is the subject.** The official
   `cvsscalc31.js` is downloaded, checked against a pinned SHA-256 and executed isolated;
   any difference fails the run. No in-house implementation is used as the reference.
3. **EPSS history is protected by the database**, not only by the API: triggers refuse
   UPDATE, DELETE and TRUNCATE. A migration that needs to change the table must drop the
   triggers explicitly.
4. **CPE identities are only kept when public sources confirm them.** Confirmation means
   the NVD dictionary has the identity and a CVE configuration contains it. Anything that
   cannot be confirmed is removed, not guessed. An unmapped package is never
   NOT_AFFECTED, and VERSION_AMBIGUOUS and REQUIRES_REVIEW are unchanged.
5. **Risk models unchanged.** `cyberaudit-risk/1` stays active, `/2` inactive. The
   scenarios got Romanian text; their inputs and expected values are byte-for-byte the
   same. No stored assessment or signed report was recalculated.

## 3. Changes to existing tests (controlled, explained)

- `apps/api/tests/test_vuln_inventory.py::test_distro_map_is_exact_and_versioned` (line ~623):
  - the expected map version changes from `distro-cpe-map/1` to `/2`;
  - the expected nginx identities change from `[f5:nginx, nginx:nginx]` to
    `[f5:nginx, f5:nginx_open_source]`.

  Reason: `nginx:nginx` is deprecated in the NVD dictionary (100/100 names) and appears
  in none of the checked nginx CVE configurations, so it cannot match. NVD has used
  `f5:nginx_open_source` since 2024. The other assertions of the test are unchanged.
- `apps/api/tests/test_vuln_risk_v2.py`: adds tests and keeps the existing ones as they
  were. Scenario titles are now `{en, ro}`; the existing assertions read results, not
  titles.
- `apps/web/tests/e2e/vuln51.spec.ts`: adds Romanian and English text checks for the
  validation page.

No test was deleted, skipped, weakened or converted to a mock.

## 4. Agent on a Linux VM

Harness: `apps/api/tests/test_vm_agent.py`, opt-in through `CA_TEST_VM_SSH`. See
`docs/OPERATIONS.md` §9. The platform side is real:

- the FastAPI application;
- PostgreSQL;
- an nginx mTLS gateway;
- the real `install.sh` / `uninstall.sh` and the agent wheel (0.4.0).

### 4.1 Debian 13 — PASS (1 passed, 428 s)

VM: Debian GNU/Linux 13.8 (trixie), kernel 6.12.121+deb13-cloud-amd64, systemd 257.13,
Python 3.13.5, QEMU (TCG), 4 vCPU, 3 GiB.

| Check | Result |
|---|---|
| install (`install.sh`, wheel, enrolment token) | "Agent installed and running", 69–74 s; the token file is removed after use |
| file permissions | `/var/lib/cyberaudit-agent` 700, `agent.key`, `agent.crt`, `gateway-ca.pem` 600 (agent:agent); `/etc/cyberaudit-agent` 750 root:agent; `agent.env` 640 |
| process | runs as `cyberaudit-agent` (uid 999), not root; an unprivileged user cannot read the key |
| systemd hardening | `systemd-analyze security`: exposure 1.2 OK |
| enrolment + mTLS heartbeat | heartbeat stored with hostname, OS and certificate expiry |
| inventory compared with `dpkg-query` on the VM | **326 collected = 326 local** (none missing, none extra); collection `complete`, 1 batch, task 6 s |
| collected raw fields | only `arch, distributor, manager, name, source_package, version` |
| no secrets collected | canary secret planted in `/etc/environment` and a config file; absent from all stored evidence |
| unreadable source (`chmod 000` on the dpkg status) | collection `partial`, source `unreadable` / `permission_or_io`, **0 rows retired**, task FAILED (never a false "clean") |
| stop / start / restart | active after each, NRestarts 0 |
| network cut 150 s (QEMU monitor `set_link off`) | `agent.offline` after 120 s, then `agent.online` after reconnect (159 s offline), no restart of the service |
| reboot | unit active after boot, heartbeat resumed, NRestarts 0 |
| revocation | journal: "identity refused (revoked or certificate expired): exiting", exit status 3, unit `failed`, **no restart loop** (NRestarts unchanged 45 s later) |
| uninstall (`uninstall.sh`) | nothing left (`/opt`, `/var/lib`, `/etc`, unit, user); hostname and canary restored |

### 4.2 AlmaLinux 10 — PASS (1 passed, 557 s)

VM: AlmaLinux 10.3 (Mauve Lion), kernel 6.12.0-264.24.1.el10_3, systemd 257-33.el10,
Python 3.12.16, QEMU (TCG).

| Check | Result |
|---|---|
| install | "Agent installed and running", 92–104 s |
| file permissions, process user, systemd hardening | identical to Debian; process `cyberaudit-agent` (uid 993); exposure 1.2 OK |
| inventory compared with `rpm -qa` on the VM | **379 collected = 379 local** (none missing, none extra), comparing full `epoch:version-release` and arch; collection `complete`, 1 batch |
| collected raw fields | `arch, distributor, epoch, manager, name, release, source_package, upstream_version, version` |
| unreadable source (rpm database made unreadable) | collection `partial`, source `unreadable` / `rpm_exit_1`, 0 rows retired, task FAILED |
| restart, network cut (150 s), reboot | active, NRestarts 0; `agent.offline`, then `agent.online` (210 s offline); heartbeat resumed after reboot |
| revocation | exit status 3, unit `failed`, no restart 45 s later |
| uninstall | nothing left; hostname and canary restored |

The first two AlmaLinux runs failed at the inventory comparison. Both differences came
from the harness, not from the agent:

1. The platform keeps the rpm epoch in the evidence (`evidence.package.epoch`), not in
   the version column. The harness now compares the full `epoch:version-release`.
2. `rpm -qa` lists `gpg-pubkey-*` entries, which are imported signing keys, not
   software. The agent excludes them by design (`inventory_ops.py`). The harness leaves
   them out of the local list and records them (`local_excluded_signing_keys`).

An explicit epoch `0:` is the same version as no epoch for rpm (rpmvercmp), and the
agent reports both as "no epoch".

The checks were not weakened: every software package and every version still has to
match exactly.

### 4.3 Harness fixes made during the runs

These were faults of the harness, not of the agent:

- the nginx prefix directory was 0700, so workers running as `nobody` could not buffer
  request bodies (HTTP 500). It is now 0711, with `tls` and `secrets` at 0700. The
  production image uses nginx's standard temporary paths.
- `/tmp` is tmpfs on Debian 13, so the package directory disappeared at reboot. It moved
  to `/var/tmp`.
- the hostname and canary are now restored by a finalizer, even when the test fails;
- the reference heartbeat for the network cut is read after the cut, which removes a
  race.

## 5. CVSS v3.1 compared with FIRST's official calculator

| Item | Value |
|---|---|
| Artefact | `https://www.first.org/cvss/calculator/cvsscalc31.js` |
| SHA-256 | `0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb` (39 814 bytes; Last-Modified 07 Jun 2024; the same hash as the Sprint 05.1 download) |
| Runtime | Node 22, `node --permission --allow-fs-read=<dir>`, `vm.createContext(Object.create(null))` (no `require`, no `process`), 5 s timeout |
| Vectors | 2 592 exhaustive base + 20 edge + 20 000 random with temporal/environmental metrics (seed 20261210) = 22 612 |
| Compared scores | base 22 612, temporal 16 905, environmental 19 973, library all-X 2 604 = **62 094** |
| Differences | **0** |
| Negative controls | one perturbed score gives 2 differences, exit code 1; a tampered calculator is refused (hash), exit code 2; writes under `--permission` give ERR_ACCESS_DENIED |
| Reproducible | `apps/api/scripts/first_cvss31/README.md`; CI step "CVSS v3.1 against FIRST's official calculator" |

Spec note: for 80 base vectors with S:C, FIRST's environmental score differs from the
base score even with no environmental metric set. This is specification behaviour
(the 0.9731 factor and the exponent 13), and our implementation matches it.

## 6. EPSS history immutability (migration `0007`)

Triggers `vulnerability_epss_scores_no_update_delete` (per row) and
`vulnerability_epss_scores_no_truncate` (per statement) refuse every change.
`tests/test_vuln_epss_integrity.py` has 10 tests:

- new import;
- duplicate import;
- older-date import (current value kept);
- failed import (nothing written, freshness unchanged);
- rollback;
- direct UPDATE, DELETE and TRUNCATE by the application role;
- deleting a feed run only detaches the history rows (`sync_run_id` becomes NULL, scores unchanged);
- the triggers present after migration and absent after downgrade.

Negative control: with the upgrade made a no-op, 8 of 10 tests fail (the 2 that pass
are API-path tests, which were already protected). Alembic: upgrade head → check →
downgrade 0006 → upgrade → check, "No new upgrade operations detected".

## 7. CPE mappings

- **18 existing entries analysed**, all verified again.
- **20 new entries** were added from verifiable sources.
- **38 entries / 84 package names** in total.
- Each entry records `provenance` (NVD CPE dictionary total and sample, distribution
  package presence in Debian, Fedora and Alpine, and a CVE cross-check per identity),
  `verified_at` (2026-12-10), `added_in`, `version_rules` and `limits`.
- Removed: `nginx:nginx`, `libssl1.1` and `curl-minimal` (see
  `docs/VULNERABILITY_INTELLIGENCE.md` §13.1). Added: `f5:nginx_open_source`.
- Tests (`tests/test_vuln_distro_map.py`):
  - provenance is complete for every entry;
  - names are exact and unique, with no fuzzy match (`apache2-custom-build` → no
    identity);
  - an unmapped package is not classified, not correlated and never NOT_AFFECTED;
  - the removed identities are gone.

## 8. Risk model

- `cyberaudit-risk/1` stays active and `/2` inactive.
- All 13 scenarios × 2 models match (`all_match: true`). The scenarios cover missing
  data, stale EPSS, unverified controls, unconfirmed matches, saturation, and
  preservation of historical assessments.
- The model is **not calibrated statistically**.
- Scenario title, justification and missing information exist in RO and EN.
- The digest of all inputs and expected values
  (`6ffec09c1fc9e911920a7826704bcbad92ec89ec95dc67cca5c52ad86b5973a0`) is identical
  before and after translation and is pinned by a test.
- Each scenario has the same numbers and codes in both languages (13 parametrised
  tests).

## 9. Verification (run on 2026-12-10)

- API: ruff, ruff format, mypy strict (`app`, 109 files); pytest full suite **452
  passed, 9 skipped**. The skipped tests need external services: an S3 endpoint, the live feeds, and a VM
  for the harness, which runs separately below. Alembic upgrade → check →
  downgrade 0006 → upgrade → check: clean.
- Agent: ruff, mypy, pytest **131 passed, 8 skipped** (the ZAP tests need a ZAP
  container; CI runs them).
- Web: eslint, typecheck, vitest **28 passed**, production build, Playwright e2e against
  the real stack **38 passed**.
- VM harness: Debian 13.8 **1 passed** (428 s); AlmaLinux 10.3 **1 passed** (557 s).
- FIRST comparison: 0 differences on 62 094 scores.
- CI: see the final report.

## 10. Remaining risks

- **R1**: no HSM/KMS. Open.
- **R7**: agent validated on QEMU VMs (Debian 13, AlmaLinux 10) on the development
  host, not on independent infrastructure. Partially mitigated.
- **R8**: no production deployment. Open.
- **R18**: models not calibrated.
- **R20**: inventory validated on VMs on the development host; Windows not
  implemented.
- **R22**: the map is still small next to a full distribution.

R23 is closed. See `docs/RISK_REGISTER.md`.
