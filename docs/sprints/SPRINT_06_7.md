# Sprint 06.7 — Final CI verification and pilot security closure

**Starting point:** commit `b29b02e` (end of Sprint 06.6), branch
`claude/awesome-feynman-8tq4ej`.

**Scope:**
- closure checks only; no new functionality;
- the pilot is not changed;
- the product is **not production-ready**;
- Sprint 07 has not started.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. CI on exactly `b29b02e`

Run 50182015314:
- event `push`, attempt 1;
- head SHA `b29b02e97dc8b198a29c65bc58a1807136c415f0a9f8bce1111c2a1dbeda9624`;
- conclusion `success`.

| Job | Result |
|---|---|
| API (lint, types, tests) | **PASS** |
| Agent (lint, types, tests against local targets) | **PASS** |
| Web (lint, types, unit tests, build) | **PASS** |
| Docker images build | **PASS** |
| Release images (clean build, SBOM, scan) | **PASS** |
| End-to-end (Playwright) | **PASS** |
| Publish images (GHCR, opt-in) | **NOT EXECUTED**: skipped, because `vars.PUBLISH_GHCR` is not set |

The CI of the commit that closes this sprint is in *Final verification*.

## 2. `b29b02e` compared with `f8edc49`; versions on the pilot

Evidence: `docs/evidence/sprint-06-7/commit-diff-b29b02e-f8edc49.txt` and
`pilot-images.txt`.

**Files:** 14 files changed:
- the replicator script and its compose file;
- 1 test file;
- the release manifest;
- documentation and evidence.

**Code:**
- `infra/archive-replica/replicate.py`: graceful stop, adoption of interrupted
  copies, probe keys excluded. The file is mounted from the host, and the running
  replicator has the same SHA-256 as `b29b02e`;
- `apps/api/tests/test_infra_tools.py`: test only. Tests are excluded from the
  image by `.dockerignore`.

**Configuration:** `infra/archive-replica/compose.yml`, with the image taken from
`CA_API_IMAGE` and a 120 s stop grace period. It is already applied.

**Dependencies:** none changed (`pyproject.toml`, `uv.lock`, `package*.json`).

**Migrations:** none changed (head 0011; the pilot is at 0011).

**Images:**
- the build inputs are unchanged: `apps/api` (app, alembic, Dockerfile), `apps/web`,
  `apps/validator`, `apps/agent`, `infra/verapdf`, `infra/pilot`, `infra/edge`, CI;
- the CI image IDs differ, because the commit label and build time differ and the
  build runs `apt-get upgrade`;
- the SBOMs list identical packages and versions: pilot-api 768, pilot-web 89,
  pilot-backup 87;
- the scan is identical: 49 HIGH, 0 fixable, the same 13 CVEs.

**Conclusion:**
- the diff is documentation, tests and the host-mounted replicator, which is already
  live;
- **no rebuild and no redeploy** of the pilot images.

**Pilot digests (verified):** `verify_deploy.sh` on
`releases/f8edc49bd7c6.json` gives **PASS**: signature, SBOM and gate attestations,
and the image ID of all three images.

| Image | Digest | Containers |
|---|---|---|
| pilot-api | `sha256:fad220dbd9cbea802b5ed738ac7d1daed76d09ca9218d82f8f6d57fe8da0b160` | api, worker, beat, secrets-agent, replicator |
| pilot-web | `sha256:4d2e08131d7a97e2f12ab17a3adf8c4f6c3690af397aeba2a382749fbbdef08d` | web |
| pilot-backup | `sha256:5260efd3455de1dec4ec4c977bf68e021982651694541ee7174b492c65c5e7b8` | backup-scheduler, wal-shipper |

**Finding: FAIL for the release gate's coverage.**

- `cyberaudit-archive-archive-agent-1` and `cyberaudit-archive-archive-watch-1` (the
  primary archive stack, `infra/archive`) run `cyberaudit-pilot-api:local`
  (`sha256:ca863f8c…`, built 2026-12-13). That is not a gate-verified image, and it
  predates the setuid strip.
- `infra/archive/compose.yml` now takes `CA_API_IMAGE`. Its default is unchanged, so
  the running stack is not affected.
- The redeploy is prepared (`docs/OPERATIONS.md` §26.1) and **NOT EXECUTED**: it
  waits for human confirmation.

## 3. R37 — real CA expiry

Evidence: `docs/evidence/sprint-06-7/r37-ca-facts.json`.

| Field | Value |
|---|---|
| Subject | `CN=CyberAudit Pilot CA` |
| Issuer | `CN=CyberAudit Pilot CA` (self-signed root, `CA:TRUE, pathlen:0`) |
| Serial | `1CF3A73D02AF81DCFA475CD8B61CB0BF346E648A` |
| NotBefore | 2026-12-12T00:36:21Z |
| NotAfter | **2027-03-12T00:36:21Z** |
| SHA-256 | `BB:8D:99:1A:25:9C:EA:16:E9:06:95:6B:0B:FF:3B:44:7A:3A:5C:98:54:CB:80:CA:E3:DC:71:90:95:0B:E7:B7` |

**Where it was compared, and the result:**
- `infra/pilot/secrets/pilot_ca.crt`; Vault `pki/ca/pem` and `pki/ca_chain`; Vault
  `pki/issuers`, which has 1 issuer with the same serial; the chains served by
  vault-2, vault-3 and the edge. All give the same certificate.
- There is no intermediate.

**Agents:**
- Agents verify the gateway with the pilot CA (`server_ca_file`). The pilot has 0
  enrolled agents.
- The Agent CA (client certificates) is a separate root:
  - serial `22ECC74F…5790`;
  - valid until 2036-12-09;
  - SHA-256 `4ff09e4c…adabc`.

**Official expiry:**
- **2027-03-12.** The documents already gave this date.
- 2027-02-12 is the internal date by which the rotation must be finished. The
  Sprint 06.6 report called it the "deadline". `docs/OPERATIONS.md` §25.4 now names
  both dates and gives the calendar.

**New findings:**
- the vault-2 and vault-3 node certificates expire **2027-02-11**;
  - they are not renewed automatically;
  - `CertificateExpiresSoon` fires from 2027-01-28;
  - renew them before that date with `vaultctl.py tls-node`;
- the vault-1 node certificate (valid until 2027-12-12) outlives the CA:
  - its chain stops validating on 2027-03-12;
  - the node sends no chain, so the probe shows 2027-12-12;
  - it must be reissued during the rotation.

No certificate was changed, and the old CA was not revoked.

## 4. R48 — rotation of the primary archive credential: **NOT EXECUTED**

| Prerequisite | Status |
|---|---|
| Verified backup | **PASS**: `backup-verify --expected-revision 0011` → ok (`pilot-checks.log`) |
| Authorized operator | **NOT EXECUTED**: none available. The `admin-infra` login belongs to a person. Break-glass needs the custodians. |
| Available custodian | **NOT EXECUTED**: none available. The custodians must also replace the offline DR kit. |
| Rollback procedure | Defined: KV v2 previous version (`docs/OPERATIONS.md` §25.1) |
| Validation mechanism | Defined: `logexport.py` list and read; a replicator run with outcome `ok` and hash checks; write refused; the old key refused (`AccessDenied`) |

Consumers of the credential:
- `archive-agent`, which renders the S3 identities of `archive-storage`;
- the replicator (`primary-reader.env`);
- `infra/pilot/logexport.py`;
- the DR kit (`vaultctl.py escrow`).

**Exact action required:**
1. The authorized operator, or break-glass with 3 of 5 custodians, writes a new
   `secret_key` to `cyberaudit/archive/reader`.
2. The operator follows §25.1 steps 2–8.
3. The custodians replace `archive_reader.env` in the offline DR kit.

The classifier's denial in Sprint 06.6 was not bypassed.

## 5. R44 — governance of the 13 CVEs

`docs/VULNERABILITY_EXCEPTIONS.md` has a new section: *Sprint 06.7 decisions*. Each
CVE gets its own decision.

**Sources checked (2026-12-17):**
- Trivy 0.77.0 (CI scan of `b29b02e`);
- the Debian security tracker: all 13 `open` in trixie, with no fixed version;
- CISA KEV: none listed;
- FIRST EPSS: all below 0.1; the highest is 0.0158;
- `/proc/*/maps` on the running pilot: `libsqlite3` is mapped only in beat; no
  setuid file.

| CVE | Proposed decision |
|---|---|
| CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 (util-linux) | mitigated |
| CVE-2026-119373, CVE-2026-119374, CVE-2026-119379 (sqlite, loaded by beat) | needs investigation (a schedule store without SQLite) |
| CVE-2026-119586 (sqlite CLI) | mitigated (CLI absent) |
| CVE-2025-69720 (ncurses) | accepted temporarily |
| CVE-2026-16742 (systemd-homed) | mitigated (component absent) |
| CVE-2026-54369 (libacl) | accepted temporarily |
| CVE-2026-91094 (dpkg) | accepted temporarily |
| CVE-2026-9538 (perl) | needs investigation (Trivy `fix_deferred` vs Debian `open`) |

**Totals:** 6 mitigated, 4 need investigation, 3 accepted temporarily (proposed),
0 remediated.

**Approval by the security lead: NOT EXECUTED.** Automation does not accept risk.
The review stays on 2027-01-31, because no source gives a reason for an earlier date.

No scanner score was changed, and no finding was hidden.

## 6. Risk register

R8, R24, R36, R37, R38, R39, R44, R45 and R48 were updated with a Sprint 06.7 note.

**Closed this sprint:** none. Every risk that needs external infrastructure, a person
or an approval stays open.

## 7. Tests

| Test | Result |
|---|---|
| API (local, PG16 + Redis) | **PASS**: 765 passed, 22 skipped (opt-in live/VM/real-DSS tests) |
| API lint, format, types | **PASS**: ruff, ruff format, mypy (150 files) |
| Agent (local) | **PASS**: 139 passed, 8 skipped; ruff and mypy clean |
| Web (local): vitest, tsc, lint | **PASS**: 28/28, tsc ok, lint ok |
| E2E (local, production build, veraPDF) | **PASS**: 48/48 |
| Docker build | **PASS** in CI (`b29b02e`). Locally **NOT EXECUTED**: the sandbox proxy blocks `uv sync` in the api build |
| Release gate (`release_test.sh` on `f8edc49`) | **PASS 15/15** (`r45-release-gate-test.json`) |
| Migrations: pilot `alembic_version` | **PASS**: 0011 = head; no migration in the diff |
| Privileges (`db-check-privileges`) | **PASS**: runtime privileges only |
| DB integrity (`db-integrity-check`) | **PASS**: matches the baseline |
| Backup integrity (`backup-verify --expected-revision 0011`) | **PASS**: authorization documents 5/5, PDFs 4/4, HTML 4/4 |
| Pilot digests (`verify_deploy.sh`) | **PASS** for the 3 release images. **FAIL** for gate coverage: archive-agent and archive-watch run a local image |

No existing test was deleted, skipped or weakened.

## 8. Actions for an operator, custodian or authorized person

1. **Archive stack on the release digest** (confirmation needed): redeploy
   `archive-agent` and `archive-watch` (§26.1).
2. **R48:** rotate `archive/reader` (operator or custodians) and replace the DR kit
   (custodians).
3. **R44:** the security lead approves or rejects each proposed decision.
4. **R37:**
   - renew the vault-2 and vault-3 node certificates before 2027-01-28;
   - rotate the pilot CA by 2027-02-12, with custodians;
   - revoke nothing before all clients have migrated.
5. **External resources:** unchanged from Sprint 06.6 §10:
   - a second host;
   - an independent account for the archive;
   - a QTSP;
   - a domain and SMTP provider;
   - a registry decision.

## Final verification

CI on commit `36e694e` (the sprint's changes), run 50186872267, all on that exact SHA:

| Job | Result |
|---|---|
| API | **PASS** |
| Agent | **PASS** |
| Web | **PASS** |
| Docker images build | **PASS** |
| Release images (clean build, SBOM, scan, setuid check) | **PASS** |
| End-to-end (Playwright) | **PASS** |
| Publish images (GHCR, opt-in) | **NOT EXECUTED** (skipped) |

This section was added in a documentation-only commit after that run. The final
report gives that commit's CI.
