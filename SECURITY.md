# Security

CYBERAUDIT PRO stores sensitive information about the security posture of its clients.
Security controls are part of the definition of done for every feature.

## Reporting a vulnerability

Do not open a public issue. Contact the maintainers privately with a description,
reproduction steps and impact. We aim to acknowledge reports within 3 business days.

## Implemented controls (Phase 1 – Sprint 04)

| Area | Control | Where | Tested |
|---|---|---|---|
| Passwords | Argon2id hashing, transparent rehash, policy: ≥12 chars and 3 of 4 character classes | `core/security.py` | ✅ |
| Login | Generic error message, timing equalisation for unknown users | `routes/auth.py` | ✅ |
| Brute force | Per-IP and per-email rate limit (Redis); 5 wrong passwords block the source (account + IP / IPv6 /64) with progressive backoff, distributed guessing switches the account to known-sources-only (Sprint 06.5, R42); account lockout for wrong MFA codes | `core/rate_limit.py`, `services/account_protection.py`, `routes/auth.py` | ✅ |
| MFA | TOTP (RFC 6238), ±1 step drift, replay protection (last used step stored), 10 single-use recovery codes stored hashed | `core/mfa.py` | ✅ |
| MFA policy | Mandatory for platform admins, `org_admin`, `lead_auditor`, `auditor`, `client_admin`; enforced once enabled for any user | `services/users.py`, `api/deps.py` | ✅ |
| Secrets at rest | TOTP secrets and SSO client secrets encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using `CA_ENCRYPTION_KEY`; the key can be replaced (Sprint 15) | `core/crypto.py`, `services/encryption.py` | ✅ |
| Sessions | Opaque 256-bit token, stored as SHA-256, `HttpOnly` + `SameSite=Lax` + `Secure` (enforced outside dev), 30 min idle / 12 h absolute timeout, rotation after MFA, revocation on logout and password change | `services/sessions.py` | ✅ |
| CSRF | Double-submit token (`ca_csrf` cookie + `X-CSRF-Token` header, also bound to the session hash) on all state-changing authenticated requests; `Origin` allow-list check on every unsafe request (covers login CSRF) | `api/deps.py`, `core/middleware.py` | ✅ |
| Authorization | RBAC permission matrix per membership role (`core/rbac.py`); platform-admin flag; role/organisation-kind compatibility; client admins cannot grant `org_admin` | `api/deps.py`, `routes/organizations.py` | ✅ |
| Tenant isolation | Every org-scoped route resolves the tenant via membership; cross-tenant access returns 404; queries filter on the tenant id | `api/deps.py` | ✅ |
| Audit log | All auth events, MFA changes, permission denials and admin changes recorded with actor, IP, user agent, request id. UPDATE/DELETE/TRUNCATE blocked by PostgreSQL triggers | `services/audit.py`, migration `0001` | ✅ |
| Input validation | Pydantic models with `extra="forbid"`, length limits, email validation, slug/country validation; localised field errors | `schemas/` | ✅ |
| SQL injection | SQLAlchemy ORM / bound parameters only; no string-built SQL | — | by construction |
| XSS | React escaping; no `dangerouslySetInnerHTML`; every page sends an enforced Content-Security-Policy with a nonce per request (Sprint 15); the API sends `default-src 'none'` and `nosniff` | `apps/web/src/lib/csp.ts`, `core/middleware.py` | ✅ (inline styles allowed) |
| Security headers | API: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, COOP/CORP, Permissions-Policy, `Cache-Control: no-store`, HSTS outside dev. Web: CSP (Sprint 15), frame/nosniff/referrer/permissions/COOP | `core/middleware.py`, `next.config.ts`, `proxy.ts` | ✅ |
| Secure defaults | App refuses to start in staging/production with the dev encryption key, insecure cookies or http origins; OpenAPI disabled in production; demo seeding refused outside dev/test | `core/config.py`, `cli.py` | ✅ |
| Secrets management | No secrets in source; configuration via environment; `.env` ignored by git; bootstrap passwords read from prompt/env, never CLI args | — | review |
| Client IP integrity | Edge proxy overwrites `X-Forwarded-For`; web tier not exposed directly; Next.js proxy forwards only the trusted right-most hop (`TRUSTED_PROXY_HOPS`); API trusts forwarding headers only from the web tier | `infra/edge/nginx.conf`, `apps/web/src/lib/client-ip.ts` | ✅ unit + verified on Docker stack |
| Containers | Non-root users (uid 10001), minimal images, healthchecks; dev ports bound to 127.0.0.1 | `Dockerfile`s, `docker-compose.yml` | built & run |
| Cross-organisation audits | Audits exist only between provider/client organisations linked by a platform admin (composite FK). Access resolved per request from the caller's membership on either side; unrelated users get 404 | `services/engagement_access.py`, migration `0002` | ✅ |
| Side separation | Provider-only (`audit:manage`, `scope:manage`, `authorization:manage`, `asset:verify`) and client-only (`scope:approve`, `authorization:approve`) permissions are never granted to the other side, whatever the role | `core/rbac.py`, `services/engagement_access.py` | ✅ |
| Four-eyes approvals | Nobody approves the scope version they submitted or the authorization they created; users cannot grant themselves roles or approvals | `routes/audit_scope.py`, `routes/audit_authorizations.py` | ✅ |
| DB-level tenant binding | Composite FKs make it impossible to attach another organisation's asset to an audit or an authorization | migration `0002` | ✅ |
| Active-testing gate | `require_active_testing_allowed()` — audit IN_PROGRESS/EVIDENCE_COLLECTION, approved scope, approved authorization valid today covering that scope version, asset listed, same organisation, inside declared networks/domains, not excluded. **No scanner exists**; every future scanner must call it | `services/testing_gate.py` | ✅ |
| Uploads | Type detected from content (PDF/PNG/JPEG magic bytes, must match extension), ≤ 10 MB (`CA_UPLOAD_MAX_BYTES`), PDFs with JavaScript/launch actions/embedded files rejected, sanitised filenames, server-generated storage keys, SHA-256 recorded, downloads as `attachment` with `CSP: sandbox` | `services/uploads.py`, `services/storage.py` | ✅ |
| Declared vs verified data | Asset `source` derived from the creator's side, never from input; only provider auditors record verification (who/when/how); technical edits reset it | `routes/assets.py` | ✅ |
| **Antivirus (S03)** | Upload → encrypted quarantine → ClamAV (clamd INSTREAM). Only an `OK` verdict makes a file `clean`; infected files are deleted (signature/engine/date kept); any scan error keeps the file quarantined and retried. Download, authorization approval and IP attestation require `clean` | `services/antivirus.py`, `services/documents.py` | ✅ fake + real ClamAV |
| **Storage encryption (S03)** | AES-256-GCM envelope encryption per object with `CA_STORAGE_ENCRYPTION_KEY` (replaced with `storage-reencrypt`, Sprint 23), storage key bound as AAD; optional SSE-S3/KMS | `services/storage.py` | ✅ |
| **Storage tenant separation (S03)** | Keys `org/<org_id>/…` generated server-side; any access outside the caller's prefix refused | `services/storage.py` | ✅ incl. SeaweedFS |
| **Integrity (S03)** | SHA-256 verified on every read; mismatch → 409 + audit event | `services/storage.py`, `routes/audit_authorizations.py` | ✅ |
| **Retention (S03)** | Per-document `retain_until`; early deletion refused; optional S3 Object Lock (COMPLIANCE); daily purge after retention; policy, legal hold and disposal lists since Sprint 12 | `services/lifecycle.py` | ✅ |
| **Rate limiting (S03)** | Separate budgets per user and per IP for write, upload, download, admin, sensitive and recovery operations; 429 + `Retry-After` + audit event | `api/ratelimit.py` | ✅ |
| **Account recovery & invitations (S03)** | Single-use hashed tokens in the URL fragment, short TTL, identical answer whether or not the account exists, sessions revoked on reset | `services/account_tokens.py`, `routes/auth.py` | ✅ |
| **No self-privilege (S03)** | Nobody changes their own membership, team role or active state; only `org_admin` can modify another `org_admin`; last admin / last platform admin protected; grants limited to roles allowed for the org kind and to the granter's own level | `routes/organizations.py`, `routes/admin.py`, `routes/audit_team.py` | ✅ |
| **Audit teams (S03)** | Org role `auditor` gets engagement rights only from its team role; completion (`audit:review`) only by a team reviewer who is not the lead auditor; computed server-side on every request | `services/engagement_access.py` | ✅ |
| **Revoked links (S03)** | Revoking a provider↔client link revokes the active authorizations and makes the audits read-only | `routes/admin.py` | ✅ |
| **Proof of asset control (S03)** | Domains: exact match of a unique random token in TXT `_cyberaudit-challenge.<domain>` before expiry (existence in DNS is not enough), evidence of each check stored. IP ranges: clean signed document + statement + confirmation by a second client administrator. Gate check `asset_control_verified`. No scanning | `services/ownership.py`, `services/testing_gate.py` | ✅ |
| **Notifications (S03)** | Only to users who can see the audit; unique `(user, dedupe_key)` + `ON CONFLICT DO NOTHING` → no duplicates; email only for a newly created notification and if enabled | `services/notifications.py` | ✅ |
| Test safety | Test suite refuses to run against a database not named `*_test` | `tests/conftest.py` | ✅ |

### Role / permission matrix (organisation roles)

| Permission | org_admin | lead_auditor | auditor | client_admin | client_user | viewer |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| `org:read` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `org:manage` | ✅ | | | | | |
| `members:read` | ✅ | ✅ | | ✅ | | |
| `members:manage` | ✅ | | | ✅ | | |
| `audit_log:read` | ✅ | ✅ | | ✅ | | |
| `dashboard:auditor` | ✅ | ✅ | ✅ | | | |
| `dashboard:client` | ✅ | | | ✅ | ✅ | |
| `audit:read` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `audit:manage` ᴾ | ✅ | ✅ | | | | |
| `scope:manage` ᴾ | ✅ | ✅ | ᵀ | | | |
| `scope:approve` ᶜ | ✅ | | | ✅ | | |
| `authorization:manage` ᴾ | ✅ | ✅ | ᵀ | | | |
| `authorization:approve` ᶜ | ✅ | | | ✅ | | |
| `asset:read` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `asset:manage` | ✅ | ✅ | ✅ | ✅ | | |
| `asset:verify` ᴾ | ✅ | ✅ | ✅ | | | |
| `team:manage` ᴾ | ✅ | ✅ | ᵀ | | | |
| `audit:review` ᴾ | ᴿ | ᴿ | ᴿ | | | |
| `ownership:manage` ᶜ | ✅ | | | ✅ | | |
| `ownership:confirm` ᶜ | ✅ | | | ✅ | | |

ᴾ provider side only · ᶜ client side only (an `org_admin` of a provider can never approve
a scope or authorization; an `org_admin` of a client can never manage an audit).
ᵀ only through the person's role in that audit's team (see below).
ᴿ `audit:review` (moving an audit to COMPLETED) is granted **only** to a member of the
audit team with team role *reviewer* who is not the audit's lead auditor, whatever the
organisation role (four-eyes rule).

Auditor roles are valid only in `provider` organisations; client roles only in `client`
organisations. Platform administrators manage organisations, links and users and can
read any tenant; they cannot approve or manage audits.

### Audit team roles (Sprint 03)

Engagement rights of a provider user with organisation role `auditor` come only from the
team role. `org_admin` and `lead_auditor` keep their organisation-wide provider rights.

| Team role | Rights in the audit |
|---|---|
| Lead Auditor | `scope:manage`, `authorization:manage`, `team:manage` (set only via the audit's *lead auditor* field; the previous lead becomes Auditor) |
| Auditor | `scope:manage` |
| Compliance Specialist | `scope:manage` |
| Technical Specialist | read only (engagement), asset work per organisation role |
| Reviewer | `audit:review` (complete the audit), never the lead auditor |
| Observer | read only |

Nobody can add, remove or change their own team membership. Team members must be active
members of the audit's provider organisation.

## Known gaps (tracked in DEVELOPMENT_ROADMAP.md)

- The Content-Security-Policy of the pages allows inline styles (Sprint 15). They cannot
  run code, but injected markup could change how a page looks.
- KMS integration is not implemented. A new key for the stored files is a command on the server
  (Sprint 23), not something that happens by itself.
- Antivirus coverage is limited to ClamAV signatures; no sandbox/detonation, no second
  engine. Archives nested in PDFs are scanned only as far as clamd unpacks them.
- DNS verification trusts the configured resolvers (DNSSEC is not validated by the app);
  use validating resolvers in `CA_DNS_RESOLVERS`. A domain verification proves DNS
  control, not legal ownership; IP attestations rely on a signed document and two client
  administrators, not on technical proof.
- In-app history is never purged. Read notifications are removed after the period of the
  provider's retention policy (Sprint 12); unread ones, and a client user's
  notifications that belong to no audit, are kept.
- Backup/restore automation, WAF, SIEM export and alerting are infrastructure tasks for
  the deployment phase.
- In the dev Compose stack the API port is published on 127.0.0.1 with
  `FORWARDED_ALLOW_IPS=*`; in staging/production the API must not be publicly reachable
  and `FORWARDED_ALLOW_IPS` must list only the web tier.

## Technical audit engine (Sprint 04)

Details: `docs/TECHNICAL_ENGINE.md`, `docs/AGENT.md`, `docs/OPERATIONS.md` §6.

**Implemented and tested controls**

1. **Single gate.** `require_active_testing_allowed()` is the only authorization point.
   It checks the engine flag, approved scope and authorization (validity window), proof of
   asset control, audit status, team permission, target in scope (asset or approved
   network), executor eligibility, profile enabled and allowed for the location, client
   consent where the profile needs it, network policy and every emergency stop. It runs at
   creation and again at claim, start and every progress report; each decision is logged
   (`technical.gate`).
2. **No command path.** Neither the browser nor the cloud can send a command line: a task
   names a fixed profile and a target; the executor maps it to built-in operations with
   fixed parameters. Nmap runs TCP connect (`-sT`) on the profile's port list only, with no
   user-supplied argument; ZAP is passive only: one `accessUrl` of the target URL, then the
   passive rules on that traffic. No spider, no AJAX spider, no active scan, no fuzzing,
   no user scripts (endpoint allowlist in the adapter, ZAP `safe` mode, `-silent`).
   Disabled by default. Greenbone is **not integrated** (stub, INCOMPLETE; enabling
   `CA_GREENBONE_ENABLED` is refused at start-up since Sprint 04.2).
3. **Isolated executors.** Pull model over mTLS; certificate + per-request ECDSA signature +
   nonce + skew are re-verified by the API; executors have no database/Redis credentials;
   the agent runs as an unprivileged user under a hardened systemd unit / non-root
   container.
4. **Signed, bound tasks.** Ed25519 envelope signed at claim, bound to the executor and a
   single-use nonce, verified by the agent with the keys received at enrolment and in
   authenticated heartbeats; replays are refused (SQLite nonce store).
5. **SSRF / DNS rebinding.** Targets are resolved once by the agent, every address is
   validated (no loopback, link-local, metadata, multicast, reserved; private ranges only
   for local agents inside the approved network), and the connection is pinned to the
   validated address. The API applies the same policy (`netpolicy.py`).
6. **Tokens and keys.** Registration tokens are single-use, expiring and stored as
   hashes; revocation is immediate (next request → 401; agent exits and systemd does not
   restart it). Production refuses the development CA and signing key.
7. **Evidence and findings.** Raw results are stored with SHA-256 and verified on
   download; incomplete runs are stored as `incomplete` and never produce findings.
   Findings are rule-based (no invented CVE/CVSS), start as preliminary and require a
   human decision with a note; a CVE can only be added manually with a valid format.
8. **Emergency stop** at task, audit, agent, organisation and platform level; lifting
   never restarts stopped tasks.

**Known gaps of the engine**

- Greenbone/OpenVAS: adapter stub only — **INCOMPLETE**, not usable.
- ZAP passive integration was tested against a real ZAP 2.17.1 container but is
  disabled by default and needs an operator-run ZAP daemon.
- `install.sh`, the systemd unit and the Compose `technical` profile were run end to end
  in Sprint 04.1 on isolated test environments (Debian 13 container with systemd 257 as
  PID 1; Docker Compose stack). Not yet run on a physical/VM client host or a production
  deployment.
- Cancellation (Sprint 04.2, see `docs/TECHNICAL_ENGINE.md` §11): a stop aborts the
  sockets of HTTP/TLS/TCP/ZAP calls already waiting on the network (measured < 1.5 s in
  tests, 2.5–3.2 s end to end in Compose including the agent's 3 s polling interval) and
  kills nmap's process group. A DNS query cannot be aborted mid-flight: it is bounded by
  5 s. If a worker still does not stop within 10 s the agent process exits (status 4)
  and systemd starts a clean one. The platform shows whether the executor confirmed the
  halt (`halt_state`); it never claims a stop it has not been told about.
- ZAP writes its API key in its own start-up log (any `-config`/`-configfile` value is
  logged at INFO). Treat ZAP container logs as secret-bearing; the ZAP API is not
  published (internal network only) and the key is random per deployment (per run in
  CI, masked).
- ZAP resolves target names itself: it must use the same resolver as the cloud scanner
  (Compose: `dns:` of the `zap` service), otherwise results are `unavailable`.
- Container stdout logs are lost when a container is recreated; the audit log in
  PostgreSQL is the durable trail. Ship container logs centrally in production.
- The development object storage (SeaweedFS) logs its S3 access key **ID** (not the
  secret key) at start-up; it is a development component only.
- No automatic agent update mechanism (by design: no code is pushed). Certificates are
  renewed automatically (new local key at two thirds of the lifetime); an agent offline
  past expiry must be re-enrolled.

### Key management risks (no HSM/KMS) and recovery

The task-signing key (Ed25519), the agent CA key (ECDSA P-256) and the gateway secret
are delivered to the API as environment secrets (generated by
`python -m app.cli technical-keys-init`, files 0600 in a 0700 directory, to be moved into
the deployment's secret manager and deleted locally). They are **not** held in an HSM or
KMS, so:

- anyone who can read the API process environment or the secret store can sign tasks
  (agents would accept them, subject to their own profile/network checks) or issue agent
  certificates;
- the keys cannot be made non-exportable and their use is not separately audited;
- rotation is manual.

Sprint 04.2 additions: all key use goes through one `KeyProvider` interface
(`app/core/keys.py`). Only `LocalKeyProvider` (environment secrets) exists;
`CA_KEY_PROVIDER=kms|hsm` is **refused** at start-up because no KMS/HSM provider is
implemented. In staging/production the API refuses to start unless the key material is
valid: the dev seed or dev CA, a malformed seed, a CA key that does not match its
certificate, a certificate that is not a CA or is outside its validity, and secrets
reused between roles are all rejected. Errors never echo secret values
(`hide_input_in_errors`). Agent certificates never outlive the CA. `python -m app.cli
technical-keys-check` prints only public fingerprints; `technical-keys-init` refuses a
symlinked, foreign-owned or group/other-accessible output directory.

Mitigations in place: production refuses development/short keys, keys never appear in
logs or API responses (verified on the Compose stack), agents still enforce their own
profile registry, executor binding, nonce store and network guard, and every task
execution is re-authorised by the platform at start and during execution.

Recovery (also in docs/OPERATIONS.md §6): platform emergency stop → generate new key
material → deploy (new task-signing key id; agents pick up the new public key with the
next authenticated heartbeat) → for a CA compromise re-enrol every executor with new
tokens and revoke the old agents → rotate the gateway secret on the API and the gateway
together → lift the stop. Moving the signing and CA keys to a KMS/HSM (sign/issue
through the KMS API) is the recommended next step before production.

## Rules for the technical audit engine (unchanged policy)

No technical scan may run unless **all** of the following hold, enforced in code and
recorded in the audit log:

1. A signed authorisation document from the asset owner is stored and approved.
2. Every target is in an approved scope (asset list with validity window); anything else
   is rejected before a task is queued.
3. A safe execution profile is selected (non-destructive by default; intrusive checks
   require explicit additional approval).
4. Scans run on isolated workers (separate queue, network segment and credentials; no
   direct database access).
5. Results are stored as evidence with provenance; nothing is presented as a finding until
   reviewed, and findings are labelled preliminary until an auditor confirms them.

## Vulnerability intelligence (Sprint 05)

- **Passive only.** The module ingests official data (NVD API 2.0, CISA KEV, FIRST EPSS)
  and correlates it with declared or verified inventory. It runs no scan, exploit or
  intrusive verification. Greenbone stays disabled; ZAP stays off by default and is not
  used by this module.
- **No automatic conclusions.** Correlation produces classes (CONFIRMED_MATCH,
  POTENTIAL_MATCH, VERSION_AMBIGUOUS, NOT_AFFECTED, INSUFFICIENT_EVIDENCE,
  REQUIRES_REVIEW); a vulnerability becomes CONFIRMED only through an auditor decision.
  A version change never closes a vulnerability; closing requires a retest with evidence.
- **Data integrity.** Raw source payloads are kept with SHA-256 next to normalised
  values; CVSS vectors are validated and recomputed, and inconsistencies are flagged, not
  corrected. Missing CVSS is UNKNOWN, never 0. CVEs that disappear from a feed are kept.
  Risk assessments and match events are append-only (database triggers); risk models
  are immutable.
- **Tenancy.** Organisation always derived server-side; composite foreign keys tie
  matches, assets, software and audits to one organisation; dashboards cover exactly one
  organisation; unrelated users receive 404.
- **Separation of duties.** Exceptions are approved only by a client user holding
  `vuln:exception_approve` who is not the requester (API check and database constraint).
- **Secrets.** The optional NVD API key (`CA_NVD_API_KEY`, `SecretStr`) is sent only in
  its request header and never logged or returned; feed errors expose codes only.
- **Feed administration** (manual sync, risk-model activation) is restricted to platform
  administrators and rate limited.
- Evidence uploads reuse the antivirus quarantine; files are downloadable only once clean.

## Sprint 05.1 — inventory, EPSS import, risk validation, R4

- **Agent inventory is read-only and predefined.** One registered operation
  (`inventory.packages`) in profile `SOFTWARE_INVENTORY_READONLY`: local host only, fixed
  readers for dpkg/apk files and `rpm -qa` with a fixed argument list (no shell, no
  arguments from the cloud); no install/remove/update, no write to the package database,
  no remote shell, no arbitrary command, no PowerShell (Windows NOT IMPLEMENTED). No
  passwords, tokens, environment variables, configuration file contents, keys or personal
  data are collected; `/etc/os-release` is reduced to five keys. Limits: 300 s, 20 000
  packages, signed batches of 1 000.
- **Provenance is the platform's**, built from the task row (organisation, asset, audit,
  scope, authorization, agent); the payload cannot set it, and the client cannot edit,
  retire or re-label collected rows. Forged targets, revoked authorizations or agents,
  cross-tenant results and profile misuse are refused (tests in
  `apps/api/tests/test_vuln_inventory.py`).
- **No automatic vulnerability conclusion from an inventory**: distribution versions
  inside an upstream range are VERSION_AMBIGUOUS and need human review; unmapped packages
  are never matched by name; nothing is confirmed automatically.
- **EPSS file import**: platform administrators only, size/row/decompression limits
  (gzip-bomb guard), strict format, whole-file validation before writing, audit event for
  success and failure, failed import never marks the source fresh, score history insert-only (never rewritten by the application).
- **CVSS context** scores are labelled as internal calculations, never as NVD scores;
  unvalidated versions are refused.
- **R4 (ZAP API key in logs) mitigated**: key delivered as a secret file and written only
  to ZAP's configuration file, never as a `-config` argument or environment variable;
  automated log check in CI. ZAP authentication kept, ZAP disabled by default, active
  scanning never enabled.
- Risk model v2 is seeded inactive; the models are **methodologically validated, not
  calibrated**. The product is **not production-ready** (R1 HSM/KMS, R7 independent VM,
  R8 production deployment remain open).

## Sprint 05.2 — independent validation and intelligence integrity

- **EPSS score history is immutable in the database** (migration `0007`): triggers
  refuse every UPDATE, DELETE and TRUNCATE on `vulnerability_epss_scores`. This also
  applies to the application role and to direct SQL. API validation is therefore not
  the only protection. Tests cover new, duplicate, older and failed imports, rollback,
  direct modification and deletion, and migration up and down. A negative control (the
  triggers removed) makes the direct-SQL tests fail.
- **CVSS v3.1 compared with FIRST's official calculator** (`cvsscalc31.js`, pinned
  SHA-256). The calculator runs in an isolated Node context (empty global object, no
  `require` or `process`, `node --permission` with read access to one directory only,
  5 s timeout). It is never run as part of the application.
- **CPE map verified from public sources**: identities that are not confirmed are left
  out. Unmapped packages are never correlated and never NOT_AFFECTED.
- **Agent tested on a Linux VM** with its own kernel and systemd (QEMU on the
  development host; see `docs/sprints/SPRINT_05_2.md`):
  - permissions of the key and configuration files;
  - non-root process;
  - systemd exposure level 1.2;
  - inventory equal to the local package database;
  - no secrets in the collected fields;
  - revocation stops the agent without a restart loop.
- **Not changed**: no active ZAP or Greenbone scans, no remote shell, no arbitrary
  command, no package modification; Windows inventory NOT IMPLEMENTED. The product is
  **not production-ready** (R1 HSM/KMS and R8 production deployment remain open).


## Sprint 06 — audit reporting and human approval

Details are in `docs/REPORTING_ARCHITECTURE.md`, `docs/EVIDENCE_MODEL.md` and
`docs/DATABASE.md` (revision `0008`).

- **Authorization on every access.** Every report, version, render, snapshot,
  verification and compliance endpoint goes through `load_audit_access` and checks
  permissions again.
  - Unrelated organisations get 404, including for a report id taken from another
    audit.
  - Revoked or ended links are read-only.
  - The client sees only PUBLISHED versions and can never modify anything.
- **No public or permanent URLs.** Documents are downloaded only through the
  authenticated same-origin proxy, with these properties:
  - a download rate limit;
  - `attachment`, `no-store` and `nosniff`;
  - for HTML, a sandbox CSP (`sandbox; default-src 'none'`);
  - an `X-Content-SHA256` header.

  The web preview shows the HTML in an `<iframe sandbox>` with no permissions.
- **Four-eyes.**
  - Approval needs `audit:review`, which only a team reviewer holds and never the lead
    auditor.
  - The approver must differ from the author, from every editor, from the auditor who
    completed the review and from everyone who recorded an item decision.
  - The service checks this, and a database CHECK enforces it. A refusal is logged.
- **Immutability in the database, not only in the API** (triggers and CHECKs):
  - versions are never deleted;
  - identity, snapshot and template are frozen;
  - transitions follow the workflow;
  - text changes only in DRAFT;
  - approval, artifacts and publication are written once;
  - SIGNED needs a completed signature over the approved PDF hash;
  - history tables are append-only, and TRUNCATE is blocked;
  - the snapshot hash is recomputed by PostgreSQL.

  Tests run direct SQL against published versions. Historical reports are never
  recalculated when CVE, EPSS or the risk model change.
- **Injection-safe rendering.**
  - HTML uses a sandboxed Jinja2 environment with autoescape. User text is data, never
    template source.
  - The PDF is built from escaped paragraphs.
  - Tests show that `{{7*7}}`, `<script>` and `<img onerror>` stay inert in titles,
    texts and file names.
- **No sensitive data in metadata or logs.**
  - The PDF metadata is generic, with no client or person names.
  - Generation logs carry ids, statuses and hashes, never report text or e-mail
    addresses. Both are tested.
  - Uploaded file content is never embedded in reports.
- **No automatic conclusions.**
  - DETECTED and POTENTIAL_MATCH never become confirmed.
  - Exceptions do not reduce scores.
  - Missing evidence is not presented as the absence of vulnerabilities.
  - Compliance is the auditor's assessment, never an ISO certification or a GDPR or
    NIS2 compliance statement.
- **Signature: INCOMPLETE.**
  - No qualified signature is simulated.
  - The `sandbox` provider (Ed25519, per-process key, `qualified: false`,
    `legal_effect: none`) exists only for tests and is refused in staging and
    production.
  - Publication requires SIGNED, so nothing can be published in production until a
    qualified provider is integrated (R24).
- **Residual risks**: R24–R29 in `docs/RISK_REGISTER.md`. For example, the triggers
  do not stop a database superuser or the table owner (R27). The product is **not
  production-ready**.

## Sprint 06.1 — production hardening and trust integration

The product is **not production-ready**. Sprint 06.1 closes or narrows the following
risks; `docs/RISK_REGISTER.md` has the current state of each.

- **Database privileges (R27).**
  - The API and the workers connect with roles that own nothing (runtime and worker).
    They have no DDL, no `TRUNCATE`, `TRIGGER` or `REFERENCES`, no `CREATE` on the
    schema and no `TEMP`, and get explicit per-table DML by class.
  - Migrations run as a separate migrator that must `SET ROLE` to the NOLOGIN owner.
  - Every function has a fixed `search_path`, and none is `SECURITY DEFINER`.
  - Staging and production refuse to start with an over-privileged role.
  - `tests/test_db_roles.py` logs in as the real roles. It tries 24 forbidden DDL and
    role statements, plus UPDATE, DELETE and TRUNCATE on every append-only table. The
    statements include `DISABLE TRIGGER`, `SET session_replication_role`, `SET ROLE`
    to the owner and `DROP FUNCTION`.
  - The whole API suite runs with runtime privileges.
  - Setup: `docs/DATABASE.md`.
- **Report rendering (R29).**
  - Rendering moved out of the request into workers.
  - Each render runs in a child process with memory, CPU and time limits, and receives
    only the snapshot.
  - Admission limits apply per organisation and overall.
  - Jobs are idempotent and leased; a lost worker is recovered.
  - The worker re-checks the state and the four-eyes rules before it approves.
  - The database guard (`report_render_jobs_guard`) enforces the job state machine and
    ties an approval to a COMPLETED job of the same approver with the stored hashes.
- **Concurrency (R28)** was tested on real PostgreSQL, with parallel committed
  transactions and worker processes. One real defect was found and fixed: concurrent
  draft requests caused a 500.
- **PDF/A-2b.**
  - Final PDFs are converted and then validated with veraPDF. The installer's SHA-256
    is pinned.
  - A non-compliant file cannot be approved.
  - PDF/A is an archival format, **not an electronic signature**.
  - PDF/UA is not claimed.
- **Signatures (R24, R26).**
  - An asynchronous provider interface, with authenticated callbacks (HMAC, skew,
    replay protection).
  - An independent PAdES validator: byte coverage of the approved PDF, chain to
    operator-supplied anchors, revocation, timestamp, QC statements and QSCD.
  - A provider's own "qualified" flag is ignored.
  - Valid but not qualified cannot be published. The service and the database both
    enforce this.
  - The platform stores no signing private key.
  - **No real QTSP is integrated (INCOMPLETE).** Outside tests, signing answers 409
    and nothing can be published.
  - The sandbox remains test-only, refused by configuration, at run time and by the
    publication policy.
  - What a real integration needs is listed in `docs/REPORTING_ARCHITECTURE.md` §11.2.
- **Compliance catalogues (R25).**
  - Versioned, append-only catalogues with source hash, licence and usage rights.
  - Licensed standards (ISO/IEC, CIS) are identifiers only in the global bundle. Their
    text can be imported only by an organisation with a licence attestation, and only
    for itself.
  - No compliance status is computed automatically.
- **Secrets.**
  - Database role passwords are handed to the bootstrap as files (Compose secrets),
    not as arguments.
  - The QTSP client secret and callback secret are `SecretStr` settings, never logged.
  - The administrator URL is read from the environment of the one-shot bootstrap only.

Known limits that remain:

- The administrator, owner and migrator credentials can still disable triggers.
- No real qualified signature, and no automatic EU trusted-list loading.
- No signer-identity check against the approver.
- PDF/UA is not validated.
- No national NIS2 transposition in the catalogue.
- The local Docker image build was not run in the development container (proxy TLS);
  CI builds it.

## Sprint 06.2 — qualified signature integration and deployment readiness

The product is **not production-ready**. No qualified trust service provider (QTSP) is
integrated, and no report can be published outside the test environment.

- **QTSP selection (R24).** `docs/QTSP_EVALUATION.md` lists, from the signed Romanian
  trusted list (sequence 86), which services of certSIGN, DigiSign, Trans Sped and the
  other Romanian providers are qualified, by type and status. No public API
  documentation or sandbox was found for any of them, and no commercial or contractual
  information was obtained: **INCOMPLETE**. No endpoint, API or credential was
  invented.
- **Signing flow.**
  - The stages are APPROVED → SIGNATURE_PENDING (REQUESTED → PROVIDER_AUTHORIZATION →
    SIGNATURE_PROCESSING) → SIGNED → PUBLISHED. They move forward only, and a database
    guard (migration 0010) enforces them.
  - The requester confirms the SHA-256 of the exact approved PDF, and the hash is
    fixed before sending.
  - A per-organisation signing policy separates approval from signing: any manager,
    the approver only, or not the approver.
  - An administrator-registered signer profile binds the user to the hash of the
    certificate's serialNumber. A different certificate fails with `signer_mismatch`.
  - The national identifier is stored only as a hash and masked in the subject.
  - Callbacks are authenticated with HMAC, time skew and a one-time event id. The
    stage always comes from asking the provider, never from the callback body.
  - Provider outage, refused credentials and stale requests are audited, logged and
    retried. Requests expire after 72 hours.
  - No QTSP private key or credential is stored in the database or the image.
- **Independent validation.**
  - The EU DSS 6.5.1 CLI validates against the EU LOTL. The LOTL signature is accepted
    only from the 6 OJ C/2026/1944 certificates, pinned.
  - Publication needs DSS `TOTAL_PASSED` with qualification `QESig`, on exactly the
    stored bytes, plus the platform's own pyHanko validation.
  - A missing validator is never a pass, and the provider's verdict is never used.
  - Validated: real EU trusted-list signatures. Correctly refused: a test PKI and a
    modified file.
  - **No real qualified signature made by a QTSP has been validated.**
- **Trusted lists.**
  - Verified LOTL and national lists are stored append-only, with every rejection.
  - The sync refuses lists that are expired, rolled back or altered. Verified on the
    pilot: an altered RO list is rejected with `signature_invalid: InvalidDigest`.
  - Qualification of a certificate is decided per service, type and status at the
    signing time, never by the provider's name.
- **PostgreSQL administration (R27).**
  - The administrator credential exists only in the one-shot role bootstrap. The
    API, worker and beat use non-owner roles, and the backup role is read-only.
  - The integrity watchdog (every 15 minutes) detects changes to functions,
    triggers, owners, ACLs, RLS and role attributes against a recorded baseline. It
    logs CRITICAL and records an audit event.
  - Verified on the pilot: a trigger disabled by the superuser was detected.
  - Break-glass and rotation procedures: `docs/OPERATIONS.md` §11.
- **Logs (R10).**
  - Structured JSON with UTC timestamps and a correlation id carried from the request
    into Celery tasks.
  - The audit stream is marked separately.
  - Redaction of keys, tokens, passwords, cookies and document content, tested.
  - `audit-export` / `audit-verify` produce and check a hash-chained export of the
    append-only audit table, for a write-once store.
  - **Central shipping, tamper-proof log storage and alert routing are NOT IMPLEMENTED.**
- **Backup and restore (R8).**
  - Backups are encrypted and authenticated (HMAC manifest, per-file hashes) and
    taken by a read-only role.
  - Restores go into a new database and directory only.
  - Post-restore checks: roles/grants, integrity baseline, and `backup-verify`
    re-hashing every protected document.
  - Drills passed on synthetic data, locally and on the pilot (`docs/OPERATIONS.md`
    §14).
- **Pilot findings fixed during the drills.**
  - The role bootstrap revoked CONNECT from the backup role.
  - The application's S3 identity needed bucket-admin rights (the bucket is now
    created by a separate job), and every upload sent an ACL header, which would have
    required ACL-write rights that also allow `public-read`. The header was removed;
    the identity is bucket-scoped Read/Write/List/Tagging.
  - The pilot CA lacked `keyUsage`, so strict TLS clients refused it.
  - The CLI created an administrator whose email address the login form refuses.

Known limits that remain:

- No QTSP integrated and no real QES validated (R24).
- No secret manager: file secrets only (R1, R8).
- No central log store or monitoring (R10).
- Private pilot CA only.
- Backups are not scheduled by the platform.
- S3 backup on production storage is not implemented in the script (versioning and
  replication are required).

## Sprint 06.3 — pilot completion and operational security

The product is still **not production-ready**: no QTSP is integrated and no qualified
signature has been validated (R24 INCOMPLETE). The pilot holds synthetic data only.

- **Secret manager (Vault).**
  - No static secret in Compose files, images or versioned configuration. Services get
    their secrets at start-up from Vault (one AppRole and one policy per service, secret
    IDs bound to the service's address); infrastructure secrets and certificates are
    rendered on tmpfs.
  - Fail-closed: a sealed, unreachable or refusing Vault makes every service refuse to
    start (exit 78), with one CRITICAL line that contains no value.
  - Database passwords are Vault static roles (controlled rotation); DBAs get
    individual 1-hour credentials; the superuser exists only as a break-glass dynamic
    credential behind a quorum-generated root token.
  - Access is audited by two Vault audit devices (values HMAC'd); 0 clear-text secrets
    were found in the audit log, the central logs and the raw container logs.
  - Limitation: single Vault node, Shamir unseal by custodians whose shares sit on the
    pilot host; production needs HA and HSM/KMS auto-unseal.
- **Administrator MFA and break-glass.**
  - Vault administrators: individual accounts, password + mandatory TOTP, 1-hour tokens
    bound to the bastion; infrastructure, database and archive administration are
    separate policies, none can grant itself more.
  - Break-glass: root token only from 3 of 5 custodians, alerted and e-mailed, revoked
    after use; database superuser only through it, alerted.
  - Lost MFA device: Vault admins reset by another admin; application users replace
    the authenticator after a recovery-code login (no moment without MFA) or, with
    every factor lost, a platform administrator resets MFA with a recorded reason
    after an out-of-band identity check (audited, alerted, user notified). Privileged
    users must enrol again at the next sign-in: **no permanent MFA bypass**.
- **Central logs (R10).**
  - Vector → Loki with separate `tech` and `audit` tenants, an authenticating gateway
    (operators read technical logs only, auditors audit logs only, nobody deletes),
    deletion disabled, configurable retention (30 / 400 days), masking re-applied at
    the collector, and a WORM archive copy under COMPLIANCE object lock.
  - Tested: collector stop, store outage, network loss, collector crash (duplicates
    removed at export), 300 000-event burst, export integrity identical between Loki
    and the WORM archive. A loss of events through Docker log rotation was found and
    fixed.
  - Finding: the archive administrator credential can remove the bucket's *default*
    retention rule (locked versions stay protected); it is readable only by the archive
    initialisation job.
- **Monitoring.** Prometheus + Alertmanager (e-mail) cover availability, latency, API
  errors, workers, queue, Redis, PostgreSQL, Vault, ClamAV, storage, archive, backups,
  certificates, log delivery and the security events above. Metrics and
  administration endpoints are not published.
- **TLS.** Internal TLS everywhere (PostgreSQL verify-full, Redis, S3, Vault, Loki,
  archive, SMTP) from the Vault PKI with automatic renewal; edge certificate renewed
  automatically with an expiry alert. A publicly trusted certificate needs a real
  domain: NOT EXECUTED.
- **E-mail.** STARTTLS with verification, authentication, DKIM, idempotent Message-ID,
  retries, rate limit, content-free delivery log, RO/EN templates; tested against the
  pilot relay only. Real provider, SPF and DMARC: INCOMPLETE / NOT EXECUTED.
- **Trusted lists.** Online sync through a dedicated egress proxy only; nothing
  unverified is ever used; altered, expired, rolled-back lists are refused and alerted;
  full history with provenance.
- **Backup and DR (R8).** Scheduled, encrypted, authenticated backups (database,
  objects, Vault snapshot, configuration) in a separate WORM archive; DR on new
  infrastructure with a custodian DR kit — see `docs/OPERATIONS.md` §21.
  DR drill executed on new infrastructure (2026-12-12): every secret came from the Vault
  snapshot and the custodian kit only; the break-glass root token and the break-glass
  database credential were issued by quorum and revoked after use; restored data,
  documents and report hashes verified; RPO 51 s, RTO 2 min 42 s (healthy) / 4 min
  (verified). No qualified-signed report exists to restore (R24).

## Sprint 06.4 — final pilot hardening and production-readiness gates

The product is **not production-ready**. R24 is INCOMPLETE: no QTSP is integrated and no
qualified signature has been validated. A DR test on another physical host was NOT
EXECUTED. A separate security and operational assessment is required before any
production use. The pilot holds synthetic data only.

- **MFA for everyone (R34).** TOTP is mandatory for every interactive account, client
  users included. There is no role, setting or exemption that skips it. Recovery codes
  (10, single-use, stored hashed), a lost-device path (recovery code → new
  authenticator, other sessions revoked, e-mail) and an administrator reset (MFA
  required, reason, audited, alerted, rate-limited, user notified, sessions revoked)
  never leave an account without MFA: **no permanent bypass**.
- **Brute force and enumeration (R35).** Limits per identity and per IP on every
  authentication and recovery flow and on administrative actions. Progressive lockout
  (15 min doubling, capped at 24 h) revokes sessions and e-mails the owner. Wrong
  password, unknown account and locked account answer identically: same status and
  body, same hashing cost. Limits fail closed if Redis is down. Alerts are raised on
  bursts.
- **Vault (R30).** Three raft nodes with client failover. Unseal shares are encrypted
  per custodian (OpenPGP); old shares are refused after the rekey. The initial root
  token is revoked; root exists only through a 3-custodian quorum, is alerted and is
  revoked after use. Node loss, leader kill, quorum loss (fail-closed) and node disk
  loss were tested. **Limitation:** all nodes are on one host, and the custodians' keys
  are on that host for the simulation; the loss of the host was NOT EXECUTED.
- **WORM archive (R31).** Application administrators have no access to the archive.
  Writers and readers cannot delete or weaken locks. The retention administrator cannot
  delete or shorten locked versions, but **can lower the default rule**; this is
  detected by a canary monitor, alerted and repairable (30/30 tests PASS). **The
  archive is not protected against whoever controls its host or storage** (R38).
- **E-mail (R32).** Signed bounce/complaint webhook (HMAC, timestamp window, size cap,
  rejected signatures audited). DSN and ARF parsing. The suppression list stores
  address hashes only. Mail DNS records (SPF/DKIM/DMARC) are generated and checked. A
  real provider and domain: INCOMPLETE.
- **Public TLS (R36).** ACME client in a hardened container (read-only, non-root, no
  capabilities). Port 80 serves only the challenge path. Renewal is alerted. Tested
  with Pebble only; a public CA and domain: INCOMPLETE.
- **Local Agent logs (R10).** Opt-in by the host operator **and** the client
  organisation (audited). Only outbound mTLS + signed requests; no inbound port; only
  the agent's own operational lines, masked. Events are integrity-checked by id
  (altered events refused), deduplicated, and gaps and drops are alerted. The
  organisation can switch it off at any time, and the spool is then emptied.
- **Demo audit.** The demo script has no side effects on import and runs with a unique
  run id. The demo stops at publication because the publication policy requires a
  qualified signature; no status or business rule was changed to bypass it.


## Sprint 06.5 — final deployment verification and resilience

The product is **not production-ready**. QES stays disabled: no QTSP is integrated
(R24). DR on a second physical host was NOT EXECUTED (R39).

- **Lockout without denial of service (R42).** Brute-force protection is kept and is
  now per source. Five wrong passwords block that account **from that address** (IPv4
  address, IPv6 /64), with progressive backoff. The account itself is not locked, so
  someone who knows a colleague's address cannot lock them out. Many failures from many
  addresses (≥ 20 in an hour) switch the account to **attack mode** for 60 minutes:
  only addresses where the user completed an MFA sign-in or a password reset in the
  last 90 days are accepted. Every refusal returns the same answer as a wrong password,
  with the same timing, so there is no enumeration. The owner is e-mailed; the audit
  log records `auth.source_locked` and `auth.distributed_attack_detected`; the alerts
  `DistributedLoginAttack` and `LoginSourceBlockBurst` are raised. Recovery is a
  sign-in from a usual device, or a password reset. Wrong MFA codes still lock the
  account: whoever sends them already holds the password. Tested by the API suite and
  by a controlled attack on synthetic pilot accounts: the legitimate user kept access.
  **Limits:** users behind the attacker's address (shared NAT) share its block; a new
  device during attack mode needs a password reset.
- **Reproducible images (R40).** Base images are pinned by digest. Release images are
  rebuilt from scratch at the commit in CI, with an SPDX SBOM and a vulnerability and
  secret scan per image. The gate blocks secrets and fixable CRITICAL findings. The
  pilot runs images loaded from that artifact, checked against the build record. Tools
  not used at run time were removed from the images: npm/corepack/yarn (web), gosu
  (backup), the system pip (API). Images are not signed and there is no registry or
  provenance attestation yet.
- **Backup roles (R27).** The logical-dump role stays read-only, with no other
  attribute. Physical base backups use a separate login: REPLICATION only, no database
  access, replication protocol only.
- **WAL in the archive.** WAL segments are encrypted (AES-256), authenticated (HMAC)
  and hashed before they leave the host. Restore rejects any renamed, altered or forged
  object (tested 4/4) and refuses a broken chain.
- **WORM limits (R38).** Software locks hold against every S3 identity, the retention
  administrator included. They do not hold against the storage administrator (host
  root). There is no second archive copy.
- **Monitoring (R43).** Rules on backup, WAL-shipping and worker counters could not fire
  because of label and timestamp handling between Vector and Prometheus; fixed and
  verified on the pilot.

## Sprint 06.6 — external infrastructure, archive resilience, trust integration

The product is **not production-ready**. No external service was available in this
environment: no second host, QTSP, public domain, SMTP provider or registry account.
Every integration that needs one is **NOT EXECUTED**, and none was simulated to claim a
PASS.

- **Second WORM copy (R38).** A separately administered Object Lock store with its own
  CA, identities and admin credential, none of them in the pilot Vault. A replicator
  pulls with the primary's **read-only** identity, locks each copy (COMPLIANCE), reads
  it back, and records it in a hash-chained ledger. It detects and alerts on:
  - missing, modified or corrupt copies;
  - delete markers;
  - a forged or broken ledger;
  - an outage of either side;
  - a refused credential.

  Tested in isolation (17/17) and on the pilot: WORM test 30/30 on the secondary,
  identity separation 6/6, outage alert and catch-up, PITR restore from the secondary.
  It runs on the **same host**, so it is not yet independent.
- **Signed releases (R45).** Images are deployed only by digest, after:
  - a cosign signature with a non-exportable Vault transit key;
  - signed SBOM and release-gate attestations;
  - checks of the commit, the revocation list and the image ID.

  The gate fails closed; a defect that let it fail open was found and fixed during
  this sprint, with regression cases. Registry identities follow least privilege:
  publisher push, deployer pull only, nobody can delete. No public transparency log
  is used.
- **Unfixed HIGH vulnerabilities (R44).** Every finding is analysed in
  `docs/VULNERABILITY_EXCEPTIONS.md`, and the scanner output is never edited.
  Compensating controls on every application container: no capabilities,
  `no-new-privileges`, no setuid/setgid files in the API image (checked in CI),
  non-root, read-only root.
- **Internal CA rotation (R37).** The procedure (new root inside Vault, cross-signature,
  trust bundle first, revocation of replaced leaves, rollback) passed an isolated
  drill. Agents that are offline past the old root's expiry fail closed. The old CA is
  not revoked before every client is migrated.
- **QES (R24).** Unchanged: never declared without a real qualified signature validated
  end to end by EU DSS (`TOTAL_PASSED` + `QESig`). A provider's `qualified=true` is
  never used.
- **Monitoring.** `ArchiveRetentionDrift` could never fire (text match against compact
  JSON); it was fixed (R46). Mail delivery failures now alert (R47).
- **Credential hygiene (R48).** Pilot credentials shown in an operator session were
  rotated, except the primary archive read-only credential, which needs custodians.

## Sprint 07 — audit operations

- **Authorization.** Every endpoint goes through `load_audit_access` (404 outside
  the tenant), then the permission check, then the closed-audit check.
  - Team-gated rights need an **effective** team role: active, and today within the
    assignment period.
  - Suspension or withdrawal takes effect on the next request; there is no cache.
  - Clients cannot write to the team (403).
  - The lead cannot change themselves; four-eyes on reports is unchanged.
- **No authority over conclusions:**
  - task status, uploads and messages never change findings, risk scores or report
    content;
  - VERIFIED is reached only by an auditor's evidence-based retest;
  - ACCEPTED_RISK only by the four-eyes exception approval, and it keeps the finding.
- **History.**
  - Append-only tables (team, calendar, task, request and remediation events;
    messages; receipts) give the runtime role `SELECT, INSERT` only, and a trigger
    blocks `UPDATE` / `DELETE` / `TRUNCATE`.
  - Workflow tables are `NO_DELETE`.
  - The security audit log records every write, upload, download and denial.
- **Files:**
  - mandatory AV scan before any download, attachment or acceptance;
  - type detected from the content, size limits, SHA-256, provenance, versions;
  - tenant prefix in the storage key;
  - downloads served with `Content-Disposition: attachment`, `CSP: sandbox`,
    `nosniff` and `no-store`.
- **Input and output.**
  - Pydantic models with `extra=forbid` and length limits on every text field.
  - Client and message text is stored verbatim and rendered as text by React, never
    as HTML (tested in unit and E2E tests).
- **CSRF, rate limits, idempotency:**
  - the existing double-submit CSRF and Origin checks apply;
  - every new router has `WriteLimit`, uploads `UploadLimit`, downloads
    `DownloadLimit`;
  - e-mail notifications are limited per user and hour;
  - `Idempotency-Key` is scoped to the user and the audit or conversation, and
    serialised with an advisory lock.
- **Communication.** Conversations belong to one engagement: there is no public chat
  and no messaging between tenants. Internal conversations are hidden from the
  client. Finding and task conversations are provider-only.
- **Background tasks** run with the worker database role. They take ids from the
  database only (no user input) and put no secrets in notification parameters.
- **Technical operations.** Sprint 07 adds no operation on assets; the authorization
  gate and scope verification (Sprint 04) are unchanged.

## Sprint 07.1 — fix

- **Conversations on unconfirmed matches.** Before 07.1, a client user who knew the
  identifier of a CVE match (or of its remediation) could open a conversation on it
  before an auditor confirmed it, which revealed that the match exists. The client may
  now use vulnerability and remediation subjects only when the match status is
  client-visible. This applies to opening, listing and the subject picker. It is tested
  in `test_conversation_subjects_follow_client_visibility`.
- **New read endpoints, each scoped on the server:**
  - `/calendar/filters`: the same scope as `/calendar`;
  - `/audits/{id}/client-contacts`: provider side, request or calendar managers only;
  - `/conversations/subjects`: the same rules as opening a conversation.

## Sprint 08 — questionnaires

- **No authority over conclusions.** Answers never create or change a compliance
  assessment, a finding, a risk score or the verdict; tested in
  `test_full_cycle_client_answers_auditor_reviews_nothing_decided_automatically` and in
  E2E (the assessment list stays empty).
- **Access.** Templates: provider organisation administrators and lead auditors only;
  other organisations get 404. Questionnaires: `load_audit_access` (404 outside the
  tenant), `questionnaire:manage` (provider, team-gated) and `questionnaire:answer`
  (client). The client never sees drafts, the history, internal review notes, linked
  controls or control views; review notes reach the client only for answers returned
  for clarification.
- **Integrity.**
  - A published version is frozen by the service and by the trigger
    `questionnaire_version_guard` (definition, hash, number, publication fields;
    only PUBLISHED → RETIRED); its SHA-256 is computed over the canonical JSON.
  - Template and questionnaire events and control links are append-only (grants and
    trigger); the other tables are NO_DELETE.
  - Answers and transitions use optimistic versions (stale → 409).
- **Input.** The definition is a closed grammar with size limits (30 sections,
  300 questions, 50 options, condition depth 4 / 25 nodes, no forward references, so
  no cycles). Answers are normalised per type; text is stored verbatim and rendered as
  text (React, and escaped in the report HTML); tested with an HTML payload in unit,
  report and E2E tests.
- **Files.** Same pipeline as Sprint 07: real type, size, SHA-256, quarantine,
  mandatory scan, tenant prefix, safe download headers.
- **Audit log.** Writes are recorded without answer values.


## Sprint 09 — organisational risk register

- **Nothing automatic.** No risk is created, rated, accepted or closed by the platform.
  A level is always read from the frozen methodology matrix for a likelihood and an
  impact chosen by an auditor. Linking a vulnerability, a finding, a compliance gap or
  an answer changes neither the risk nor the source (tested in
  `test_sources_inform_but_never_change_a_risk` and
  `test_confirmed_vulnerability_is_a_source_and_suggestion_only`).
- **Four eyes.** Only the client owner of a risk asks for an acceptance. At or below the
  methodology threshold it is recorded at once; above it, only an independent reviewer
  of the audit team decides (`risk:approve`, never the lead auditor). The service also
  refuses the person who asked and the latest rater of the level used
  (`risk.four_eyes`), and the database checks `decided_by <> requested_by`. Any change
  to the risk withdraws a pending acceptance.
- **Access.** Methodologies: provider organisation administrators and lead auditors;
  other organisations get 404. Register: `load_audit_access` (404 outside the tenant),
  `risk:manage` (provider, team-gated), `risk:approve` (team reviewer), `risk:respond`
  (client). The client sees the register only once shared and only assessed risks; it
  never sees the rating history, rationales, the internal history, internal notes,
  compliance or questionnaire sources, or who reviewed its updates.
- **Integrity.**
  - A published methodology version is frozen by the service and the trigger
    `risk_methodology_version_guard`; a register keeps the version it was created with.
  - `risk_ratings`, `risk_events` and `risk_methodology_events` are append-only
    (grants and trigger); the other risk tables are NO_DELETE.
  - Every write uses an optimistic version (stale → 409); creation accepts
    `Idempotency-Key`; numbering, the register and decisions are serialised (advisory
    locks, unique indexes), tested under real concurrency in CI.
- **Input.** Closed methodology grammar; bounded text; categories, assets, controls and
  owners are checked against the methodology, the audit and the client organisation.
  Text is rendered as text in React and escaped in the report (tested with an HTML
  payload in backend, Vitest and E2E).
- **Client contacts.** `GET /audits/{id}/client-contacts` now also serves provider users
  with `risk:manage` on the audit, to name a client owner; it stays provider-only.

## Sprint 10 — client document library

- **Nothing decided by a document.** Sharing, reviewing or linking a document never sets
  a compliance status, a risk level, a finding or the verdict (tested in
  `test_reviews_and_links_inform_but_never_decide`, which compares the audit status,
  every compliance assessment and every risk before and after, and in E2E).
- **Access.**
  - Library: client administrators and client users of the document's organisation
    (`document:manage`); everyone else gets 404, provider users included. Viewers have
    no access.
  - Restricted documents are visible only to the client's administrators, the owner and
    the creator.
  - Sharing: the owner or an administrator (`document:share` for administrators).
  - The provider sees a version only once shared and active (or revoked, as metadata
    without download), never a pending or rejected share, never the library itself.
  - Reviews and links: `document:review`, provider side and team-gated (lead,
    auditor, compliance specialist of the audit team; not the reviewer role, whose
    permissions are unchanged).
- **Four eyes for restricted documents.** A restricted share waits for a second client
  administrator. The service refuses the requester (`library.four_eyes`) and the
  database checks `decided_by <> requested_by`. Tested, also under real concurrency.
- **Restricted downloads.** On the provider side only the audit's lead auditor and team
  reviewers download a restricted version; every download and every refused attempt is
  in the audit log with the share and the classification.
- **Frozen evidence.** A share points to one immutable version: the trigger
  `library_version_guard` refuses a delete and any change of name, type, size, hash or
  storage key, and a final scan result. Versions are scanned (quarantine first) before
  they can be activated, shared, downloaded or reused. Reuse copies the bytes into a new
  audit file through the same quarantine and scan.
- **Integrity.** `library_events` and `library_reviews` are append-only (grants and
  trigger); documents, versions, shares and links are NO_DELETE. Writes use optimistic
  versions; creation accepts `Idempotency-Key`; numbering and shares are serialised
  (advisory locks, partial unique index).
- **Input.** Bounded text and tags; link targets must belong to the audit (controls are
  checked against the catalogue). Titles and notes are rendered as text in React and
  escaped in the report (HTML payloads in backend, Vitest and E2E).

## Sprint 11 — formal contestation of findings

- **Opening decides nothing.** Opening, evidence, response and withdrawal leave the
  finding, the vulnerability, the remediation, risks and compliance assessments as they
  were (backend tests compare them before and after; also in E2E).
- **Who.**
  - Open: client administrators (`finding:contest`); the owner of a vulnerability's
    remediation for that vulnerability. Viewers, other client users and provider users
    get 403; other tenants 404.
  - Respond: the lead, auditors and compliance specialists of the audit team
    (`finding:contest_respond`). Decide: team reviewers (`finding:contest_decide`), never
    the lead. Both rights are provider-side and stop when the person leaves the team.
- **Four eyes.** The decider is never the lead, the person who confirmed the item or the
  responder: checked in the service and by a database check. The confirmer is read from
  the audit log, because `reviewed_by` moves with later reviews (tested).
- **What the client sees.** "The audit team", never the name of the responder or the
  decider, and never internal notes.
- **Integrity.** Text cannot be edited after sending; the response and the decision are
  final; closed rows are frozen and nothing is deleted (trigger and NO_DELETE grant);
  events are append-only. Writes use optimistic versions, creation accepts an
  `Idempotency-Key`; numbering, one open contestation per item and one decision hold
  under real concurrency (`test_contestation_concurrency.py`).
- **Reports.** A report cannot be approved around an open contestation, nor from a
  snapshot older than a decision.
- **Input.** Evidence goes through the usual quarantine and antivirus scan; texts are
  bounded and shown as text in React and escaped in reports (hostile statements in the
  backend, Vitest and E2E tests).

## Sprint 12 — data retention, legal hold and controlled disposal

- **Two people.** The author of a policy version cannot approve it, whoever submits a
  disposal list cannot approve it, and whoever asks to lift a hold cannot lift it. This is
  checked in the service and by database checks. Two deletions stay automatic: authorization
  documents after their date, and read notifications.
- **Who.** Provider administrators (`retention:manage`, `retention:approve`); the client's
  administrator reads what applies to their organisation (`retention:read`). A platform
  administrator without a membership has no access. Other roles get 403 (recorded), other
  tenants 404.
- **When a file may go.** The audit is closed, the policy period has ended, the file's own
  `retain_until` has passed and no hold applies. A policy can never shorten a promised
  date. A library version shared with several audits waits for all of them.
- **A hold wins.** Placing a hold and deleting a file take the same lock per client. Every
  condition is checked again, in the file's own transaction, immediately before the
  deletion. A hold placed during a run stops the rest of it (`test_retention_concurrency.py`).
  The automatic job obeys holds as well.
- **Really deleted.** On a versioned bucket every version of the object is removed. If one
  remains (Object Lock, missing permission) the item is recorded as failed and tried again;
  it is never shown as deleted. Encryption keys are not involved: this is not crypto-erasure.
- **What stays.** Name, size, SHA-256, dates and the people who decided. Reports, signed
  reports, snapshots, the audit log and histories are never eligible.
- **Integrity.** Approved policies, decided lists and lifted holds are frozen and nothing
  can be deleted (trigger `retention_guard`, NO_DELETE grant); events are append-only.
- **What the client sees.** That a hold exists, never its reason or case number. In the
  client's record internal files have no name and the administrators are not named.
- **Exception.** A file found infected is still removed at once, even under a hold: it was
  never made available to anybody.
- **Input.** Texts are bounded, shown as text in React and escaped in the record, which is
  served as an attachment with a restrictive CSP (hostile reasons in backend, Vitest and
  E2E tests).
- **Limits.** Backup copies made before a deletion keep the content until they expire. The
  periods offered are examples, not legal advice.

## Sprint 13 — single sign-on (OIDC) per organisation

- **What the company account proves.** It replaces the password, nothing else. The
  platform's authenticator is asked after every sign-in, whatever the provider claims about
  its own MFA (R34 unchanged).
- **One organisation.** The session records the organisation whose provider signed the
  person in, and opens only that one. All access rules go through `auth.memberships`;
  `test_memberships_are_read_in_one_place` refuses code that reads the person's full list,
  and a test walks every GET endpoint of the API with such a session.
- **No accounts, no roles** from the provider. Platform administrators cannot use SSO.
- **Four eyes.** The author of a version cannot approve it, and an untested version cannot
  be approved: checked in the service and by database checks. Disabling and lifting "SSO
  required" take one person, because they return to password and authenticator.
- **Sign-in attempts** live on the server: one use, 10 minutes, bound to the browser by an
  `HttpOnly` cookie, with `state`, `nonce` and PKCE (S256). Only hashes are stored; the PKCE
  verifier is encrypted. An attempt shown by another browser is spent and refused.
- **ID token.** Signature with an asymmetric algorithm from a closed list, with a key from
  the provider's published set (RSA at least 2048 bits); exact issuer; audience and `azp`;
  expiry, issue time and nonce. `none`, HMAC, and keys carried by the token are refused.
  Unknown key ids trigger at most one refresh per minute.
- **Who the person is.** After linking, the provider's `sub`. The address only has to stay in
  a domain the organisation still proves by DNS. Public mail domains are refused; Google
  accounts must carry the company's `hd`.
- **Requests made by the server** (discovery, keys, token): https only, every address the
  name resolves to must be public, the connection goes to the address that was checked, no
  redirects, limits on size and time. `CA_SSO_TEST_ISSUERS`, the exception for tests, is
  refused outside development and test.
- **The client secret** is encrypted, never returned, and never reused for another issuer
  or client: otherwise an administrator could have it sent to a server of their own. It is
  erased when a version is closed.
- **What people see.** The start answer depends on the address's domain only; a failure
  gives one general message. The reason is in the audit log and, for a test, on the page.
- **Residual risks:** R73–R78.

## Sprint 14 — a client's risks across audits

- **Levels come from audit teams only.** A level exists only in the append-only assessments
  written when an audit is completed. No request of the client's API has a field for a
  level or an acceptance (unknown fields are refused), and the database trigger
  `client_risk_guard` lets an entry become accepted or closed, or reopen after that, only
  when its latest assessment says so.
- **One audit firm never sees another's work by itself.** The list belongs to the client. A
  team sees only the entries a client administrator shared with that audit. An earlier
  level given by another firm is shown without the firm, the audit or the methodology.
- **After the audit** its team keeps what it saw on that day. Nothing the client does later
  reaches it.
- **Permissions** (server side): `client_risk:read` for all members of the client,
  `client_risk:manage` for `client_admin`. The owner of a risk may record updates on it.
  Provider roles and platform administrators have neither.
- **Isolation.** Composite foreign keys tie entries, assessments, updates and shares to one
  organisation. Other tenants get 404. An SSO session sees only its own organisation.
- **History.** `client_risk_assessments` and `client_risk_events` are append-only; entries,
  updates and shares cannot be deleted (trigger and database role).
- **Audit log** records the action, the entry's number and the audit, never the texts.
- **Residual risks:** R79–R81.

## Sprint 15 — page policy, key replacement, rules that stay true

- **Content-Security-Policy on every page.** `default-src 'none'`; scripts run only with the
  nonce of that request (`'strict-dynamic'`), with no `unsafe-inline` or `unsafe-eval`;
  plugins, `<base>`, frames by other sites, forms and connections to other sites are
  refused. Inline styles are allowed (declared limitation). The nonce is random, 128 bits,
  new for each request, so no page may be cached: `Cache-Control` is `no-store`.
- **`CSP_REPORT_ONLY=true`** makes browsers report without blocking. It is meant for a short
  investigation; the platform administrator sees a warning on the administration page.
- **Violation reports** (`POST /api/v1/security/csp-reports`) need no session, because the
  browser sends them by itself. They are limited per address and in total, and to 16 KiB;
  above the limit they are dropped without an answer that tells so. The log gets the
  directive, the kind of page, the blocked host and the line; never a query string, an
  identifier in the address or a piece of the page. Anyone can send a false report, so a
  line in this log is a hint, not evidence.
- **Replacing `CA_ENCRYPTION_KEY`.** Earlier keys can only decrypt. Re-encryption is a
  command for a person with access to the server (`crypto-reencrypt`, migrator role), with
  counts in the output and in the audit log, never a value or a key. It writes a value only
  if nobody changed it in the meantime. The trigger `sso_guard` accepts a new ciphertext of
  an SSO secret only from the table owner, inside this command, and refuses any other change
  in the same statement. The application's roles cannot do it.
- **What a new key does not repair:** whoever had the old key and a copy of the database has
  read the secrets. After a leak, authenticators and SSO client secrets must be replaced
  too, and old backups still hold values under the old key (`docs/OPERATIONS.md` §35).
- **Rules kept by tests** (`tests/test_route_guards.py`, `tests/unit/csp.test.ts`,
  `tests/e2e/security-headers.spec.ts`): a write endpoint without a rate limit, or a page or
  file answer without a policy, fails the build. The first of them found one endpoint
  without a limit (`DELETE /auth/sso/link`); it has one now. The whole E2E suite runs with
  the enforced policy and fails on any violation.
- **Residual risks:** R82–R85.

## Sprint 16 — ended audits, a client's problems to fix

- **An ended audit is frozen (R86 repaired).** One dependency on every audit router refuses
  writes after completion or cancellation. `tests/test_frozen_audits.py` calls every write
  endpoint of an ended audit and fails for one that is neither refused nor on the reviewed
  list of exceptions.
- **The client only declares.** No request of the client's API has a field for a severity, a
  verification or the status "verified". `client_fix_guard` accepts VERIFIED only when the
  latest verification says so, and reopening it only after an audit's result.
- **"Fixed" needs evidence of the team:** technical evidence of that audit, not rejected and
  not disposed of, or a file uploaded by the team and found clean, newer than the last time
  the problem was found. A scan that does not see a problem changes nothing.
- **One audit firm never sees another's work by itself.** A team sees the problems of its own
  audit and what a client administrator shared with it. It is not told the other firm, audit,
  note or file, and the original team is not told that another audit found or verified the
  problem. Its view is rebuilt from the steps it may know, not read from the entry.
- **After an audit** its team keeps what it saw of the shared entries on that day.
- **Raw evidence** stays in its audit; the client sees only how many pieces were used.
- **Files** are scanned before anybody can open them. Another team sees them only while the
  entry is shared with its running audit.
- **Permissions** (server side): `client_fix:read`, `client_fix:work`, `client_fix:manage` for
  the client; verifying takes `finding:review` in that audit. Other tenants and platform
  administrators do not reach the lists. An SSO session sees only its own organisation.
- **Isolation.** Composite foreign keys tie entries, occurrences, verifications and shares to
  one organisation and one audit.
- **History** is append-only (trigger and database role). The audit log records the action and
  the entry's number, never the texts.
- **Residual risks:** R87–R90.

## Sprint 17 — compliance: lists, sources, what the client reads

- **No conclusion without a basis (R92 repaired).** The API and a deferred database trigger
  both refuse a new "compliant" or "partially compliant" conclusion without a source.
- **No framework passes in silence (R91 repaired).** A framework of the scope without a list
  or without assessments is named in the scope, before completion and in the report.
- **Isolation of lists.** A list belongs to one organisation. An audit can use its firm's
  lists and those its client offered to it; it is not told that others exist. The rule is in
  the service, in composite foreign keys and in two database triggers.
- **Imported files are data.** Size, rows, lengths and depth are limited; the file is read
  from memory and not stored; hidden and control characters are refused; no formula, markup,
  link or reference is interpreted. Texts are escaped in pages and reports, a source is never
  shown as a link, and exported cells cannot start a formula.
- **The client reads what was published.** Its page is built from the frozen snapshots of
  published reports. The team's pages answer 404 to the client.
- **The client closes nothing.** A followed non-compliance is verified only by an audit team,
  with evidence, a scanned file of the team, or its own newer assessment with a source.
- **A source can lose its value.** Evidence rejected, a document withdrawn, an answer
  reopened, a file disposed of: the assessment shows it. Nothing changes by itself.
- **Permissions** (server side): `control_list:manage`, `control_list:offer`,
  `client_compliance:read`; assessing stays `compliance:assess` in the audit.
- **History** (assessments, sources, fixed lists, offers) cannot be edited or deleted by the
  application's role.
- **Residual risks:** R93–R97.

## Sprint 18 — the client's data export, inactive organisations

- **Nothing is tested for an inactive organisation (R98 repaired).** Creating, handing out,
  starting and continuing a test need both organisations active. A deactivation stops queued
  and running tests in the same transaction, and agents of the organisation are refused.
- **Who may ask.** `client_data:export`, only administrators of the client, checked by the
  server. A platform administrator and the audit firm can neither ask nor download; the
  platform administrator learns only that a copy was made and whether it was downloaded.
- **A stolen session is not enough to ask.** The password (when the account has one) and a new
  authenticator code are needed; recovery codes are refused; wrong answers count towards the
  account's lockout. The other administrators are told at once. **Downloading a copy that is
  ready needs only the session**, like any other file (R100).
- **The same visibility as the pages.** The export calls the pages' own routes for one
  organisation, whatever else the person belongs to. Tests look for a second client's data and
  for every secret stored in the database, in the bytes of the archive.
- **Read-only.** The transaction that reads is read-only and cannot commit.
- **The archive is data.** Texts are escaped, pages have no scripts and forbid them, CSV cells
  cannot start a formula, names cannot leave the folder. Files that did not pass the antivirus
  scan or whose content changed are named, not included.
- **Where it is kept.** Encrypted, under the client's own prefix; no public or permanent link;
  downloads are rate limited, recorded and checked against the sum. All versions are deleted
  after 7 days, on request, or when a newer copy is ready. While it is prepared, the worker
  keeps clear text in a temporary folder that only it can read.
- **History** of exports cannot be edited or deleted by the application's role; an ended export
  cannot come back (database triggers).
- **Residual risks:** R100–R104.

## Sprint 19 — people who leave

- **Nothing about an audit or an organisation reaches somebody without access to it (R105
  repaired),** in the application or by e-mail, for every kind of notification and every way of
  losing access. Earlier notifications disappear with the access.
- **The last administrator (R106 repaired).** An organisation is not left without an active
  administrator by accident. A platform administrator can go on with a reason, which is recorded,
  and the list of organisations then shows that there is none. Two administrators cannot
  deactivate each other at the same moment.
- **Who may ask for a removal:** the person; an administrator of an organisation they belong or
  belonged to (`person_data:manage`); a platform administrator. **Who decides:** two different
  platform administrators, neither of them the person. The rule of two is also a constraint of
  the database.
- **Identity confirmed again** (password and a new authenticator code) for asking, preparing,
  approving and downloading one's copy. Refusing and stopping need only the session: they leave
  everything as it was.
- **A session opened with a company account** sees one organisation. It cannot open "My data",
  because whoever runs the company's sign-in service could then read about the person's other
  organisations.
- **Nothing about other organisations.** An organisation's administrator sees what stands in the
  way in their own organisation only, and only their own requests. They can learn one thing: that a
  request for the same person is already open, not whose it is (R109).
- **No name on the way.** Reasons that contain the person's name or address are refused; the log
  names the request by its identifier; a search is recorded without its words, which are sent in
  the body and are therefore in no address or access log.
- **After a removal** the account cannot be used, changed or given access again (database
  trigger). The address is free and starts empty.
- **Not weakened:** the trigger of the audit log is unchanged and no PostgreSQL role has new
  rights. The guard of company accounts has one more exception, only for a person who was removed.
- **Residual risks:** R108–R113.

## Sprint 20 — the security log

- **Who sees an event is decided on the server, for each kind.** A kind without a rule is shown to
  nobody and fails a test. The client sees what touches its data; the audit team's own work is not
  shown to it, in the log or in the history of an audit (R118 repaired).
- **People who left (R114 repaired).** An organisation is shown somebody's sign-ins only for the
  time of their access. What a person does about their own account is shown to no organisation
  (R115 repaired).
- **People of others** are shown by name and firm, without address, IP address or browser; a
  platform administrator without a name. Searching by a person does not tell which administrator
  it was.
- **The file** needs the password and a new authenticator code, is rate limited, is not cached, and
  its taking is recorded with the SHA-256. JSON lines are chained; CSV cells cannot start a formula.
- **Exports are complete (R117 repaired):** they wait for whoever is writing an event and end below
  them.
- **Notices** say what happened and never call it an attack. They block nothing.
- **Not weakened:** the triggers of `audit_events` and the PostgreSQL roles are the same; the new
  tables are append-only, or read-only for the application.
- **Residual risks:** R119–R122.

## Sprint 21 — a person's own account, platform administrators

- **A changed or reset password ends every unused link** of the account (R123 repaired), and the
  person is told by e-mail whatever their preferences (R124 repaired).
- **The log keeps the name of the moment (R125 repaired).** Today's name is shown beside it. For
  events from before a change that the log did not yet keep, the page says it does not know.
- **A change of address** asks for the password and a new code, and not in a session opened with a
  company account. The old address is told at once and can stop it, which also closes every
  session. The page asks for a click: programs that open the links of a message change nothing. At
  the change every session and every unused link ends. A new password, or an authenticator reset by
  an administrator, ends a change that waits.
- **Nobody learns that an address is in use by asking.** The answer is the same and the owner of the
  address gets a message. Whoever can open the link, and so reads that mailbox, is told.
- **Platform administrators:** one proposes, another approves, the person accepts, each with
  password and code. The database refuses one person deciding twice. The last active one cannot
  leave, also when two act at the same moment. Everybody who has the right is told of every change,
  the command line included.
- **Roles are not mixed:** an account with access to an organisation cannot become a platform
  administrator, and an organisation cannot give access to one. The refusal does not say why.
- **Recovery codes** are shown once, kept as sums, and one works once, also for two sign-ins at the
  same moment. A used one is told by e-mail.
- **Not weakened:** PostgreSQL roles, triggers and rate limits of before are the same. The new
  endpoints have limits; the two public ones count per link and per IP address.
- **Residual risks:** R128–R131.

## Sprint 22 — passkeys and security keys

- **An open session is not enough (R132, R133, R135 repaired).** Replacing the authenticator asks for
  the password and a code or a key. Five wrong answers in a session end it and the person is told. A new
  authenticator ends a change of address that waits.
- **What a key gives.** The browser signs only for the real address of the platform, so a false page
  gets nothing it can use. The API checks the origin and the host again, refuses answers given inside a
  frame of another page, and accepts each challenge once, for 5 minutes, for the purpose and in the
  session it was asked for.
- **Without a password** only a key that checked the person (fingerprint, face or PIN) is accepted.
  Otherwise it takes only the place of the code. A locked, closed or removed account stays so.
- **Nobody learns whether an account or a key exists.** The request names none, and every refusal is
  the same; the log says which it was.
- **A key that counts backwards** is refused, recorded and told to the person: it may have been
  copied. Passkeys that are synced do not count, so a copy of those cannot be seen this way.
- **As long as codes are accepted, a false page can ask for them.** The page says so. With two keys a
  person can turn codes off; then neither the password nor a code opens the account. A recovery code
  still does, and can be asked for by a false page as well: its use is told by e-mail.
- **Adding and removing a key** ask for the identity again and are told by e-mail; removing ends the
  other sessions. A reset by an administrator removes the keys.
- **Platform administrators** can be made to use a key (`CA_PLATFORM_ADMIN_KEY_REQUIRED`, off;
  recommended before production, `docs/OPERATIONS.md` §42.1).
- **What is stored:** the public key, its identifier and counter, a name given by the person. No
  fingerprint or face reaches the platform, and the make of the device is not asked for.
- **Limits.** A key cannot be guessed, so it does not use up the five codes a minute; it counts with the
  other sensitive actions. Attempts without a password count with the sign-ins of the same address.

## Sprint 23 — stored files that stay readable, and a new key for them

- **The key can be replaced for real.** `storage-reencrypt` writes every file again with a new data key
  under the current key; afterwards the old key opens none of them. Only the command line does it.
- **No file is lost on the way.** Under the lock of its record each file is read, compared with its
  SHA-256, written, read back and compared; only then the version of before is removed. One that is
  damaged, missing or refused is left as it is and counted. Terms and holds of the storage are kept.
- **A file disposed of does not come back:** disposal waits for whoever is writing it again. The end of a
  letter's term did not lock its record before; it does now.
- **Wrong key settings stop the start (R141–R143 repaired)**, in staging and production: a key missing
  that files still need, another key under a known name, a badly written list. Messages name the key only.
- **A file that cannot be given says so (R144 repaired):** 409 and a trace in the log, not a server error.
- **Damage is found while there is still a good backup.** Every file is read at least once in 30 days. If
  nothing can be read, or the storage does not answer, the check says that and calls no file missing.
- **What is shown.** Administrators see numbers and names of keys, no file and no client; the organisation
  sees its own files in its log. No key, sample or content is shown or logged.
- **Residual risks:** R145–R151. An external key service is not integrated (R1).

## Launch preparation — own-certificate signatures, one real server

- **Signing without a provider contract** (`own_certificate`). The auditor signs the approved PDF on their
  own computer. The key and the PIN never reach the platform. An administrator registers the certificate of
  a signer, never their own; only a hash and a hint are kept.
- **What is accepted.** The approved file, byte for byte, with one signature added after it and nothing else:
  every object of the document is compared, and the picture of a signature may not cover text. Then the same
  validation as for a provider: qualified service of the EU trusted lists, revocation, qualified time stamp,
  registered signer, EU DSS. No answer from a list means no decision, never acceptance. The comparison now
  applies to every provider (R154).
- **One real server** (`infra/production/`): `CA_ENVIRONMENT=production`; each process gets only its own
  secret files and its own database login; internal networks for the application and the data; only ports 80,
  443 and (for scanners) 8443; `no-new-privileges`, no capabilities for our own images. An empty secret stops
  the start.
- **Limits.** No Vault: whoever controls the server reads the secrets (R152). No encryption between
  containers of the same server. No real qualified certificate, server, domain, mail or storage supplier was
  used (`docs/LAUNCH.md` §1). The product is **not production-ready** until §4 of that guide is met.
