# Security

CYBERAUDIT PRO stores sensitive information about the security posture of its clients.
Security controls are part of the definition of done for every feature.

## Reporting a vulnerability

Do not open a public issue. Contact the maintainers privately with a description,
reproduction steps and impact. We aim to acknowledge reports within 3 business days.

## Implemented controls (Phase 1 – Sprint 03)

| Area | Control | Where | Tested |
|---|---|---|---|
| Passwords | Argon2id hashing, transparent rehash, policy: ≥12 chars and 3 of 4 character classes | `core/security.py` | ✅ |
| Login | Generic error message, timing equalisation for unknown users | `routes/auth.py` | ✅ |
| Brute force | Per-IP and per-email rate limit (Redis), account lockout after 5 failures for 15 min, MFA attempt limit | `core/rate_limit.py`, `routes/auth.py` | ✅ |
| MFA | TOTP (RFC 6238), ±1 step drift, replay protection (last used step stored), 10 single-use recovery codes stored hashed | `core/mfa.py` | ✅ |
| MFA policy | Mandatory for platform admins, `org_admin`, `lead_auditor`, `auditor`, `client_admin`; enforced once enabled for any user | `services/users.py`, `api/deps.py` | ✅ |
| Secrets at rest | TOTP secrets encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using `CA_ENCRYPTION_KEY` | `core/crypto.py` | ✅ |
| Sessions | Opaque 256-bit token, stored as SHA-256, `HttpOnly` + `SameSite=Lax` + `Secure` (enforced outside dev), 30 min idle / 12 h absolute timeout, rotation after MFA, revocation on logout and password change | `services/sessions.py` | ✅ |
| CSRF | Double-submit token (`ca_csrf` cookie + `X-CSRF-Token` header, also bound to the session hash) on all state-changing authenticated requests; `Origin` allow-list check on every unsafe request (covers login CSRF) | `api/deps.py`, `core/middleware.py` | ✅ |
| Authorization | RBAC permission matrix per membership role (`core/rbac.py`); platform-admin flag; role/organisation-kind compatibility; client admins cannot grant `org_admin` | `api/deps.py`, `routes/organizations.py` | ✅ |
| Tenant isolation | Every org-scoped route resolves the tenant via membership; cross-tenant access returns 404; queries filter on the tenant id | `api/deps.py` | ✅ |
| Audit log | All auth events, MFA changes, permission denials and admin changes recorded with actor, IP, user agent, request id. UPDATE/DELETE/TRUNCATE blocked by PostgreSQL triggers | `services/audit.py`, migration `0001` | ✅ |
| Input validation | Pydantic models with `extra="forbid"`, length limits, email validation, slug/country validation; localised field errors | `schemas/` | ✅ |
| SQL injection | SQLAlchemy ORM / bound parameters only; no string-built SQL | — | by construction |
| XSS | React escaping; no `dangerouslySetInnerHTML`; API sends `Content-Security-Policy: default-src 'none'` and `nosniff` | — | partial (see gaps) |
| Security headers | API: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, COOP/CORP, Permissions-Policy, `Cache-Control: no-store`, HSTS outside dev. Web: frame/nosniff/referrer/permissions/COOP | `core/middleware.py`, `next.config.ts` | ✅ (API) |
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
| **Storage encryption (S03)** | AES-256-GCM envelope encryption per object with `CA_STORAGE_ENCRYPTION_KEY` (rotation via key ids), storage key bound as AAD; optional SSE-S3/KMS | `services/storage.py` | ✅ |
| **Storage tenant separation (S03)** | Keys `org/<org_id>/…` generated server-side; any access outside the caller's prefix refused | `services/storage.py` | ✅ incl. SeaweedFS |
| **Integrity (S03)** | SHA-256 verified on every read; mismatch → 409 + audit event | `services/storage.py`, `routes/audit_authorizations.py` | ✅ |
| **Retention (S03)** | Per-document `retain_until`; early deletion refused; optional S3 Object Lock (COMPLIANCE); daily purge after retention | `services/lifecycle.py` | ✅ |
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

- OIDC single sign-on not implemented yet (data model ready: `users.idp_issuer/idp_subject`).
- Next.js pages do not yet send a nonce-based Content-Security-Policy.
- `CA_ENCRYPTION_KEY` (MFA secrets) rotation (MultiFernet) and KMS integration are not
  implemented; the storage key supports rotation via key ids but has no automatic
  re-encryption job.
- Antivirus coverage is limited to ClamAV signatures; no sandbox/detonation, no second
  engine. Archives nested in PDFs are scanned only as far as clamd unpacks them.
- DNS verification trusts the configured resolvers (DNSSEC is not validated by the app);
  use validating resolvers in `CA_DNS_RESOLVERS`. A domain verification proves DNS
  control, not legal ownership; IP attestations rely on a signed document and two client
  administrators, not on technical proof.
- Notifications and in-app history have no retention/purge yet.
- Backup/restore automation, WAF, SIEM export and alerting are infrastructure tasks for
  the deployment phase.
- In the dev Compose stack the API port is published on 127.0.0.1 with
  `FORWARDED_ALLOW_IPS=*`; in staging/production the API must not be publicly reachable
  and `FORWARDED_ALLOW_IPS` must list only the web tier.

## Rules for the technical audit engine (future phases)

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
