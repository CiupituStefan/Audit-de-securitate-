# Security

CYBERAUDIT PRO stores sensitive information about the security posture of its clients.
Security controls are part of the definition of done for every feature.

## Reporting a vulnerability

Do not open a public issue. Contact the maintainers privately with a description,
reproduction steps and impact. We aim to acknowledge reports within 3 business days.

## Implemented controls (Phase 1)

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
| Test safety | Test suite refuses to run against a database not named `*_test` | `tests/conftest.py` | ✅ |

### Role / permission matrix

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
| `scope:manage` ᴾ | ✅ | ✅ | | | | |
| `scope:approve` ᶜ | ✅ | | | ✅ | | |
| `authorization:manage` ᴾ | ✅ | ✅ | | | | |
| `authorization:approve` ᶜ | ✅ | | | ✅ | | |
| `asset:read` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `asset:manage` | ✅ | ✅ | ✅ | ✅ | | |
| `asset:verify` ᴾ | ✅ | ✅ | ✅ | | | |

ᴾ provider side only · ᶜ client side only (an `org_admin` of a provider can never approve
a scope or authorization; an `org_admin` of a client can never manage an audit).

Auditor roles are valid only in `provider` organisations; client roles only in `client`
organisations. Platform administrators can create organisations and access any tenant.

## Known gaps (tracked in DEVELOPMENT_ROADMAP.md)

- OIDC single sign-on not implemented yet (data model ready: `users.idp_issuer/idp_subject`).
- No self-service password reset or invitation emails yet (members are created by admins
  with an initial password).
- Next.js pages do not yet send a nonce-based Content-Security-Policy.
- Encryption-key rotation (MultiFernet) and KMS integration not implemented.
- Backup/restore automation, WAF, SIEM export and alerting are infrastructure tasks for
  the deployment phase.
- Uploaded authorization documents are type/size/content checked but **not malware
  scanned** (planned with the document module, phase 4); object-storage server-side
  encryption and retention rules are not configured yet.
- `scope.networks/domains` and asset identifiers are declared data; the gate compares
  them syntactically. It does not prove ownership of an IP range or domain.
- Rate limiting covers authentication endpoints only (not uploads or other writes yet).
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
