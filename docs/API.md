# API reference

Base path: `/api/v1`. The live OpenAPI schema is served at `/api/v1/openapi.json` and the
interactive docs at `/api/v1/docs` (development and staging only).

## Conventions

- **Authentication**: session cookie `ca_session` (HttpOnly), issued by `POST /auth/login`.
- **CSRF**: for `POST/PUT/PATCH/DELETE` with a session, send header `X-CSRF-Token` equal to
  the `ca_csrf` cookie. Requests with a foreign `Origin` header are rejected (403
  `auth.origin_rejected`).
- **Language**: `Accept-Language: ro` (default) or `en`. Error messages are localised.
- **Errors**:

  ```json
  { "error": { "code": "validation.failed", "message": "Unele câmpuri sunt invalide.",
               "fields": [{ "field": "email", "code": "validation.invalid_email", "message": "…" }] } }
  ```

  `code` is stable and machine-readable; `message` is for display.
- **Tenant-scoped routes** (`/organizations/{org_id}/…`) return **404** when the caller is
  not a member of that organisation.
- Every response carries `X-Request-ID` (an incoming valid one is propagated).

## Health

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health/live` | – | Process is up |
| GET | `/health/ready` | – | Database reachable (503 otherwise) |

## Authentication

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/auth/login` | – | `{email, password}` → `SessionOut`; sets cookies. Rate limited; locks after 5 failures |
| POST | `/auth/logout` | partial | Revokes the session, clears cookies (204) |
| GET | `/auth/session` | partial | Current `SessionOut` (status shows whether MFA is pending) |
| POST | `/auth/mfa/verify` | partial | `{code}` (TOTP or recovery code) → rotated session, `status=authenticated` |
| POST | `/auth/mfa/enroll/start` | partial | → `{secret, otpauth_uri}` (pending until confirmed) |
| POST | `/auth/mfa/enroll/confirm` | partial | `{code}` → `{recovery_codes[10]}`; enables MFA, rotates session, emails notification |
| POST | `/auth/password/change` | full | `{current_password, new_password}` (policy enforced); revokes other sessions (204) |

*partial* = valid session, MFA may still be pending. *full* = MFA completed where required.

`SessionOut`:

```json
{
  "status": "authenticated | mfa_required | mfa_enrollment_required",
  "user": { "id": "…", "email": "…", "full_name": "…", "locale": "ro", "is_platform_admin": false,
            "mfa_enabled": true, "created_at": "…",
            "memberships": [{ "organization_id": "…", "organization_name": "…",
                              "organization_kind": "provider|client", "role": "lead_auditor" }] },
  "csrf_token": "… (only on login / MFA responses)",
  "expires_at": "…"
}
```

## Users

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/users/me` | full | Current user |
| PATCH | `/users/me` | full | `{full_name?, locale? ("ro"|"en")}` — persists language preference |

## Organisations

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/organizations` | full | Organisations the caller belongs to (all, for platform admins) |
| POST | `/organizations` | platform admin | `{name, slug, kind: provider|client, country_code?}` → 201 |
| GET | `/organizations/{org_id}` | member | Organisation details |
| GET | `/organizations/{org_id}/members` | `members:read` | Members with role and MFA status |
| POST | `/organizations/{org_id}/members` | `members:manage` | `{email, full_name, role, locale, initial_password}` → 201. Role must fit the org kind; only org admins grant `org_admin` |
| GET | `/organizations/{org_id}/audit-events?limit&before_id` | `audit_log:read` | Tenant security log (org events + members' account-level `auth.*` events), newest first |
| GET | `/organizations/{org_id}/dashboard` | `org:read` | Stored figures only: member count, privileged members without MFA, security events and failed logins in the last 24 h |

## Audit event actions (current)

`auth.login`, `auth.logout`, `auth.account_locked`, `auth.mfa_verify`, `auth.mfa_enroll_start`,
`auth.mfa_enroll_confirm`, `auth.mfa_enabled`, `auth.password_change`, `authz.denied`,
`user.profile_update`, `user.platform_admin_created`, `organization.create`,
`membership.create`. Outcomes: `success`, `failure`, `denied`.

## Sprint 02 — audit management

### Access model

Audits connect a **provider** organisation (audit firm) with a **client** organisation
(audited). The link between them is created only by a platform administrator
(`POST /organizations/{provider_id}/clients`). Access to an audit is resolved on every
request from the caller's active membership in either party:

- Provider side: `audit:manage`, `scope:manage`, `authorization:manage`, `asset:verify`
  (by role, see SECURITY.md). These permissions are **never** granted on the client side.
- Client side: `scope:approve`, `authorization:approve`. Never granted on the provider side.
- Platform administrators: read-only on audits and inventories.
- Anyone else: **404** (existence is not confirmed). Denials are recorded as `authz.denied`.
- **Four-eyes rule:** the user who submitted a scope version or created an authorization
  cannot approve it.

### Provider ↔ client links

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/organizations/{provider_id}/clients` | `audit:read` on the provider | Linked client organisations (`[{id, name}]`) |
| POST | `/organizations/{provider_id}/clients` | platform admin | `{client_organization_id}` → 201. Kinds are validated; duplicates → 409 |

### Audits

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/audits?q&status&organization_id&lead_auditor_id&page&page_size≤100` | member of either party | Paginated `{items,total,page,page_size}`; `q` searches title, reference and client name |
| POST | `/audits` | `audit:manage` on the provider | `{provider_organization_id, client_organization_id, title, description?, lead_auditor_id, start_date?, end_date?}` → 201, status `DRAFT`, reference `AUD-YYYY-NNNN`. Client must be linked; lead must be an active auditor of the provider |
| GET | `/audits/{id}` | either party | `AuditDetail`: audit + `viewer_side`, `permissions`, `allowed_transitions`, `progress`, scope and authorization summary |
| PATCH | `/audits/{id}` | `audit:manage` | Title, description, lead auditor, dates. Refused (409 `audit.closed`) once COMPLETED/CANCELLED |
| POST | `/audits/{id}/transitions` | `audit:manage` | `{target, reason?}`. Validated server-side (see below) |
| GET | `/audits/{id}/history` | either party | Audit-log events for this audit (no IP addresses) |
| GET | `/audits/{id}/active-testing-eligibility?asset_id` | either party | Result of the authorization gate (`allowed`, `checks[]`, per-asset results, `scanners_available: false`) |

Status machine: `DRAFT → PENDING_APPROVAL → APPROVED → IN_PROGRESS → EVIDENCE_COLLECTION →
REVIEW → COMPLETED`, with `PENDING_APPROVAL → DRAFT`, `EVIDENCE_COLLECTION → IN_PROGRESS`,
`REVIEW → EVIDENCE_COLLECTION`, and `CANCELLED` (reason required) from every non-terminal
status. Preconditions: `PENDING_APPROVAL` needs a scope version; `APPROVED` and
`IN_PROGRESS` need an approved scope **and** an approved authorization valid today that
covers that scope version. Errors: `audit.invalid_transition`, `audit.precondition.*`,
`audit.cancel_reason_required`.

### Scope (versioned)

Prefix `/audits/{id}/scope`.

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/versions` | either party | All versions, newest first |
| POST | `/versions` | `scope:manage` | New DRAFT copied from the latest version (one open version at a time) |
| PATCH | `/versions/{vid}` | `scope:manage` | DRAFT only: objectives, systems, infrastructure, locations, networks (CIDR, ≥ /8 IPv4, ≥ /32 IPv6), domains (`example.ro`, `*.example.ro`), cloud_services, exclusions, limitations, methodology, frameworks, change_summary |
| POST | `/versions/{vid}/submit` | `scope:manage` | Needs objectives and at least one target |
| POST | `/versions/{vid}/approve` | `scope:approve` (client) | Not by the submitter; the previously approved version becomes `SUPERSEDED` |
| POST | `/versions/{vid}/reject` | `scope:approve` (client) | `{note}` required |

### Authorizations

Prefix `/audits/{id}/authorizations`.

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `` | either party | Authorizations with `effective_status` (`DRAFT`, `NOT_YET_VALID`, `ACTIVE`, `EXPIRED`, `REVOKED`), assets and document versions |
| POST | `` | `authorization:manage` | Needs an approved scope (bound to that version). Signatory, responsible auditor, `issued_on`, `valid_from`, `valid_until`, `asset_ids` (must belong to the client organisation), restrictions, notes |
| PATCH | `/{aid}` | `authorization:manage` | DRAFT only |
| POST | `/{aid}/documents` | `authorization:manage` or `authorization:approve` | `multipart/form-data` field `file`; PDF/PNG/JPEG detected by content, ≤ 10 MB, active PDF content rejected. Each upload is a new version (SHA-256 stored) |
| GET | `/{aid}/documents/{did}/download` | either party | `Content-Disposition: attachment`, `Content-Security-Policy: sandbox`, `nosniff` |
| POST | `/{aid}/approve` | `authorization:approve` (client) | Not by the creator; needs ≥ 1 document and ≥ 1 asset, scope still approved, not expired |
| POST | `/{aid}/revoke` | either side's manage/approve | `{reason}` required |

Approved authorizations are immutable; changes require a new authorization.

### Asset inventory

Prefix `/organizations/{client_org_id}/assets` (client organisations only; accessible to
the client's members and to members of linked providers).

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `?q&asset_type&environment&criticality&verification_status&audit_id&page&page_size≤200` | `asset:read` | Paginated list |
| GET | `/permissions` | `asset:read` | `{manage, verify}` for the caller (UI hint; writes re-check) |
| POST | `` | `asset:manage` | `source` is derived from the creator's side (`client_declared` / `auditor_documented`), never from input |
| GET / PATCH | `/{asset_id}` | `asset:read` / `asset:manage` | Changing IP, hostname or OS resets verification |
| POST | `/{asset_id}/verification` | `asset:verify` (provider) | `{method}` — records who verified, when and how |

New audit-log actions: `organization.client_link`, `audit.create`, `audit.update`,
`audit.status_change`, `scope.version_create`, `scope.update`, `scope.submit`,
`scope.approve`, `scope.reject`, `authorization.create`, `authorization.update`,
`authorization.document_upload`, `authorization.document_download`,
`authorization.approve`, `authorization.revoke`, `asset.create`, `asset.update`,
`asset.verify`. Audit-related events carry `details.audit_id`.
