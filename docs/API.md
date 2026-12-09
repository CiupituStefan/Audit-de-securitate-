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
