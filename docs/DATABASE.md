# Database

PostgreSQL 16. Schema managed exclusively by Alembic (`apps/api/alembic`). CI runs
`alembic upgrade head && alembic check` to guarantee migrations match the ORM models.

## Conventions

- UUID primary keys (except `audit_events`, which uses a bigint sequence for ordering).
- `created_at` / `updated_at` as `timestamptz`, UTC.
- Deterministic constraint names (see `NAMING_CONVENTION` in `app/db/base.py`).
- Enums stored as constrained `VARCHAR` (non-native) to keep migrations simple.
- Every tenant-owned table has `organization_id` and every query filters on it.
- Secrets are never stored in clear text: password hashes (Argon2id), token digests
  (SHA-256), encrypted TOTP secrets (Fernet).

## Tables (revision `0001`)

### `organizations` — tenants
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| name | varchar(200) | |
| slug | varchar(80) unique | `^[a-z0-9-]+$` (validated in API) |
| kind | varchar(32) | `provider` (audit firm) or `client` (audited organisation) |
| country_code | varchar(2) | ISO 3166-1 alpha-2 |
| is_active | boolean | inactive tenants are invisible to members |

### `users`
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| email | varchar(320) unique | check: lower-case |
| full_name | varchar(200) | |
| password_hash | varchar(255) null | Argon2id; null for future SSO-only users |
| locale | varchar(5) | check: `ro` or `en`; drives emails/reports language |
| is_active, is_platform_admin | boolean | |
| idp_issuer, idp_subject | varchar null | OIDC identity (phase 2); unique pair when set |
| mfa_enabled | boolean | |
| mfa_secret_encrypted, mfa_pending_secret_encrypted | text null | Fernet ciphertext |
| mfa_last_used_step | int null | TOTP replay protection |
| failed_login_count, locked_until, last_login_at | | lockout bookkeeping |

### `memberships`
`(user_id, organization_id)` unique; `role` ∈ `org_admin, lead_auditor, auditor,
client_admin, client_user, viewer`. Cascade on user/org delete.

### `user_sessions`
`token_hash` (unique SHA-256 of the cookie), `csrf_token_hash`, `mfa_verified`,
`created_at`, `last_seen_at`, `expires_at`, `revoked_at`, `ip_address`, `user_agent`.

### `mfa_recovery_codes`
`user_id`, `code_hash` (SHA-256), `used_at`.

### `audit_events` — append-only
| Column | Type | Notes |
|---|---|---|
| id | bigint PK | |
| occurred_at | timestamptz | indexed |
| organization_id | uuid null | no FK (log outlives tenants); index with `occurred_at` |
| actor_user_id | uuid null | no FK (log outlives users) |
| actor_email | varchar | snapshot at event time |
| action | varchar(100) | e.g. `auth.login` |
| outcome | varchar(16) | check: `success`, `failure`, `denied` |
| target_type, target_id | varchar | |
| ip_address, user_agent, request_id | varchar | |
| details | jsonb | never contains secrets |

Triggers `audit_events_no_update_delete` (row) and `audit_events_no_truncate`
(statement) raise an exception for any `UPDATE`, `DELETE` or `TRUNCATE`. Retention /
archival will be handled by partitioning and controlled export, not by deletes from the
application role.

## Tables (revision `0002`, Sprint 02)

### `provider_client_links`
`(provider_organization_id, client_organization_id)` unique, check `provider <> client`.
Created only by platform administrators. Audits reference it with a composite FK, so an
audit can exist only between linked organisations.

### `audits`
| Column | Notes |
|---|---|
| reference | `AUD-YYYY-NNNN`, unique per provider |
| title, description | |
| provider_organization_id, client_organization_id | composite FK → `provider_client_links` |
| lead_auditor_id | FK `users` (validated as an active auditor of the provider) |
| status | `DRAFT … COMPLETED / CANCELLED`; transitions validated in `services/audits.py` |
| start_date, end_date | check `end_date >= start_date` |
| status_changed_at, cancellation_reason, created_by_user_id | |

Unique `(id, client_organization_id)` is the target of tenant-bound composite FKs below.

### `audit_scope_versions`
Versioned scope: `version` unique per audit; `status` ∈ `DRAFT, SUBMITTED, APPROVED,
REJECTED, SUPERSEDED`. JSONB lists: `systems, infrastructure, locations, networks,
domains, cloud_services, exclusions, frameworks`; text: `objectives, limitations,
methodology, change_summary`; `created_by / submitted_by / decided_by` + timestamps,
`decision_note`. Partial unique indexes guarantee **at most one open** (DRAFT/SUBMITTED)
and **at most one APPROVED** version per audit.

### `audit_authorizations`
`version` per audit; `status` ∈ `DRAFT, APPROVED, REVOKED` (expiry is computed from the
dates); `scope_version_id` (the exact scope version authorised); signatory name/title/
email; `provider_responsible_user_id`; `issued_on`, `valid_from`, `valid_until` (check
ordered); `operational_restrictions`, `notes`; approval and revocation actor/time/reason.
Composite FK `(audit_id, client_organization_id)` → `audits(id, client_organization_id)`.

### `authorization_assets`
PK `(authorization_id, asset_id)`. Composite FKs to `audit_authorizations(id,
client_organization_id)` and `assets(id, organization_id)` with the same
`client_organization_id` column: **the database refuses to authorise another tenant's
asset.**

### `authorization_documents`
`version` per authorization, sanitised `filename`, detected `content_type`, `size_bytes`,
`sha256`, server-generated `storage_key` (object storage), `uploaded_by_user_id`,
`uploaded_at`. File bytes are never stored in PostgreSQL.

### `assets`
Client-owned inventory: `organization_id`, optional `audit_id` (composite FK
`(audit_id, organization_id)` → `audits(id, client_organization_id)`, so an asset can only
be associated with an audit of its own organisation), `name`, `asset_type`,
`description`, `ip_address`, `hostname`, `operating_system`, `environment`,
`criticality`, `owner_name`, `owner_email`, `source` (`client_declared`,
`auditor_documented`; `technical_discovery` reserved for future scanners),
`verification_status`, `last_verified_at`, `verified_by_user_id`, `verification_method`.
Check: `verified` ⇔ `last_verified_at` is set.

`audit_events` gains the expression index `ix_audit_events_audit_id` on
`(details->>'audit_id')` for the per-audit history.

## Migration policy

1. Change models → `uv run alembic revision --autogenerate -m "…"` → review the file.
2. Add anything autogenerate cannot express (triggers, data migrations, partial indexes).
3. Migrations must be reversible and safe for zero-downtime deploys (expand → migrate →
   contract).
4. Production migrations run as a separate job (`migrate` service) before the API rolls out.

## Backup and recovery (to be implemented with infrastructure)

Target: daily full backups + continuous WAL archiving (PITR), encrypted, stored in a
separate account/region, with quarterly restore tests documented.
