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
| password_hash | varchar(255) null | Argon2id; null for people who joined through SSO |
| locale | varchar(5) | check: `ro` or `en`; drives emails/reports language |
| is_active, is_platform_admin | boolean | |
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
| by_platform_admin | boolean null | revision `0025`; empty for earlier events |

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

## Backup and recovery

Since Sprint 06.2 there are encrypted logical backups (`pg_dump -Fc` by a read-only
role) with a verified restore procedure: see "Backup role" below and
`docs/OPERATIONS.md` §14. The production target is unchanged: daily full backups plus
continuous WAL archiving (PITR), encrypted, stored in a separate account or region,
with quarterly restore tests documented. WAL archiving / PITR is NOT IMPLEMENTED.

## Tables added in revision `0003` (Sprint 03)

### audit_team_members

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| audit_id | uuid → audits | no |
| user_id | uuid → users | no |
| role | varchar(32) | no |
| added_by_user_id | uuid → users | yes |
| created_at | timestamp with time zone | no |

Constraints: `uq_audit_team_member`

### notifications

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| user_id | uuid → users | no |
| kind | varchar(32) | no |
| audit_id | uuid → audits | yes |
| params | jsonb | no |
| link | varchar(300) | yes |
| dedupe_key | varchar(200) | no |
| in_app | boolean | no |
| emailed | boolean | no |
| read_at | timestamp with time zone | yes |
| created_at | timestamp with time zone | no |

Constraints: `uq_notification_user_dedupe`

### notification_preferences

| Column | Type | Null |
|---|---|---|
| user_id (PK) | uuid → users | no |
| kind (PK) | varchar(32) | no |
| in_app | boolean | no |
| email | boolean | no |

### user_tokens

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| user_id | uuid → users | no |
| purpose | varchar(32) | no |
| token_hash | varchar(64) | no |
| organization_id | uuid → organizations | yes |
| created_by_user_id | uuid → users | yes |
| created_at | timestamp with time zone | no |
| expires_at | timestamp with time zone | no |
| used_at | timestamp with time zone | yes |

Constraints: `uq_user_tokens_token_hash`

### domain_verifications

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| organization_id | uuid → organizations | no |
| domain | varchar(253) | no |
| token | varchar(100) | no |
| status | varchar(32) | no |
| created_by_user_id | uuid → users | yes |
| expires_at | timestamp with time zone | no |
| verified_at | timestamp with time zone | yes |
| valid_until | timestamp with time zone | yes |
| last_checked_at | timestamp with time zone | yes |
| created_at | timestamp with time zone | no |
| updated_at | timestamp with time zone | no |

Constraints: `uq_domain_verifications_token`

### domain_verification_checks

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| verification_id | uuid → domain_verifications | no |
| checked_by_user_id | uuid → users | yes |
| checked_at | timestamp with time zone | no |
| outcome | varchar(32) | no |
| query_name | varchar(300) | no |
| resolver | varchar(200) | yes |
| evidence | jsonb | no |

### ip_range_attestations

| Column | Type | Null |
|---|---|---|
| id (PK) | uuid | no |
| organization_id | uuid → organizations | no |
| cidr | varchar(64) | no |
| document_id | uuid → authorization_documents | no |
| authorized_person_name | varchar(200) | no |
| authorized_person_title | varchar(200) | yes |
| statement | text | no |
| status | varchar(32) | no |
| submitted_by_user_id | uuid → users | yes |
| decided_by_user_id | uuid → users | yes |
| decided_at | timestamp with time zone | yes |
| decision_note | text | yes |
| valid_until | timestamp with time zone | yes |
| created_at | timestamp with time zone | no |
| updated_at | timestamp with time zone | no |

### Columns added to existing tables

- `authorization_documents`: `scan_status` (pending/clean/infected/error), `scanned_at`, `scan_engine`, `scan_signature`, `scan_error`, `scan_attempts`, `retain_until`, `purged_at`.
- `audit_authorizations`: `submitted_at`, `submitted_by_user_id`.
- `memberships`: `is_active`, `deactivated_at`, `deactivated_by_user_id`.
- `provider_client_links`: `revoked_at`, `revoked_by_user_id`, `revocation_reason`.

Tokens (`user_tokens.token_hash`) are stored as SHA-256 only; the plaintext exists only in
the emailed link.


## Tables added in revision `0005` (Sprint 05)

Migration `20261210_0005_sprint_05_vulnerability_intelligence.py`. Column-level
description: `docs/VULNERABILITY_INTELLIGENCE.md` §2.

- Global (no tenant): `vulnerabilities`, `vulnerability_cvss_metrics`,
  `vulnerability_cpe_ranges`, `vulnerability_history`, `feed_sync_runs` (partial unique
  index: one running run per source), `risk_models` (immutable via trigger; model
  `cyberaudit-risk/1` seeded, one active).
- Tenant-scoped (`organization_id`, composite foreign keys): `asset_criticality_history`,
  `asset_software`, `vulnerability_matches`, `vulnerability_match_events` (append-only
  trigger), `vulnerability_match_findings`, `risk_assessments` (append-only trigger),
  `vulnerability_exceptions` (checks `expires_on > starts_on`, approver ≠ requester),
  `remediations`, `vulnerability_retests`, `vulnerability_documents`.
- Columns added to `assets`: exposure, operational / financial / availability impact, data
  sensitivity, confidentiality / integrity / continuity importance (default `unknown`),
  business context note.

## Changes in revision `0006` (Sprint 05.1)

Migration `20261210_0006_sprint_05_1_inventory_epss_cvss_context_.py` (down revision
`0005`; upgrade → check → downgrade → upgrade → `alembic check` verified clean).

- `vulnerability_epss_scores` (global): one row per CVE and FIRST score date
  (`uq_epss_score_cve_date`), `epss` / `percentile` checked in [0, 1], model version,
  `sync_run_id` (the API sync or file import that wrote it), `recorded_at`. The
  application only inserts (`ON CONFLICT DO NOTHING`) and never updates or deletes these
  rows. *(Sprint 05.1: no database trigger. Since revision `0007` the history is also
  protected by the database — see below.)*
- `software_inventory_collections` (tenant: `organization_id`, composite keys to
  asset/audit): task, agent, agent version, scope version, authorization, status
  (`complete`/`partial`/`unknown`/`failed`/`interrupted`), sources, `os_release`
  (whitelisted keys), package and batch counts, evidence ids, SHA-256, error codes,
  created/updated/unchanged/retired counts. Written only by the platform from a task.
- `cvss_context_assessments` (tenant): match, CVSS version, base vector and published
  base score, temporal/environmental metrics, full vector, computed temporal and
  environmental scores (`calculated_internally_not_nvd`), justification, author;
  append-only triggers (no UPDATE/DELETE/TRUNCATE).
- `asset_software`: `package_manager`, `architecture`, `distributor`, `source_package`,
  `inventory_collection_id` (FK, `SET NULL`), `retired_reason`; partial unique index
  `uq_asset_software_collected_live` on (asset, package manager, product, architecture,
  version) for live agent-collected rows (several kernel versions may coexist).
- `vulnerability_exceptions`: `control_verified_by_user_id`, `control_verified_at`,
  `control_verification_note` (auditor verification of a compensating control).
- `technical_evidence`: `part` (default 1); unique constraint
  `uq_evidence_task_check` replaced by `uq_evidence_task_check_part` (task, check type,
  target, part) so an inventory can arrive in several signed batches. Only operations in
  `MULTI_PART_OPERATIONS` may send more than one part; duplicates of other operations are
  refused (422 `technical.duplicate_result`). Downgrade removes parts > 1.
- `risk_models`: model version 2 (`cyberaudit-risk/2`) inserted **inactive** (immutability
  trigger disabled only for the seed insert, then re-enabled). Model 1 is unchanged and
  stays active; stored assessments are never recalculated.

## Changes in revision `0007` (Sprint 05.2)

Migration `20261211_0007_sprint_05_2_epss_history_immutable.py` (down revision `0006`).
EPSS score history is immutable **at the database level**, not only in the API:

- trigger `vulnerability_epss_scores_no_update_delete` (BEFORE UPDATE OR DELETE, per row)
  and `vulnerability_epss_scores_no_truncate` (BEFORE TRUNCATE, per statement), both
  calling the existing guard `vuln_append_only_guard('sync_run_id')` from `0005`: any
  UPDATE or DELETE raises `vulnerability_epss_scores is append-only`;
- the only UPDATE allowed is the one PostgreSQL itself issues for `ON DELETE SET NULL`
  on `sync_run_id` (deleting a feed run keeps the scores, without their run link);
- consequence: deleting a vulnerability that has EPSS history is refused (the CASCADE
  would delete history rows) — vulnerabilities are not deleted by the application;
- downgrade drops both triggers (the data is unchanged).

Verified (`apps/api/tests/test_vuln_epss_integrity.py`, 10 tests): direct UPDATE of
`epss`, `score_date`, `model_version`, `sync_run_id`, direct DELETE, TRUNCATE and the
cascading delete are refused and leave the rows unchanged; new / duplicate / same-date
conflicting / older-date / refused / interrupted imports still behave as before; a
downgrade to `0006` removes the triggers and an upgrade restores them. Negative control:
with the upgrade made a no-op, 8 of the 10 tests fail (the 2 import-path tests do not
depend on the triggers). `alembic upgrade head → check → downgrade 0006 → upgrade head →
check` is clean on a separate database.

## Tables added in revision `0008` (Sprint 06)

Migration `20261211_0008_sprint_06_audit_reporting.py` (down revision `0007`). All
foreign keys to users are `ON DELETE RESTRICT`. Report history is never deleted.

| Table | Contents | Protection |
|---|---|---|
| `reports` | audit, client organisation, provider organisation, `kind` (executive / technical / compliance / evidence_annex), `language` (ro / en), title, creator, time | append-only (`vuln_append_only_guard`): no UPDATE, DELETE or TRUNCATE; `UNIQUE(id, organization_id)` |
| `report_versions` | see below | trigger `report_versions_guard` (BEFORE UPDATE OR DELETE), `report_versions_no_truncate`, CHECK constraints |
| `report_version_events` | version, kind, from/to status, actor, note, details (JSONB), time | append-only |
| `report_item_decisions` | version, `item_type` (finding / vulnerability / evidence), item id, decision (CONFIRM / REJECT / INSUFFICIENT_EVIDENCE), justification (≥ 10 characters), `source_status`, decider, time | append-only; insert trigger: same organisation as the version, and the version must be in `DRAFT` or `AUDITOR_REVIEW` |
| `report_signatures` | version, provider and its version, status (PENDING / SIGNED / FAILED), `artifact_sha256`, request reference, signature, algorithm, certificate (JSONB), `qualified`, `legal_effect`, error code, requester, requested and completed times | update trigger: only once, `PENDING → SIGNED/FAILED`, with only the result columns changing; no DELETE; no TRUNCATE; insert trigger: same organisation, version in `SIGNATURE_PENDING`, status `PENDING`, `artifact_sha256` equal to the version's PDF hash; CHECK: SIGNED has a signature and a completion time |
| `compliance_assessments` | audit, organisation, catalogue version, framework and framework version, control id, `applicable`, status (COMPLIANT, PARTIALLY_COMPLIANT, NON_COMPLIANT, NOT_ASSESSED, NOT_APPLICABLE, INSUFFICIENT_EVIDENCE), justification, recommendation, evidence and finding references (JSONB), assessor, time | append-only (the latest row per control counts); CHECK: `NOT_APPLICABLE ⇔ NOT applicable`; justification ≥ 10 characters |

### `report_versions`

Columns:

- **identity and lineage**: `report_id`, `organization_id`, `audit_id`, `number`,
  `previous_version_id`, `reason`;
- **template and sections**: `template_key`, `template_version`, `language`, `sections`
  (JSONB);
- **data**: `risk_model_version`, `snapshot_schema`, `snapshot` (canonical JSON stored
  as TEXT), `snapshot_sha256`, `dataset` (JSONB: counts and feed freshness);
- **generation**: `generated_at`, `generated_by_user_id`;
- **workflow**: `status` (DRAFT, AUDITOR_REVIEW, REVIEWER_APPROVAL, APPROVED,
  SIGNATURE_PENDING, SIGNED, SIGNATURE_FAILED, PUBLISHED, SUPERSEDED, INVALIDATED),
  `status_changed_at`;
- **human text**: `executive_summary`, `auditor_conclusion`, `recommendations`,
  `limitations_note`, `editor_user_ids` (uuid[]);
- **review and approval**: `submitted_by_user_id`, `auditor_reviewed_by_user_id`,
  `approved_by_user_id`, `approved_at`;
- **final artifacts**: `artifact_html_sha256`, `artifact_html_key`,
  `artifact_pdf_sha256`, `artifact_pdf_key`, `artifact_pdf_size`;
- **publication**: `published_by_user_id`, `published_at`.

CHECK constraints:

- `snapshot_hash_matches`: `snapshot_sha256 = sha256(snapshot)`, computed by PostgreSQL;
- `four_eyes`: the approver is not the author, not the auditor reviewer and not an
  editor;
- `final_has_approval_and_artifacts`: APPROVED and later statuses need an approver, an
  approval time and both artifact hashes;
- `published_has_time`;
- `previous_iff_not_first`: version 1 has no previous version, later ones have one;
- `number_positive`.

Unique constraints: `(report_id, number)` and `previous_version_id`, so the lineage is
linear and two concurrent generations cannot both succeed.

`report_versions_guard` (PL/pgSQL):

1. Refuses DELETE.
2. Refuses a change to any column outside `MUTABLE_COLUMNS` (identity, snapshot,
   template, data set and generation stay frozen).
3. Allows a status change only along `TRANSITION_PAIRS`. This is a frozen copy of
   `VERSION_TRANSITIONS`, and `test_transition_list_matches_migration` keeps the two
   equal.
4. Allows human text and editors to change only while the version is `DRAFT`.
5. Writes approval and artifact columns once, on `REVIEWER_APPROVAL → APPROVED`.
6. Changes review markers only together with a review transition.
7. Writes publication columns once, on `SIGNED → PUBLISHED`.
8. Allows `→ SIGNED` only if `report_signatures` holds a SIGNED row whose
   `artifact_sha256` equals the version's `artifact_pdf_sha256`.

Consequence: SIGNED and PUBLISHED versions cannot be changed by any SQL statement
issued by the application role. `test_published_version_is_immutable_in_db` runs 11
statements, and `test_truncate_blocked` and `test_snapshot_tamper_is_rejected_by_hash_check`
cover the rest. A database superuser or the table owner can still disable triggers
(R27).

Downgrade drops the triggers, the functions `report_versions_guard`,
`report_signatures_guard`, `report_item_decisions_insert_guard` and
`report_signatures_insert_guard`, and the six tables. The shared
`vuln_append_only_guard` from `0005` is kept. `alembic downgrade 0007 → upgrade head →
check` is clean on a separate database.

## PostgreSQL roles (Sprint 06.1, R27)

Before Sprint 06.1, one role owned every object and was used by the API, the workers and
the migrations, so the application could `ALTER TABLE … DISABLE TRIGGER`, drop triggers
or `TRUNCATE`. Since revision `0009` four roles are used. None of them is a superuser,
and all have `NOINHERIT`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION` and `NOBYPASSRLS`.

| Role (default name) | Login | What it can do |
|---|---|---|
| `cyberaudit_owner` (`CA_DB_OWNER_ROLE`) | no | owns the database, the `public` schema and every table, sequence, function and trigger. The only role that can run DDL |
| `cyberaudit_migrator` (`CA_DB_MIGRATOR_ROLE`) | yes | a member of the owner with `INHERIT FALSE, SET TRUE`. It has no owner privileges until it runs `SET ROLE owner`. Alembic, `db-grants` and `compliance-seed` do this explicitly |
| `cyberaudit_runtime` (`CA_DB_RUNTIME_ROLE`) | yes | the API. Owns nothing, has no `CREATE` on the schema and no `TEMP`. Gets DML per table class |
| `cyberaudit_worker` (`CA_DB_WORKER_ROLE`) | yes | the Celery worker and beat. Same privileges as runtime |

**Table classes** are defined in `app/db/roles.py` (`TABLE_CLASSES`). Every table must
have one:

| Class | Privileges |
|---|---|
| `append_only` (history, evidence, audit log, catalogues, signature and render-job events) | SELECT, INSERT |
| `no_delete` (versions, signatures, render jobs, …) | SELECT, INSERT, UPDATE |
| `read_only` | SELECT |
| `dml` (ordinary application data) | SELECT, INSERT, UPDATE, DELETE |

`TRUNCATE`, `TRIGGER` and `REFERENCES` are never granted. `apply_grants` refuses to run
while any table has no class, and a test compares the classification with the schema.
Every function has a fixed `search_path` (`pg_catalog, public, pg_temp`), and none is
`SECURITY DEFINER`. The triggers are therefore a second, independent barrier: a missing
privilege stops the runtime role, and the trigger stops a row change that the privilege
would allow.

### Setup procedure

1. **Administrator connection.** Use a superuser, or a role with `CREATEROLE` that owns
   the database. On managed PostgreSQL services this is the master user. Put it in
   `CA_DB_ADMIN_URL`, an environment variable and never a command-line argument.
2. **Passwords.** Write one file per login role, at least 24 characters, URL-safe, all
   different. Point to them with `CA_DB_MIGRATOR_PASSWORD_FILE`,
   `CA_DB_RUNTIME_PASSWORD_FILE` and `CA_DB_WORKER_PASSWORD_FILE`. If a variable is
   missing, that password is left unchanged.
3. **Bootstrap.** Set `CA_DB_OWNER_ROLE` (and the other names, if they are not the
   defaults), then run:
   `python -m app.cli db-roles-bootstrap --database <db>`
   This step is idempotent. It:
   - creates or aligns the four roles;
   - grants the owner to the migrator (`INHERIT FALSE, SET TRUE`);
   - revokes any membership of runtime or worker in owner or migrator;
   - reassigns every existing object of `public` to the owner, so an existing database
     upgraded from a single role works;
   - makes the owner the owner of the schema and the database;
   - revokes `PUBLIC` access and grants `CONNECT` to the three login roles.
   A non-superuser administrator also receives the owner with `INHERIT FALSE, SET TRUE`,
   plus `CONNECT`, so it can run the bootstrap again. The log masks passwords.
4. **Migrations, as the migrator.** With `CA_DATABASE_URL` set to the migrator and
   `CA_DB_OWNER_ROLE` set, run:
   - `alembic upgrade head`
   - `python -m app.cli db-grants`, which applies the grants and must be run after every
     migration;
   - `python -m app.cli compliance-seed`.
5. **Services.** The API uses the runtime URL, and the worker and beat use the worker
   URL. In staging and production (or with `CA_DB_PRIVILEGE_CHECK=true`), the API and
   the worker refuse to start if their role is a superuser, has `CREATEROLE`,
   `CREATEDB`, `REPLICATION` or `BYPASSRLS`, or owns or inherits any object. Check by
   hand with `python -m app.cli db-check-privileges`, which prints
   `OK: the connected role has runtime privileges only`.

`docker-compose.yml` follows this procedure:

- the one-shot `db-roles` service uses the image's administrator, with the passwords
  passed as Compose secrets;
- `migrate` runs as the migrator: `alembic upgrade head && db-grants &&
  compliance-seed`;
- `api` runs as `cyberaudit_runtime`;
- `worker` and `beat` run as `cyberaudit_worker`.

Verified on 2026-12-11 on a new database with a non-superuser administrator:

- the bootstrap ran twice with an identical result;
- the migrations, grants and seed ran as the migrator (8 catalogues added, then 0);
- `db-check-privileges` returned OK for runtime and worker;
- all 63 tables are owned by the owner role.

**Residual risk:** whoever holds the administrator, owner or migrator credentials can
still disable triggers. Keep those credentials out of the application environment. In
production, hold them in the secret manager and use them only for deployments.

### Tests

- `tests/conftest.py` builds the schema with the same bootstrap and migrates as the
  owner. Each test then runs with `SET ROLE ca_test_runtime`, so the whole API suite
  runs with runtime privileges.
- `tests/test_db_roles.py` logs in as real login roles. It covers the negatives:
  DDL, `DISABLE TRIGGER`, `TRUNCATE`, DELETE/UPDATE of append-only rows, `SET ROLE`
  to the owner, `CREATE` on the schema, and `TEMP`. It also covers the start-up
  self-check and the classification of every table.

## Changes in revision `0009` (Sprint 06.1)

- **Functions:** every function gets `SET search_path = pg_catalog, public, pg_temp`.
- **`report_render_jobs`** (no_delete) and **`report_render_job_events`** (append-only):
  - each row is one rendering run by a worker: kind (`draft`, `approval`), format,
    idempotency key, attempts and maximum attempts, lease, cancellation request,
    result hashes and error code;
  - `report_render_jobs_guard`:
    - jobs are never deleted, and their identity is fixed;
    - status moves QUEUED → RUNNING → COMPLETED / FAILED / CANCELLED, and RUNNING →
      QUEUED for a retry;
    - results are written once, on completion;
    - a finished job is frozen, except the purge marker of an expired draft;
  - `uq_report_render_jobs_active`: one active job per version, kind and format;
  - on insert, the snapshot hash, report and organisation must match the version, and
    an approval job is accepted only while the version is `REVIEWER_APPROVAL`.
- **`report_versions`:**
  - new columns `artifact_profile` (`pdfa-2b/1`) and `artifact_validation` (the veraPDF
    result), written once on approval;
  - a version approved from this revision on needs a COMPLETED approval job of the same
    approver, with exactly the stored artifact hashes and a stored validation result;
  - versions approved earlier keep NULL. They were not changed.
- **`report_signatures`:**
  - new columns for asynchronous providers: policy, external reference, provider
    status, attempts, validation, `validated_at`, signed-document hash and storage key;
  - a PENDING request may update its tracking columns and completes once;
  - SIGNED requires a PASSED validation by the platform;
  - `qualified` cannot be set on insert. It can be set only together with a validation
    whose own result says `qualified: true`;
  - one PENDING request per version, and unique idempotency keys;
  - new **`report_signature_events`** (append-only): callbacks and polls. A provider
    event id is accepted once (replay refused).
- **Publication:** `PUBLISHED` requires a SIGNED signature of the approved PDF that
  passed validation and is either qualified or `sandbox`. The application refuses
  `sandbox` outside the test environment.
- **Compliance catalogues** (all append-only):
  - `compliance_catalogs`: framework, version, revision, `supersedes_id`, content class,
    organisation (NULL means global), licence, usage rights, `text_included`, source
    URL and SHA-256, retrieval and import timestamps, importer, language,
    `content_sha256`;
  - `compliance_catalog_controls`: a title or text only when `text_included`;
  - `compliance_catalog_events`: imported or reviewed, with the verification status;
  - `compliance_mappings`: always `requires_interpretation`;
  - `compliance_assessments.catalog_id`: the catalogue revision the assessment used;
  - triggers check catalogue visibility per organisation and that a control exists in
    its catalogue.

Up → down → up on a separate database: see `docs/sprints/SPRINT_06_1.md`.

## Changes in revision `0010` (Sprint 06.2)

### New tables

| Table | Class (runtime/worker) | Purpose |
|---|---|---|
| `trusted_list_snapshots` | append-only | One row for every download or import of the EU LOTL or a national list. Accepted rows hold the gzip content, the SHA-256, the sequence, the issue and next-update times, the signer and the checks; rejected rows hold the reason. Check `accepted_is_complete` |
| `trusted_list_services` | append-only | The services of an accepted snapshot: type, status and history, qualifiers, certificates with SHA-256 (GIN index on `certificate_sha256`) |
| `report_signer_profiles` | no-delete | Who may sign for a provider: `identifier_sha256` (SHA-256 of the certificate subject serialNumber), `identifier_hint` (last 4 characters), registered by, revoked at/by. Checks `identifier_format` and `not_self_registered`. Partial unique index: one active profile per user, organisation and provider |
| `report_signing_policies` | DML | Per provider organisation: `signer_rule` (`ANY_REPORT_MANAGER`, `APPROVER`, `NOT_APPROVER`) and `require_signer_profile` |
| `db_integrity_baselines` | read-only (written by the migrator) | Fingerprints of the protected objects, recorded after each migration (R27 watchdog) |

### New columns on `report_signatures`

* `stage`, with check `stage_values` and a back-fill for existing rows;
* `confirmed_document_sha256`, `signer_profile_id`, `signing_policy`;
* `independent_validation`, `independent_validated_at`, `cancelled_by_user_id`.

### Guards

* `report_signatures_guard` (replaces the 0009 version):
  * stages only move forward, and the stage matches the outcome;
  * a real provider's signature (not the sandbox, and confirmed) becomes SIGNED only
    with `independent_validation.indication = TOTAL_PASSED`;
  * `qualified` additionally needs `QESig`.
* Insert guard on `report_signatures`:
  * stage `REQUESTED`, and `confirmed_document_sha256 = artifact_sha256`;
  * a non-sandbox request needs a signer profile that is active, belongs to the
    requester and to the report's provider organisation, and names the same provider.
* `report_signer_profiles_guard`: a profile is revoked once; nothing else changes; no
  delete or truncate.
* `report_versions_publication_guard`: publication needs the sandbox (test only), or a
  qualified signature with DSS `TOTAL_PASSED` and `QESig`.
* Append-only triggers on `trusted_list_*` and `db_integrity_baselines`.

The downgrade restores the 0009 guards. Upgrade, check, downgrade and re-upgrade were
run on an empty database.

## Integrity watchdog (Sprint 06.2, R27)

The privilege model stops the runtime and worker roles. It cannot stop someone who
holds the owner, the migrator or a superuser credential. Such a person can disable a
trigger, replace a function or grant a privilege. The watchdog makes any such change
visible.

* **`python -m app.cli db-integrity-baseline`** (migrator, after `alembic upgrade`
  and `db-grants`) records a fingerprint of:
  * every function in `public` (body MD5, SECURITY DEFINER, `proconfig`, owner, ACL);
  * every non-internal trigger (table, function, enabled state, type) and every event
    trigger;
  * every table and sequence (owner, ACL, RLS flags);
  * the `public` schema (owner, ACL);
  * the platform roles (superuser, createrole, createdb, replication, bypassrls,
    inherit, login, memberships).
* **The worker** (`db_integrity_watchdog`, every 15 minutes) compares the live database
  with the latest baseline. Every difference becomes one line, for example
  `triggers: changed audit_events.audit_events_no_update_delete (enabled: 'O' -> 'D')`.
  Any drift is logged at CRITICAL and recorded as the audit event `db.integrity_drift`.
  The alert rules (docs/OPERATIONS.md §13) page on both.
* **`db-integrity-check`** gives the same comparison on demand, and exits 1 on drift.
* Tests: `tests/test_db_integrity.py`. They cover a disabled or dropped trigger, a
  replaced function body, a new grant, RLS enabled, a new function, a role attribute,
  the read-only and append-only baseline table, and the worker alert.
* **Limit:** a superuser could also change the baseline table. That is why the
  alerts go to the central log platform (R10), outside the database host, and why
  PostgreSQL itself logs DDL (`log_statement=ddl` in the pilot).

### Backup role (Sprint 06.2, R8)

* The backup job uses its own login, `cyberaudit_backup`: member of
  `pg_read_all_data`, no write privilege, `CONNECTION LIMIT 2`.
* It is created by the pilot's PostgreSQL initialisation
  (`infra/pilot/postgres-init/10-backup-role.sh`).
* It never uses the owner, the migrator or the administrator credential.
* `db-roles-bootstrap` revokes CONNECT from PUBLIC. With `CA_DB_BACKUP_ROLE` set, it
  grants CONNECT to the backup login, and nothing else. It first checks that the login
  exists, is not one of the four platform roles, has no superuser, CREATEROLE,
  CREATEDB, BYPASSRLS or REPLICATION attribute, and is a member of no role other than
  `pg_read_all_data`. Otherwise it refuses
  (`tests/test_db_roles.py::test_bootstrap_grants_connect_only_to_a_plain_backup_role`).
* Backup and restore procedure and drill results: `docs/OPERATIONS.md` §14.

## Sprint 06.3 — no schema change; credentials from Vault

Alembic head stays `0010`. What changed is how the database is reached and administered
(pilot, `infra/pilot`; docs/OPERATIONS.md §15–16, §21):

| Login | Created by | Password | Used by |
|---|---|---|---|
| `cyberaudit_owner` (NOLOGIN) | `db-roles-bootstrap` | — | owns every object |
| `cyberaudit_migrator`, `cyberaudit_runtime`, `cyberaudit_worker` | `db-roles-bootstrap` | Vault **static roles** (rotation `vaultctl.py rotate-db`) | migrate, api, worker/beat |
| `cyberaudit_backup` (`pg_read_all_data`), `cyberaudit_monitor` (`pg_monitor`) | `postgres-init/10-roles.sh` (new cluster) | Vault static roles | backup job, PostgreSQL exporter |
| `vault_root` (superuser, only from Vault's address) | `postgres-init/10-roles.sh` | initial value from Vault, rotated at once: only Vault knows it | Vault database engine |
| `v-…-bootstrap-…` (superuser, 15 min) | Vault dynamic role | dynamic | the `db-roles` job only |
| `v-userpass-dba-…` (read all, monitor, cancel; 1 h) | Vault dynamic role, per administrator after password + TOTP | dynamic | individual DBAs |
| `v-…-breakglass-…` (superuser, 1 h) | Vault dynamic role, root token only (quorum) | dynamic | restore, incident; alerted |

`pg_hba.conf`: TLS only (`hostssl`, SCRAM), the application database only, from the data
network; `vault_root` only from Vault's address; `postgres` only by local peer.

**Restore on a new cluster** (DR): the new cluster's initialisation creates the empty
`cyberaudit` database, and network logins may only reach that database, so `restore.sh`
restores into it with `CA_RESTORE_INTO_EMPTY=1` — only when it holds no relation at all —
as the break-glass login with `CA_RESTORE_ROLE=cyberaudit_owner`. Roles are cluster
objects and not in the dump: they are recreated by `postgres-init` and `db-roles`, and
every static role gets a new password (`vaultctl.py dr-db --phase static`).

## Changes in revision `0011` (Sprint 06.4)

Alembic head: **`0011`**. New tables and nullable or defaulted columns only, so existing
data stays compatible. Upgrade checked on the pilot database (with the synthetic
representative volume). Both tables are in the DML class of `app/db/roles.py`: runtime
and worker can read and write them; the owner holds the DDL.

| Object | Purpose |
|---|---|
| `email_suppressions` (PK `address_sha256`) | recipients that hard-bounced or complained (R32). Only the SHA-256 of the address, the recipient domain, the enhanced status code, counts and times are stored. `reason` ∈ {`hard_bounce`, `complaint`}, `source` ∈ {`webhook`, `dsn`}. Lifted (`lifted_at`, `lifted_by_user_id`), never deleted |
| `agent_log_receipts` (PK `event_id`, `agent_id` FK, `seq`, `received_at`) | ids of Local Agent log events already accepted, so a batch re-sent after a lost connection is not recorded twice (R10). Purged after 30 days by `technical_maintenance` |
| `agents.log_last_seq` (bigint, null) | highest sequence number received from the agent. A jump is reported as a gap |
| `organizations.agent_log_centralization` (bool, default false) | the organisation's opt-in to Local Agent log centralization. Changed only by a client administrator, with a reason (audited) |

No new database login was added. `pg_hba.conf`: `vault_root` is now accepted from the
addresses of the **three** Vault raft nodes (R30: whichever is active connects). The DR drill (OPERATIONS §23.8) restored the database at
revision 0011, with 1.0 M synthetic rows, onto a new cluster.

## Sprint 06.5 — WAL archiving and the base backup login (no schema change)

Alembic head stays **`0011`**. The schema did not change. The pilot was redeployed from
the rebuilt images, and the migration job confirmed `0011`.

**Continuous archiving** (`infra/pilot/compose.yml`, service `postgres`):

| Setting | Value | Why |
|---|---|---|
| `wal_level` | `replica` | enough for archive recovery and base backups |
| `archive_mode` | `on` | every completed segment goes to `archive_command` |
| `archive_command` | `/etc/cyberaudit/archive_wal.sh %p %f` | atomic copy to `/wal-archive/pending` (volume `pgwal`). A name that exists with different content is refused (exit 1); identical content exits 0 |
| `archive_timeout` | `60` | a segment at least every minute, which bounds the RPO |
| `wal_recycle` | `off` | a forced switch writes a short, compressible segment instead of an old recycled one (about 16–68 KB compressed instead of 16 MiB) |

`wal-shipper` then encrypts and uploads each segment to the WORM archive
(OPERATIONS §24.2). Recovery always runs into a **new** volume, in an isolated
container. The primary is never restored in place.

**Logins:**

| Login | Attributes | Grants | `pg_hba.conf` |
|---|---|---|---|
| `cyberaudit_backup` | LOGIN, NOREPLICATION | `pg_read_all_data`, CONNECT on `cyberaudit` | `hostssl cyberaudit` from the data network |
| `cyberaudit_basebackup` (new) | LOGIN, **REPLICATION**, connection limit 2 | none, not even CONNECT | `hostssl replication` from the data network; every other replication connection rejected |

The REPLICATION attribute is kept off `cyberaudit_backup`, because `db-roles-bootstrap`
(R27) refuses a backup role with any attribute beyond LOGIN. The clean deploy found this
conflict when an earlier 06.5 change had put REPLICATION on it; the check was kept and
the attribute moved to its own login. Both passwords are Vault static roles (`backup`,
`basebackup`). A new cluster creates both roles in `postgres-init/10-roles.sh`.

## Changes in revision `0017` (Sprint 12)

(Revisions `0012`–`0016` are described in the sprint reports and
in `ARCHITECTURE.md`.)

| Object | Purpose |
|---|---|
| `retention_policies` | versions of a provider's policy; periods in months per class (JSONB). Partial unique indexes: one draft and one approved version per provider. Check: the approver is not the author |
| `legal_holds` | holds on an audit or a client, never deleted. Checks: scope and `audit_id` agree; whoever lifts it is not whoever asked |
| `disposal_lists` | one row per list. Partial unique index: one list in DRAFT or SUBMITTED per provider. Check: the decider is not the submitter |
| `disposal_items` | the files of a list with the facts at that time (label, size, SHA-256, dates) and the result |
| `retention_events` | history of the above; append-only |
| `technical_evidence.retain_until`, `.purged_at` | minimum date (empty for evidence stored before this revision) and deletion mark |

The trigger `retention_guard` refuses DELETE and TRUNCATE, allows only the listed status
steps, freezes decided rows, accepts items only on a draft and results only on an approved
list. Role classes (`app/db/roles.py`): `retention_events` is APPEND_ONLY, the other four
NO_DELETE.

**Downgrade to `0016`** drops these tables: policies, holds and disposal history are lost,
and content already deleted does not come back.

## Changes in revision `0018` (Sprint 13)


| Object | Purpose |
|---|---|
| `sso_connections` | versions of an organisation's connection. The client secret is Fernet ciphertext (`CA_ENCRYPTION_KEY`), erased when the version closes. Partial unique indexes: one draft and one active version per organisation. Checks: an active version was tested, and its approver is not its author |
| `sso_active_domains` | the domains of the connections in use; the primary key gives a domain to one connection |
| `sso_identities` | links between a person and a company account (`issuer`, `subject`) per organisation. Partial unique indexes on links not removed: one per person, one per company account |
| `sso_attempts` | sign-ins in progress: hashes of state, browser and nonce, the encrypted PKCE verifier. Removed one day after they expire |
| `sso_events` | history; append-only |
| `organizations.sso_required` | password sessions do not open the organisation, except for its administrators |
| `user_sessions.auth_method`, `.sso_organization_id` | how the session was opened and the only organisation it opens. Check: both or neither |
| `notifications.organization_id` | whom the notification is about, filled in for older rows from their link |

Dropped: `users.idp_issuer` and `users.idp_subject`. The upgrade stops if either holds a value.

The trigger `sso_guard` refuses DELETE and TRUNCATE on connections and links, allows only
the listed status steps and freezes a version once it leaves the draft.
`sso_domain_guard` accepts only domains of an active connection. Role classes:
`sso_events` is APPEND_ONLY, `sso_connections` and `sso_identities` NO_DELETE.

**Downgrade to `0017`** closes the open SSO sessions, then drops connections and links.
People sign in with their password; those without one use "Forgot your password?".

## Changes in revision `0019` (Sprint 14)


| Object | Purpose |
|---|---|
| `client_risks` | the client's list. `number` is unique per organisation (`CRK-nnn`); status OPEN, DECLARED_DONE, ACCEPTED or CLOSED; `merged_into_id` marks the same risk; `version` for optimistic locking |
| `client_risk_assessments` | what one audit concluded about an entry: level (inherent, residual, the one that counts), outcome, methodology version. One per audit risk; append-only |
| `client_risk_updates` | progress, proposed dates, declarations; at most one open date proposal per entry |
| `client_risk_shares` | entries shown to an audit. `seen` keeps what the team saw when the audit ended |
| `client_risk_events` | history; append-only |
| `audit_risks.origin_client_risk_id` | the entry this risk assesses again; unique per audit, null for all others |

The trigger `client_risk_guard` refuses DELETE and TRUNCATE, freezes the origin of an entry,
and accepts a status given by an audit only when the latest assessment says so. Role classes:
`client_risk_assessments` and `client_risk_events` are APPEND_ONLY; the other three NO_DELETE.

**Downgrade to `0018`** drops the lists with their history. The audits' registers stay
complete, and a client administrator can bring them in again after an upgrade, but progress,
declarations and "same risk" marks are lost.

## Changes in revision `0020` (Sprint 15)

No table or column changes. The function `sso_guard` is replaced: a new ciphertext in
`sso_connections.client_secret_encrypted` is accepted only when the statement runs as the
table owner, the transaction has set `cyberaudit.reencrypt = 'on'` and nothing else in the
row changes. All its other rules are the same. Record the integrity baseline again after the
migration (`python -m app.cli db-integrity-baseline`), as after any change to a trigger.

**Downgrade to `0019`** restores the earlier function. Values already encrypted with a new
key stay valid with that key.

## Changes in revision `0021` (Sprint 16)

| Object | Purpose |
|---|---|
| `client_fixes` | the client's list. `number` is unique per organisation (`REM-nnn`); `identity` recognises the same problem; status OPEN, IN_PROGRESS, DECLARED_FIXED, ACCEPTED or VERIFIED; owner, plan, due date; optional link to a `client_risks` row; `version` for optimistic locking |
| `client_fix_occurrences` | one audit found the problem: the finding or the match, severity, CVSS and KEV then. One per finding and per match; append-only |
| `client_fix_updates` | progress, proposed dates, declarations; at most one open date proposal per entry |
| `client_fix_verifications` | what an audit team checked: result, note, the evidence relied on; append-only |
| `client_fix_shares` | entries shown to an audit. `seen` keeps what the team saw when the audit ended |
| `client_fix_events` | history; append-only |

`technical_findings` and `vulnerability_matches` gain a unique constraint on
`(id, audit_id, organization_id)`, so that an occurrence can only point to a row of the same
audit and client. Files use `operation_files` with the owner kind `client_fix`.

The trigger `client_fix_guard` refuses DELETE and TRUNCATE, freezes the identity of an entry,
accepts VERIFIED only when the latest verification says FIXED, reopens a verified entry only
after a NOT_FIXED verification or a newer occurrence, and accepts ACCEPTED only with an
active approved acceptance. Role classes: occurrences, verifications and events are
APPEND_ONLY; the other three NO_DELETE. Record the integrity baseline again after the
migration.

**Downgrade to `0020`** drops the list with its history, and the database rows of its files
(the stored objects stay until removed by hand). The audits stay complete, and a client
administrator can bring them in again after an upgrade, but plans, progress, declarations and
verifications of findings are lost. Retests and remediations of vulnerabilities stay.

## Changes in revision `0022` (Sprint 17)

Alembic head: **`0022`**.

| Object | Purpose |
|---|---|
| `audit_control_lists` | the list an audit uses for a framework, written by its first assessment; one per audit and framework; append-only |
| `control_list_offers` | a client's list offered to one audit; at most one active offer per list and audit; withdrawn once, never deleted |
| `compliance_assessment_sources` | what a conclusion rests on: technical evidence, a document version, an answer or a written observation, with its label and SHA-256 then; append-only |
| `client_fixes`, `client_fix_occurrences`, `client_fix_verifications` | the kind `compliance`: framework, control, conclusion, and the assessment that verified it |

Triggers:

- `compliance_needs_source` (deferred, on INSERT): at commit, a new "compliant" or
  "partially compliant" conclusion has a source, and a new "partially compliant" or "not
  compliant" one a recommendation. Assessments recorded earlier are not touched;
- `audit_control_list_guard`: a fixed list is the audit firm's or was offered to this audit;
- `control_list_offer_guard`: an offer only changes from offered to withdrawn, once, and is
  never deleted (that an audit has not used the list yet is checked by the service);
- `compliance_assessments_insert_guard` (of `0009`) is replaced: it knew only the client's
  lists. It now accepts the platform's list or the one fixed for that audit and framework.

`compliance_assessments` and `compliance_catalogs` gain unique constraints used by composite
foreign keys. Record the integrity baseline again after the migration.

**Downgrade to `0021`** drops the three tables, with the recorded sources and offers, and
removes the followed non-compliances with what the client wrote on them. Assessments and
reports stay; a published report keeps its sources in its snapshot.

## Changes in revision `0023` (Sprint 18)

Alembic head: **`0023`**.

| Object | Purpose |
|---|---|
| `data_exports` | a client's request for a copy of its data: who, when, state, progress, lease, figures, dates; at most one waiting or running per organisation (unique index); never deleted |
| `data_export_parts` | one row per ZIP file: attempt, number, place in the store, SHA-256, size, when it was erased; written before its content is stored |
| `data_export_events` | every step and every download; append-only |
| `relationship_endings` | the planned end of a client's access; at most one open plan per client; closed as done or cancelled, never deleted |

Triggers: `data_export_guard` (allowed transitions, fixed fields, an ended export stays ended),
`data_export_part_guard` (parts only while the export runs; only the date of erasure is
written later, once), `relationship_ending_guard`, `vuln_append_only_guard` on the events, and
no `TRUNCATE` on any of them.

No existing row is changed. Record the integrity baseline again after the migration.

**Downgrade to `0022`** is refused while an archive is still in the store, because nothing
would remember to delete it. Run `python -m app.cli exports-erase` first. The history of the
exports, the planned dates and the notifications of the new kinds are lost.

## Changes in revision `0024` (Sprint 19)

Alembic head: **`0024`**.

| Object | Purpose |
|---|---|
| `users.removed_at` | when the person was removed; a removed account is inactive and has no password (constraint) |
| `person_removals` | a request for removal: code, state, reason, who asked and for which organisation, who prepared and approved (two people, constraint), day, result in numbers; at most one open per person; never deleted; no name or address |
| `person_removal_events` | every step; append-only |
| `membership_departures` | who left which organisation, and what was handed over to whom, in numbers; append-only |

Triggers: `person_removal_guard` (allowed transitions, what was asked is fixed, not carried out
before its day), `removed_person_guard` (a removed account is never changed; no membership,
session, link, recovery code or company account is added to it), `sso_guard` with one more
exception (the address and identifier of a removed person's company account can be emptied),
`vuln_append_only_guard` on the two histories. The trigger of `audit_events` is unchanged.

No existing row is changed. Record the integrity baseline again after the migration.

**Downgrade to `0023`** gives the schema of `0023` exactly. The requests, their history, the
departures and the notifications of the new kinds are lost. **A removal that was carried out is not
undone:** the name and the address that were replaced exist nowhere any more in the database.

## Changes in revision `0025` (Sprint 20)

Alembic head: **`0025`**.

| Object | Purpose |
|---|---|
| `audit_event_organizations` | the organisations an event is about, other than the one it was recorded for; append-only (triggers), no foreign key, like `audit_events` |
| `security_log_state` | one row, written by the migration: the last event of before and the day. The application only reads it |
| `audit_events.by_platform_admin` | whether whoever acted was a platform administrator at that moment; empty for earlier events |
| `ix_audit_events_org_id`, `ix_audit_events_actor_time` | pages of an organisation's log; one person's recent events |

No existing event is changed, and the triggers of `audit_events` are the same. The runtime role
may insert into and read `audit_event_organizations`, and only read `security_log_state`. Record
the integrity baseline again after the migration.

**Downgrade to `0024`** drops all of these. The events stay as they were; the notifications of the
new kinds are lost.

## Changes in revision `0026` (Sprint 21)

Alembic head at that sprint: `0026`.

| Object | Purpose |
|---|---|
| `email_changes` | a request to change the address of an account: old and new address, SHA-256 of the two links, until when, how it ended (`done`, `stopped`, `withdrawn`, `replaced`, `taken`, `expired`). At most one open for each account (partial unique index). Deleted with the account's data or after `CA_TECHNICAL_DATA_DAYS` |
| `platform_admin_grants` | who has, had or is proposed for the right of platform administrator: proposed by, decided by, accepted, ended, reasons, and from where (`application`, `command_line`, `earlier`). Never deleted. Name and address only while there is no account |

Constraints of `platform_admin_grants`: whoever decides is not whoever proposed (`two_people`);
from the application nothing is accepted without both (`accepted_after_two`); one open grant for
each account and for each address.

The migration writes a row `earlier` for every platform administrator there is. It changes no event
and no account. The runtime role may not delete from `platform_admin_grants`; for `email_changes`
it has the same rights as for `user_tokens`. Record the integrity baseline again after it.

**Downgrade to `0025`** drops both tables and the notifications of the new kinds. Addresses that
were changed and rights that were given stay as they are then.

## Changes in revisions `0027` and `0028` (Sprint 22)

Alembic head at that sprint: `0028`.

| Object | Purpose |
|---|---|
| `user_sessions.mfa_method` | what the sign-in was completed with; null for sessions from before |
| `user_sessions.wrong_answers` | wrong passwords and codes given inside the session since the last right one; it ends at five |
| `users.codes_off_at` | since when codes of the authenticator app are refused; null: accepted |
| `user_keys` | public key, identifier, counter, name, whether it signs in alone, whether its maker copies it, when it was last used. Unique by identifier. Deleted with the person |
| `user_key_challenges` | what a key was asked to sign: only its SHA-256, for what, for whom and in which session, for 5 minutes. Deleted when it is answered |

The migrations change no existing row and no event. The runtime role may read and write both
tables; no other role changed. Record the integrity baseline again after them.

**Downgrade to `0026`** drops the tables and the columns. Codes of the app are then accepted again from
everybody: nobody is locked out, because the authenticator stays set up while codes are off.

## Changes in revision `0029` (Sprint 23)

Alembic head: **`0029`**.

| Object | Purpose |
|---|---|
| `stored_file_checks` | for each stored file: when it was last read, with the key of which name, what was found (`ok`, `missing`, `damaged`, `no_key`, `refused`) and since when there is a problem. By the place of the file; which record it belongs to is in `source` and `row_id`. Rows of files that are gone are deleted by the next check |
| `storage_keys` | the names of the keys files were stored with, and since when no file needs one. `sample` is a fixed text encrypted with that key: it tells another key under the same name, and is no fingerprint of the key |

No existing row is changed. The runtime and worker roles may read and write both tables, and may not
delete from `storage_keys`; no other role changed. Record the integrity baseline again after it.

The list of what counts as a stored file is `SOURCES` in `app/services/stored_files/sources.py`. A new
column with a storage key that is not in it fails `tests/test_stored_files.py`.

**Downgrade to `0028`** drops both tables and the notifications of the new kind. The files stay.
