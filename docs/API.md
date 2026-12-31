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
| POST | `/auth/mfa/enroll/confirm` | partial | `{code}` → `{recovery_codes[10]}`; enables MFA, rotates session, emails notification. Sprint 06.3: also confirms a **replacement** authenticator (session that passed MFA only): old secret and recovery codes replaced, other sessions revoked, audit `auth.mfa_replaced`, e-mail `mfa_replaced` |
| POST | `/auth/mfa/replace` | full (S class) | Sprint 06.3. `{current_password}` → `{secret, otpauth_uri}` for a new authenticator (lost or changed device; after a recovery-code login). The current one stays valid until confirmed. Wrong password → 400 `auth.current_password_invalid`; MFA not enabled → 400 |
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
| GET | `/organizations/{org_id}/audit-events` | `audit_log:read` | The organisation's security log, newest first; see "Security log (Sprint 20)" |
| GET | `/organizations/{org_id}/dashboard` | `org:read` | Stored figures only: member count, privileged members without MFA, security events and failed logins in the last 24 h |

## Audit event actions (current)

`auth.login`, `auth.logout`, `auth.account_locked`, `auth.mfa_verify`, `auth.mfa_enroll_start`,
`auth.mfa_enroll_confirm`, `auth.mfa_enabled`, `auth.mfa_replace_start`, `auth.mfa_replaced`, `admin.user_mfa_reset` (06.3), `auth.password_change`, `authz.denied`,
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

## Sprint 03 — security hardening, administration, teams, notifications, proof of control

Rate-limit class per endpoint in brackets: **W** write, **U** upload, **D** download,
**A** admin, **S** sensitive, **R** recovery (see `docs/OPERATIONS.md`). Exceeding a
budget → `429 rate_limit.exceeded` with `Retry-After`.

### Account recovery and invitations (unauthenticated)

| Method | Path | Description |
|---|---|---|
| POST | `/auth/password/forgot` [R] | `{email}` → always `202` (no account enumeration); emails a single-use link `…/reset-password#token=…` |
| POST | `/auth/password/reset` [R] | `{token, password}`; token single use, TTL `CA_PASSWORD_RESET_TOKEN_MINUTES`; revokes all sessions |
| POST | `/auth/invitations/accept` [R] | `{token, password}`; activates an invited account |

`/auth/mfa/enroll/*` and `/auth/password/change` are now in the **S** class.

### Members (organisation administration)

| Method | Path | Permission | Description |
|---|---|---|---|
| PATCH | `/organizations/{org}/members/{user}` [A] | `members:manage` | `{role?, is_active?}`. Never on yourself; only `org_admin` may change another `org_admin`; last active admin protected; role must be valid for the org kind and not above the caller's |
| POST | `/organizations/{org}/invitations` [A] | `members:manage` | `{email, full_name, role}` → creates the inactive account/membership and emails an invitation |

`GET /organizations/{org}/members` now returns `membership_active` and `invitation_pending`.

### Platform administration (`/admin`, platform administrators only) [A]

| Method | Path | Description |
|---|---|---|
| GET | `/admin/organizations?q&kind` | Organisations with member and active-link counts |
| PATCH | `/admin/organizations/{org}` | `{name?, country_code?, is_active?}` |
| GET / POST | `/admin/links` | List links (incl. revoked) / create `{provider_organization_id, client_organization_id}` (reactivates a revoked link) |
| POST | `/admin/links/{id}/revoke` | `{reason}`; revokes active authorizations between the two organisations |
| GET | `/admin/users?q&limit` | Users with memberships |
| POST | `/admin/users/{id}/deactivate` · `/reactivate` | Not yourself; not the last platform admin; deactivation revokes sessions |
| POST | `/admin/users/{id}/mfa-reset` | Sprint 06.3, last resort (authenticator and recovery codes lost, identity checked out of band). `{reason}` (10–2000 chars) → removes the authenticator and all recovery codes, revokes every session, audit `admin.user_mfa_reset` (reason kept), alert, e-mail `mfa_reset`. Not yourself (403 `admin.self_change`); no MFA set up → 409 `admin.mfa_not_enabled`. A user the policy requires MFA from must enrol again before anything else |
| GET | `/admin/audit-events` | Administrative events, removals of people included; see "Security log (Sprint 20)" |

### Audit team

Prefix `/audits/{id}/team` [W].

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `` | `audit:read` | Members with team role and effective permissions |
| POST | `` | `team:manage` | `{user_id, role}` (role ≠ `lead_auditor`); user must be an active member of the provider; not yourself |
| PATCH | `/{member_id}` | `team:manage` | `{role}`; not your own membership; the lead row is changed only via `PATCH /audits/{id}` `lead_auditor_id` |
| DELETE | `/{member_id}` | `team:manage` | Not yourself, not the lead |

`AuditPermissions` (in `GET /audits/{id}`) gains `manage_team` and `review`.
`POST /audits/{id}/status` to `COMPLETED` requires `audit:review` (team reviewer ≠ lead).

### Documents and antivirus

| Method | Path | Description |
|---|---|---|
| POST | `/audits/{id}/authorizations/{aid}/documents` [U] | Stored in quarantine; response includes `scan_status` (`pending`, `clean`, `infected`, `error`), `scan_signature`, `scan_engine`, `scanned_at` |
| POST | `/audits/{id}/authorizations/{aid}/documents/{did}/scan` [S] | Rescan a `pending`/`error` document (`authorization:manage` or `authorization:approve`) |
| GET | `/audits/{id}/authorizations/{aid}/documents/{did}/download` [D] | `410` if infected, `409 document.scan_pending` if not clean, `409 document.unavailable` on integrity failure |
| POST | `/audits/{id}/authorizations/{aid}/submit` [W] | Draft → submitted for client approval (needs a clean document and assets); notifies client approvers. Response includes `submitted_at` / `submitted_by` |

Approval of an authorization requires at least one **clean** document.

### Notifications [W]

| Method | Path | Description |
|---|---|---|
| GET | `/notifications?limit≤100&before` | `{items, unread}`; only the caller's notifications, only for audits they can still see |
| GET | `/notifications/unread-count` | `{unread}` |
| POST | `/notifications/{id}/read` | `204` |
| POST | `/notifications/read-all` | `{unread: 0}` |
| GET / PUT | `/notifications/preferences` | `[{kind, in_app, email}]` for the 10 kinds: `audit_assigned`, `scope_submitted`, `scope_approved`, `scope_rejected`, `authorization_submitted`, `authorization_approved`, `authorization_revoked`, `authorization_expiring`, `document_infected`, `audit_status_changed` |

### Proof of asset control

Prefix `/organizations/{client_org}/ownership` [W] (client organisations; readable by the
client's members and linked providers; changes are client-side only).

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/domains` | read | Challenges with effective status and check history (outcome, resolver, records seen) |
| POST | `/domains` | `ownership:manage` | `{domain}` → `record_name` `_cyberaudit-challenge.<domain>`, `record_value` `cyberaudit-verification=<random>`, `expires_at` |
| POST | `/domains/{id}/check` [S] | `ownership:manage` | DNS TXT lookup of that exact name; verified only on exact token match before expiry |
| POST | `/domains/{id}/revoke` | `ownership:manage` | |
| GET | `/documents` | `ownership:manage` | Clean authorization documents of this client usable as evidence |
| GET / POST | `/ip-ranges` | read / `ownership:manage` | Attestation `{cidr, document_id, authorized_person_name, authorized_person_title?, statement≥20}` |
| POST | `/ip-ranges/{id}/confirm` · `/reject` | `ownership:confirm` | By a different person than the submitter; reject needs `{note}` |
| POST | `/ip-ranges/{id}/revoke` | `ownership:manage` | |

The active-testing gate adds check `asset_control_verified`: every IP of the asset must be
inside a confirmed range and every hostname under a verified domain of the client.

New audit-log actions include `document.scan`, `document.integrity_failure`,
`document.purge`, `authorization.submit`, `team.add`, `team.change_role`, `team.remove`,
`membership.create`, `membership.update`, `membership.deactivate`,
`membership.reactivate`, `invitation.create`, `auth.invitation_accept`,
`auth.password_reset_request`, `auth.password_reset`, `admin.user_deactivate`,
`admin.user_reactivate`, `organization.update`, `organization.activate`, `organization.deactivate`,
`organization.client_link_reactivate`,
`organization.client_unlink`, `ownership.domain_challenge`, `ownership.domain_check`,
`ownership.domain_revoke`, `ownership.ip_attestation_submit`,
`ownership.ip_attestation_confirm`, `ownership.ip_attestation_reject`,
`ownership.ip_attestation_revoke`, `rate_limit.exceeded`.

## Sprint 04 — technical audit engine

See `docs/TECHNICAL_ENGINE.md` for the model. [W] = write rate limit, [S] = sensitive.

### User-facing endpoints

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/technical/profiles` | authenticated | Fixed profiles (operations, impact, locations, limits, consent, enabled) |
| GET | `/technical/tasks?limit=` | member | Recent tasks of the user's organisations (dashboard / history) |
| GET | `/audits/{a}/technical/eligibility?profile_key&location&asset_id\|target_network&agent_id` | audit access | Dry run of the gate (`allowed`, every check) — nothing queued |
| POST | `/audits/{a}/technical/tasks` [S] | `technical:execute` (team) | `{profile_key, location, asset_id\|target_network, agent_id?, confirm: true}` → gate, then `QUEUED` |
| GET | `/audits/{a}/technical/tasks` · `/tasks/{t}` | audit access | Tasks; details include events |
| POST | `/audits/{a}/technical/tasks/{t}/stop` | `technical:stop` | `{reason}` |
| POST | `/audits/{a}/technical/stop` · GET `/stops` | `technical:stop` / access | Audit emergency stop |
| GET | `/audits/{a}/technical/evidence?task_id=` | provider side | Evidence metadata |
| GET | `/audits/{a}/technical/evidence/{e}/raw` | provider side | Raw canonical JSON (download logged, integrity checked) |
| POST | `/audits/{a}/technical/evidence/{e}/verify` | provider side | Recompute SHA-256 from storage |
| POST | `/audits/{a}/technical/evidence/{e}/review` | `finding:review` | `{validation: reviewed\|rejected, note?}` |
| GET | `/audits/{a}/technical/findings?status=` | audit access | Client side: confirmed / remediation / resolved / reopened only |
| POST | `/audits/{a}/technical/findings/{f}/review` | `finding:review` | `{status, note (required for CONFIRMED/REJECTED), cve? (CVE-YYYY-NNNN…), severity?}` |
| GET / POST | `/audits/{a}/technical/consents` | access / `technical:consent` | Client consent for profiles requiring it; `/consents/{c}/revoke` |
| GET | `/organizations/{org}/agents` · `/agents/{id}` · `/agents/{id}/tasks` | inventory access | Local agents |
| POST | `/organizations/{org}/agents/{id}/revoke` | `agent:manage` (client admin) | `{reason}` — immediate; stops running tasks |
| POST | `/organizations/{org}/agents/{id}/stop` | `technical:stop` (client admin) | Agent emergency stop |
| GET / POST | `/organizations/{org}/agent-tokens` | `agent:manage` | Registration tokens (value returned once); `/agent-tokens/{t}/revoke` |
| POST | `/organizations/{org}/technical/stop` · GET `/stops` | `technical:stop` (member) | Organisation stop |
| POST | `/technical/stops/{s}/lift` | stop owner side / platform admin | `{reason}` — allows new tasks; never restarts stopped ones |
| GET | `/admin/technical/cloud-executors` · `/tokens` | platform admin | Cloud scanners |
| POST | `/admin/technical/cloud-executors/tokens` · `/{id}/revoke` | platform admin | |
| POST | `/admin/technical/stop` · GET `/stops` | platform admin | Platform stop `{scope:"platform", reason}` |

`GET /audits/{a}` permissions now include `technical_execute`, `technical_stop`,
`technical_consent`, `review_findings` (UI hints; endpoints re-check).

### Executor endpoints (`/agent`, only through the mTLS gateway)

Every call needs `X-Agent-Gateway-Secret` (added by the gateway) and, except enrolment,
the forwarded client certificate plus `X-Agent-Timestamp`, `X-Agent-Nonce` and
`X-Agent-Signature` (ECDSA P-256 / SHA-256, padded URL-safe base64, over
`METHOD\npath?query\ntimestamp\nnonce\nsha256(body)`). Rate limit `Limit.AGENT`;
enrolment `Limit.ENROLL`.

| Method | Path | Description |
|---|---|---|
| POST | `/agent/enroll` | `{token, csr_pem, hostname?, os_info?, version?}` → certificate, CA, task-signing keys, allowed profiles; token burned |
| POST | `/agent/heartbeat` | status, server time, keys, allowed profiles, `stop_all` |
| POST | `/agent/tasks/claim` | `{task: signed envelope \| null}` (gate re-run, then signed for this executor) |
| POST | `/agent/tasks/{t}/start` | `{execution_id}` → `{go, status, reasons}` (gate re-run) |
| POST | `/agent/tasks/{t}/progress` | `{execution_id, progress}` → `{go,…}` (gate re-run; denial = stop) |
| POST | `/agent/tasks/{t}/results` | `{execution_id, results[]}` (≤300; each with `raw` and `raw_sha256`) |
| POST | `/agent/certificate/renew` | `{csr_pem}` → new certificate (old serial refused) |
| POST | `/agent/updates/latest` | Latest version info (no code is pushed) |

New audit-log actions: `technical.gate`, `technical.task_create`, `technical.task_result`,
`technical.emergency_stop`, `technical.emergency_stop_lift`, `technical.consent_grant`,
`technical.consent_revoke`, `technical.evidence_download`, `technical.evidence_verify`,
`technical.evidence_review`, `technical.finding_review`, `agent.enroll`, `agent.auth`,
`agent.revoke`, `agent.certificate_renew`, `agent.registration_token_create`,
`agent.registration_token_revoke`.

## Sprint 04.2 — operational hardening

* `POST /agent/tasks/{t}/results` accepts an optional `termination` object:
  `{cancel_requested: bool, reason: "stopped"|"deadline"|"platform_unreachable"|"stop_all"|null,
  worker_stopped: bool, stop_latency_ms: 0..86400000|null, aborted_io: [≤5 of
  "stopped"|"deadline"|"platform_unreachable"|"stop_all"|"operation_timeout"]}`. A
  cancellation reported by the executor counts as an interruption (results are stored
  `incomplete`; a running task becomes `PARTIAL` or `FAILED` with
  `executor_<reason>`). It is kept in `result_summary.termination`.
* Task responses (`TaskOut`) carry `halt_state`: `not_applicable`, `nothing_started`,
  `awaiting_executor`, `executor_confirmed`, `operation_abandoned`, `unconfirmed`
  (meanings in `docs/TECHNICAL_ENGINE.md` §11).
* The `claimed` task event carries `signing_key_id`, `payload_sha256` and `not_after`.
  New task events: `halt_confirmed`, `halt_unconfirmed`.
* New audit actions: `technical.task_claim`, `technical.task_start`,
  `technical.task_halt`, `agent.offline`, `agent.online`. `technical.task_result` details
  now include `execution_id`, `interrupted`, `evidence_ids`, `error_codes`.
* New error `server.unavailable` (503, `Retry-After: 5`): database unreachable, or the
  rate limiter's Redis unreachable (fail closed).
* CLI: `python -m app.cli technical-keys-check` validates the configured key material
  and prints public fingerprints only. `CA_KEY_PROVIDER` accepts only `local`
  (`kms`/`hsm` are refused: not implemented). `CA_GREENBONE_ENABLED=true` is refused.

## Sprint 05 — vulnerability intelligence & risk assessment

Full endpoint table, permissions and behaviour: `docs/VULNERABILITY_INTELLIGENCE.md` §8.
Summary:

* CVE catalogue (read-only, any authenticated user): `GET /vulnerabilities`,
  `GET /vulnerabilities/sync/status`, `GET /vulnerabilities/{cve_id}`. Missing CVSS / EPSS
  values are `null` (never `0`); every CVE carries its source provenance.
* Feed and risk-model administration (platform administrators only, rate limited):
  `/admin/vulnerability-feeds/runs`, `POST /admin/vulnerability-feeds/sync`,
  `/admin/risk-models`, `POST /admin/risk-models/{version}/activate`. Failed runs expose
  only an error code; details stay in the database.
* Asset business context and software inventory under
  `/organizations/{org}/assets/{asset}/…` (`business-context`, `criticality-history`,
  `software`, `software/{id}/verification`, `software/{id}/retire`).
* Audit workflow under `/audits/{audit}/vulnerabilities/…`: `correlate`, list, `queue`,
  `dashboard`, `{match}`, `decision`, `acknowledge`, `findings`, `risk-preview`,
  `assessments`, `remediation`, `remediation/progress`, `retests`, `close`, `comments`,
  `documents`, `exceptions`, `exceptions/{id}/decision`, `exceptions/{id}/revoke`.
* Organisation dashboard: `GET /organizations/{org}/vulnerability-dashboard` (one
  organisation only, with completeness indicators).
* No request body accepts a tenant identifier; unknown fields are rejected (422).
  Unrelated users receive 404.
* New permissions: `vuln:remediate` (client remediation progress),
  `vuln:exception_approve` (client exception approval; never the requester).
* New notification kinds: `vuln_remediation_required`, `vuln_ready_for_retest`,
  `vuln_exception_requested`, `vuln_exception_expired`, `vuln_exception_review_due`.
* CLI: `python -m app.cli vuln-import --source {nvd,kev} --file PATH` imports an official
  NVD API 2.0 response or KEV catalogue file with provenance (`file_import` run).

## Sprint 05.1 — inventory, EPSS import, CVSS context, risk validation

| Method & path | Who | Notes |
|---|---|---|
| `GET /organizations/{org_id}/assets/{asset_id}/inventory-collections` | inventory readers of the organisation (client) and its providers | newest first, max 200; provenance included |
| `GET /audits/{audit_id}/technical/inventory-collections?asset_id=` | audit members (both sides) | organisation derived server-side from the audit |
| `PATCH/DELETE …/software/{id}` on an `agent_collected` row | client: **403** `vuln.collected_software_readonly`; provider: version/observed date **409**, CPE change recorded as mapping override | provenance never editable |
| `POST /admin/vulnerability-feeds/epss/import` | **platform administrator** | multipart `file` (`.csv`/`.csv.gz`, ≤ 32 MiB); 201 with the run; 422 `vuln.epss_import_refused` (`reason`); 409 when an EPSS sync is running; audit event success/failure |
| `GET /admin/vulnerability-feeds/runs?source=first_epss` | platform administrator | runs now include `params` (file, SHA-256, bytes, model version, score date, rows), `cursor` (unknown CVEs, history conflicts, older than current) and `triggered_by_user_id` |
| `GET /audits/{audit_id}/vulnerabilities/{match_id}/cvss-context` | provider; client only for confirmed matches | assessments, newest first |
| `POST /audits/{audit_id}/vulnerabilities/{match_id}/cvss-context` | provider with `FINDING_REVIEW` | body `{metrics: {E, RL, RC, CR, IR, AR, MAV…}, justification}`; CVSS **v3.1 only** (422 `vuln.invalid_cvss_vector` with `reason`: `cvss_version_not_supported`, `invalid_base_vector`, `unknown_metric`, `invalid_metric_value`, `no_supplemental_metrics`); 422 `vuln.cvss_context_unavailable` without a published vector; output labelled `calculated_internally_not_nvd`, `official: false` |
| `POST /audits/{audit_id}/vulnerabilities/exceptions/{exception_id}/control-verification` | provider with `FINDING_REVIEW`, not the requester | body `{note}` (10–2000); only a documented `compensating_control` in PENDING/ACTIVE (422 `vuln.control_not_documented`); flags the match for review |
| `GET /vulnerabilities/risk-model/validation` | any authenticated user | methodological validation: 13 scenarios × stored models, `calibrated: false`, `all_match`, limits |

Agent API: result envelopes of `inventory.packages` carry `collection` (id, batch,
batches, status, sources, totals, `os_release`) and `packages`; the platform ignores any
provenance field in them.

## Sprint 05.2 — changes

- `GET /vulnerabilities/risk-model/validation`: each scenario's `title`, `justification`
  and `missing_information` are now localised objects `{"en": …, "ro": …}` (previously
  English strings). Inputs, expected values, results and `all_match` are unchanged. The
  numbers and codes are identical in both languages (tested).
- No new endpoint. EPSS score history rows can no longer be modified or deleted by any
  SQL path (database triggers, revision `0007`): an import that would rewrite history is
  still reported as a history conflict, as in Sprint 05.1.
- Collected packages ingested from now on record `distro-cpe-map/2` in
  `evidence.mapping.version`; rows ingested earlier keep the `/1` they recorded.


## Sprint 06 — audit reporting and compliance assessments

All paths are under `/api/v1`. Every audit-scoped endpoint resolves the audit with
`load_audit_access`: an unrelated user gets **404**, and so does a report or version id
that belongs to another audit. Permissions are checked on every request. A refusal
answers 403 and records `authz.denied`. Mutations need the CSRF header, as everywhere.

The **client** side sees only `PUBLISHED` versions. For them it gets metadata, render,
snapshot and verify, never events, decisions or draft text.

### Reports (`/audits/{audit_id}`)

| Method and path | Permission | Notes |
|---|---|---|
| `GET /reports` | audit read | provider: every report; client: only reports with a published version |
| `POST /reports` `{kind}` | `report:manage` | kind: `executive`, `technical`, `compliance`, `evidence_annex`. The response includes `available_sections` and `mandatory_sections` |
| `GET /reports/{rid}` | audit read | |
| `GET /reports/{rid}/versions` | audit read | client: published only |
| `POST /reports/{rid}/versions` `{language, sections?, reason?}` | `report:manage` | builds and stores a snapshot. 409 `report.audit_not_ready`, `report.signature_in_progress`, `report.correction_reason_required` (after a signed or published version), `report.concurrent_generation`; 422 `report.unknown_section`. The previous version becomes SUPERSEDED or INVALIDATED |
| `GET /reports/{rid}/versions/{vid}` | audit read | detail: metadata, texts, events, decisions and signatures (provider) |
| `PATCH /reports/{rid}/versions/{vid}` `{executive_summary?, auditor_conclusion?, recommendations?, limitations_note?}` | `report:manage` | DRAFT only (409 `report.not_editable`). Each text is at most 20 000 characters. The editor is recorded |
| `GET /reports/{rid}/versions/{vid}/items` | provider | findings, matches and evidence in the snapshot, with category and current decision |
| `POST /reports/{rid}/versions/{vid}/decisions` `{item_type, item_id, decision, justification}` | `report:manage` | DRAFT or AUDITOR_REVIEW. 409 `report.confirm_requires_source_confirmation` when CONFIRM is used on an unconfirmed item; 404 `report.item_not_in_snapshot` |
| `POST /reports/{rid}/versions/{vid}/transition` `{action, note?}` | see below | `submit` (DRAFT → AUDITOR_REVIEW), `complete_review` (→ REVIEWER_APPROVAL; 409 `report.undecided_items`), `return` (→ DRAFT; note of 10 or more characters required), `approve` (`audit:review` plus four-eyes; the audit must be in REVIEW or COMPLETED; renders and stores the final HTML and PDF), `publish` (SIGNED → PUBLISHED). Every action except `approve` needs `report:manage` |
| `POST /reports/{rid}/versions/{vid}/signature` | `report:manage` | APPROVED or SIGNATURE_FAILED → SIGNATURE_PENDING → SIGNED or SIGNATURE_FAILED. 409 `report.signature_unavailable` when no provider is configured (the default) |
| `GET /reports/{rid}/versions/{vid}/verify` | audit read | `{snapshot_hash_ok, final, artifacts_stored_ok, reproducible, signature_ok}` |
| `GET /reports/{rid}/versions/{vid}/render?format=html\|pdf` | audit read | drafts are rendered on demand with a watermark; final versions serve the stored artifact after an integrity check (409 `report.artifact_unavailable`). Download rate limit. Headers: `Content-Disposition: attachment`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Content-SHA256`, and for HTML `Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'` |
| `GET /reports/{rid}/versions/{vid}/snapshot` | audit read | the canonical JSON snapshot, with the same headers and limit |

A four-eyes refusal answers 403 `report.four_eyes` with the role (author, editor,
auditor_review or item_decisions) and is written to the audit log as `report.approve`,
outcome `denied`.

### Compliance

| Method and path | Permission | Notes |
|---|---|---|
| `GET /compliance/catalog` | authenticated | catalogue `control-catalog/1`: frameworks, versions, sources, completeness, notes, controls |
| `GET /audits/{audit_id}/compliance/assessments` | provider | the full history, newest first |
| `POST /audits/{audit_id}/compliance/assessments` | `compliance:assess` | `{framework, control_id, applicable, status, justification, recommendation?, evidence_refs[], finding_refs[]}`. The framework must be in the approved scope and the control in the catalogue; NOT_APPLICABLE ⇔ `applicable=false`; references must belong to the audit. Never computed automatically |

### Dashboard

`GET /reports/dashboard` returns `{in_work, in_review, approved, signed, published,
signature: {available, provider, qualified, legal_effect}}`.

- It counts the latest version of each report the caller may see.
- Client members count only published reports.

### Audit permissions

`GET /audits/{id}` → `permissions` gains `manage_reports` and `assess_compliance`.

## Sprint 06.1 — production hardening of reporting

All paths are under `/api/v1`. The Sprint 06 rules apply: 404 for anything outside the
caller's audits or organisations, and the CSRF header on mutations.

### Changed

- **`POST /audits/{a}/reports/{r}/versions/{v}/transition`**
  - `{action: "approve", note?, idempotency_key?}` no longer renders inside the request.
  - It checks the four-eyes rules and creates an **approval render job**. The answer is
    the version, still in `REVIEWER_APPROVAL`, and its `render_jobs` lists the job.
  - The worker applies `→ APPROVED` after rendering and validating PDF/A.
  - Repeating the call with the same `idempotency_key` returns the same job and never
    dispatches it twice.
  - Errors:
    - 409 `report.approval_in_progress`;
    - 429 `report.render_busy`;
    - 422 `report.idempotency_key_reused` (the same key on another version);
    - 403 `report.four_eyes`, as before.
- **`GET …/versions/{v}`** adds:
  - `artifact_profile` (`pdfa-2b/1` or null);
  - `artifact_validation` (the stored veraPDF result: `status` PASSED, FAILED or
    NOT_EXECUTED, `validator_version`, `failed_rules`, `pdf_sha256`, `report_sha256`,
    `pdf_ua: NOT_CLAIMED`);
  - `render_jobs`;
  - per signature: `policy`, `provider_status`, `validation`, `validated_at`,
    `signed_document_sha256`.
- **`GET …/versions/{v}/verify`** adds `artifact_profile` and `pdfa_status`.
- **`GET …/versions/{v}/render`** serves final artifacts only.
  - For a non-final version: 404. Request a draft render job instead.
- **`POST …/versions/{v}/signature`** `{idempotency_key?}`:
  - asynchronous providers answer with the signature `PENDING` and `provider_status`;
  - 409 `report.signature_unavailable` when no provider is configured, which is the
    default and the only state outside tests (R24 INCOMPLETE).
- **`POST /audits/{a}/compliance/assessments`** stores `catalog_id`: the latest
  non-rejected catalogue revision visible to the organisation that contains the
  control. `catalog_id` is also returned in the assessment.

### Render jobs (provider members with audit read)

| Method and path | Notes |
|---|---|
| `POST …/versions/{v}/render-jobs` `{format: pdf\|html, idempotency_key?}` | 202 with the job. Draft render of a non-final version (watermarked). An active job for the same version and format is returned again. 429 `report.render_busy` above the per-organisation or global limit; 409 `report.draft_render_not_allowed` unless the version is DRAFT, AUDITOR_REVIEW or REVIEWER_APPROVAL |
| `GET …/versions/{v}/render-jobs/{job}` | the job: `status` QUEUED, RUNNING, COMPLETED, FAILED or CANCELLED; `attempts`, `max_attempts`, `error_code`, timestamps, result hashes |
| `POST …/versions/{v}/render-jobs/{job}/cancel` | requests cancellation (`report:manage`). Honoured before start, during the render and before the result is written. 409 `report.render_finished` |
| `GET …/versions/{v}/render-jobs/{job}/download` | the draft output of a COMPLETED draft job, until it expires: `DRAFT-…` file name, `Cache-Control: no-store`, `X-Content-SHA256`, download rate limit. 409 `report.render_not_available` otherwise |

### Signature provider callbacks (R24)

`POST /reports/signature-callbacks/{provider}` is unauthenticated by session. It is
authenticated instead by `X-CA-Timestamp` and `X-CA-Signature`: an HMAC-SHA256 over
`<timestamp>.<body>` with `CA_REPORT_QES_CALLBACK_SECRET`.

- Bounded clock skew and body size.
- Each provider `event_id` is accepted once; a replay answers 409
  `report.callback_replayed`.
- The answer is 204. The callback content is never trusted: the platform then reads
  the status and the signed document from the provider and validates the document
  itself.
- A rejected callback answers 401 `report.callback_rejected` (bad signature or skew)
  or 413 (body too large).
- No real provider is integrated, so outside tests every provider name is unknown.

### Compliance catalogues (R25)

| Method and path | Permission | Notes |
|---|---|---|
| `GET /compliance/catalogs?framework=` | authenticated | the global catalogues plus those of the caller's organisations, with provenance, licence, usage rights, `text_included`, completeness, source SHA-256, revision and current verification status |
| `GET /compliance/catalogs/{id}` | visible catalogue (404 otherwise) | adds the controls and the event history |
| `POST /organizations/{org}/compliance/catalogs` | ORG_ADMIN or CLIENT_ADMIN of `org` (404 otherwise) | imports a `LICENSED` or `CLIENT_PROVIDED` catalogue, visible to `org` only and always `UNVERIFIED`. `LICENSED` needs `licence_attestation` (at least 20 characters). The same framework and version with changed content becomes a new revision. 422 `compliance.*` on a rule violation |
| `POST /compliance/catalogs/{id}/review` `{status: VERIFIED\|REJECTED\|UNVERIFIED, note}` | platform admin (global catalogues), org admin (own) | appends a `reviewed` event. VERIFIED needs a recorded source hash; the note must be at least 10 characters |
| `GET /compliance/mappings?catalog_id=` | authenticated | visible mappings |
| `POST /compliance/mappings` `{organization_id?, from_catalog_id, from_control_id, to_catalog_id, to_control_id, relation, rationale}` | platform admin (global, `organization_id` null) or org admin | `requires_interpretation` is always true. The catalogues must be visible to the organisation, and the controls must exist |

`GET /compliance/catalog` (Sprint 06, `control-catalog/1`) is kept for compatibility.

## Sprint 06.2 — qualified signing flow, trusted lists, pilot

### Changed

- **`POST …/versions/{v}/signature`** now requires a body:
  `{document_sha256, idempotency_key?}`.
  - `document_sha256` is the SHA-256 of the approved PDF, as the requester saw and
    confirmed it.
  - Missing → 422 (validation).
  - A different hash → 422 `report.document_not_confirmed`.
  - The signing policy refuses the requester → 403 `report.signer_policy`
    (audited `denied`).
  - A real provider (or `require_signer_profile`) with no active signer profile for
    this provider → 409 `report.signer_profile_required`.
- **Signature objects** have new fields:
  - `stage`: `REQUESTED`, `PROVIDER_AUTHORIZATION`, `SIGNATURE_PROCESSING`,
    `SIGNED`, `FAILED` or `CANCELLED`;
  - `confirmed_document_sha256`, `signer_profile_id`, `signing_policy` (the policy
    applied, copied);
  - `independent_validation`: the EU DSS summary, with `indication`,
    `subindication`, `qualification`, `validator`, `library`, `policy`,
    `validation_time`, `trusted_list_sources` and `stored_reports` (name → storage
    key and SHA-256);
  - `independent_validated_at`, `cancelled_by_user_id`.
- New error codes on completion (`error_code`):
  - `signer_mismatch`: the certificate's identifier is not the signer profile's;
  - `independent_validation:<indication>`: DSS did not return `TOTAL_PASSED`
    (e.g. `independent_validation:INDETERMINATE`);
  - a signature that passes but is not `QESig` completes as SIGNED, not qualified, and
    cannot be published (409 on publish);
  - `cancelled_at_provider`;
  - `expired_pending`: no answer within `CA_REPORT_SIGNATURE_PENDING_TIMEOUT_HOURS`.
- **Signature callback**: a provider that cannot be asked about the change it
  announced (outage, credential refused) → 503 `report.signature_provider_unavailable`.
  The request stays pending, the error is recorded and audited
  (`report.signature_provider_error`), and the maintenance task polls again.

### New

| Endpoint | Permission | Notes |
|---|---|---|
| `POST /audits/{a}/reports/{r}/versions/{v}/signature/cancel` | `report:manage` | Pending → `CANCELLED`, version → `SIGNATURE_FAILED` (a new request is possible). The provider is asked to cancel. 409 `report.signature_not_pending`. Audit `report.signature_cancel` |
| `GET /organizations/{org}/signing/policy` | organisation read | `{signer_rule, require_signer_profile, source: default\|organization}` |
| `PUT /organizations/{org}/signing/policy` `{signer_rule, require_signer_profile}` | `org:manage`, provider organisations only | `signer_rule`: `ANY_REPORT_MANAGER`, `APPROVER` (the signer must be the version's approver) or `NOT_APPROVER` (the signer must not be the approver). Audit `signing.policy_update` |
| `GET /organizations/{org}/signing/profiles` | `org:manage` | Active and revoked signer profiles. The identifier is shown only as `identifier_hint` (…last 4 characters) |
| `POST /organizations/{org}/signing/profiles` `{user_id, provider, certificate_identifier}` | `org:manage` | Registers who may sign for this provider, with the certificate subject serialNumber (e.g. `PNORO-…`). It is stored as a SHA-256 only. 403 `signing.self_registration` (an administrator cannot register themself), 409 when an active profile exists. Audit `signing.profile_create` |
| `POST /organizations/{org}/signing/profiles/{id}/revoke` | `org:manage` | Once only (409 afterwards). Profiles are never deleted. Audit `signing.profile_revoke` |
| `GET /admin/trusted-lists` | platform administrator | Latest snapshots per territory: sequence, issue and next-update times, signer, SHA-256, status, reason, service count |

### CLI

All commands are `python -m app.cli <command>`.

| Command | Purpose |
|---|---|
| `trusted-lists-sync [--territories RO,…] [--lotl-file f --tl-file RO=f]` | Download (or import offline) and verify the LOTL and the lists. Exit 1 on a rejection |
| `trusted-lists-services --territory RO [--type RemoteQSigCDManagement/Q]` | Services of the current accepted list |
| `db-integrity-baseline` / `db-integrity-check` | R27 watchdog baseline (as the migrator) and comparison. The check exits 1 on drift |
| `audit-export [--after-id N --prev-hash H --out f]` / `audit-verify f` | R10 hash-chained audit export, and its verification |
| `backup-verify [--expected-revision 0010]` | R8: after a restore, every stored object against its recorded SHA-256 |

## Sprint 07 — audit operations

All endpoints require an authenticated session with MFA and the CSRF header on writes.
- **Errors:** 404 for audits or objects outside the caller's tenant; 403 for a missing
  permission; 409 for a version conflict, an overlap or a wrong state; 422 for
  validation errors.
- **Creates:** they accept an optional `Idempotency-Key` header (8–100 characters
  `[A-Za-z0-9_.:-]`). The same key from the same user returns the first result.

**Team**

| Method | Path | Permission | Notes |
|---|---|---|---|
| PATCH | `/audits/{id}/team/{member}` | team:manage | role, responsibilities, domains[], starts_on, ends_on |
| POST | `/audits/{id}/team/{member}/status` | team:manage | `{status: active\|suspended\|withdrawn, reason}`; no self-change |
| GET | `/audits/{id}/team/history` | audit read | append-only events |

**Calendar**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/audits/{id}/calendar?from&to&include_cancelled` | audit read | clients: `engagement` events only |
| POST | `/audits/{id}/calendar` | calendar:manage | `starts_at` / `ends_at` with offset, `timezone` (IANA); 409 `calendar.overlap` |
| PATCH | `/audits/{id}/calendar/{event}` | calendar:manage | `version` required; rescheduling re-checks overlaps |
| POST | `/audits/{id}/calendar/{event}/cancel` | calendar:manage | `{version, reason}` |
| GET | `/audits/{id}/calendar/{event}/history` | audit read | |
| GET | `/calendar?from&to&audit_id&client_id&user_id&include_cancelled` | session | general / per-auditor / per-client views; range ≤ 93 days |

**Tasks**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/audits/{id}/tasks?status&assignee_id&priority&q&overdue&page&page_size` | audit read | clients: `client_visible` tasks only |
| POST | `/audits/{id}/tasks` | task:manage | owner must be a working team member |
| PATCH | `/audits/{id}/tasks/{task}` | task:manage | `version` required |
| POST | `/audits/{id}/tasks/{task}/transition` | task:manage or task:work (own tasks) | `{version, status, note}`; note required for BLOCKED / CANCELLED |
| GET | `/audits/{id}/tasks/{task}/history` | audit read | |
| GET | `/tasks/mine` | session | the caller's tasks across audits |

**Client requests**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/audits/{id}/requests?status&q&page&page_size` | audit read | |
| POST | `/audits/{id}/requests` | request:manage | `{kind, title, due_date ≥ today, …}` |
| GET | `/audits/{id}/requests/{req}` | audit read | |
| POST | `/audits/{id}/requests/{req}/files` | request:respond | multipart `file`, `description`, `version` (new version of a file) |
| POST | `/audits/{id}/requests/{req}/respond` | request:respond | `{version, text}` |
| POST | `/audits/{id}/requests/{req}/review` | request:manage | → UNDER_REVIEW |
| POST | `/audits/{id}/requests/{req}/decide` | request:manage | `{version, accept, note}`; accepting a document or evidence needs a CLEAN file; rejecting needs a note |
| POST | `/audits/{id}/requests/{req}/reopen` | request:manage | EXPIRED → OPEN with a new `due_date` |
| GET | `/audits/{id}/requests/{req}/history` | audit read | |
| GET | `/audits/{id}/requests/{req}/files/{file}/download` | audit read | 409 while the scan is pending, 410 if infected; CSP sandbox, nosniff |

**Remediation lifecycle**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/audits/{id}/vulnerabilities/{match}/remediation/lifecycle` | audit read | status, measure, owner, due date, history |
| POST | `…/remediation/plan` | vuln:remediate (client) | → PLANNED |
| POST | `…/remediation/request-retest` | finding:review (auditor) | IMPLEMENTED → RETEST_REQUIRED |

**Conversations**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/audits/{id}/conversations` | audit read | internal ones are hidden from the client |
| POST | `/audits/{id}/conversations` | message:post | `{subject_type, subject_id, title, internal}`; 201 if created, 200 if it exists |
| GET | `/audits/{id}/conversations/{c}/messages?page&page_size` | audit read | |
| POST | `/audits/{id}/conversations/{c}/messages` | message:post | `{body, attachment_ids[], requires_ack}`; no edit or delete |
| POST | `/audits/{id}/conversations/{c}/attachments` | message:post | AV-scanned file, attachable once it is CLEAN |
| GET | `/audits/{id}/conversations/{c}/attachments/{f}/download` | audit read | |
| POST | `/audits/{id}/conversations/{c}/messages/{m}/receipts` | participant | `{kind: read\|acknowledged}`; 204; not for the platform admin |

**Notifications and dashboards**

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/notifications/email-delivery` | session | `{email_delivery: available\|unavailable}` |
| GET | `/dashboards/platform` | platform admin | otherwise 404 |
| GET | `/dashboards/lead` | lead / provider org admin | otherwise 404 |
| GET | `/dashboards/reviewer` | active reviewer | otherwise 404 |
| GET | `/dashboards/client` | client member | otherwise 404 |

`GET /audits/{id}` → `permissions` gains UI hints: `manage_tasks`, `work_tasks`,
`manage_calendar`, `manage_requests`, `respond_requests`, `post_messages`,
`remediate`.

## Sprint 07.1 — additions

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/calendar/filters` | session | `{auditors: UserRef[], clients: OrgRef[]}`: the choices for the per-auditor and per-client calendar views, scoped like `GET /calendar` (team-scoped auditors and clients get only themselves) |
| GET | `/audits/{id}/client-contacts` | provider side, request:manage or calendar:manage | active members of the audit's client organisation (request assignee, meeting attendee); 403 for the client side, 404 outside the tenant |
| GET | `/audits/{id}/conversations/subjects?subject_type=` | audit read | `[{id, label}]`: subjects of this audit a conversation can be opened on. The client gets only client-visible ones (no findings or tasks, confirmed vulnerabilities only, published reports only) |

**Change:** a client can open or see a conversation on a vulnerability or remediation
only when the match has been confirmed by an auditor.

## Sprint 08 — questionnaires

Full description: `docs/sprints/SPRINT_08.md`. Answers never set a compliance status,
a risk score or the verdict.

### Template library (provider organisation administrators and lead auditors)

| Method | Path | Notes |
|---|---|---|
| GET | `/questionnaire-templates?include_archived=` | templates of the provider organisations where the caller has `questionnaire:manage` (others: empty list) |
| POST | `/organizations/{org_id}/questionnaire-templates` | `{name, from_starter?, definition?}`; version 1 is a DRAFT. Not a member: 404; client organisation or no permission: 403 |
| GET | `/questionnaire-templates/{id}` | with version summaries; 404 outside the caller's organisations |
| GET / PUT | `/questionnaire-templates/{id}/versions/{vid}` | PUT `{revision, definition}` only on a DRAFT (409 `questionnaire.version_frozen` otherwise; stale revision 409) |
| POST | `.../versions/{vid}/publish` | `{revision}`; computes the SHA-256 of the canonical definition and the control links |
| POST | `.../versions/{vid}/retire` | PUBLISHED → RETIRED |
| POST | `/questionnaire-templates/{id}/versions` | new DRAFT copied from the latest version (409 `questionnaire.draft_exists`) |
| POST | `/questionnaire-templates/{id}/archive` | |
| GET | `/questionnaire-templates/{id}/history` | append-only |

The definition is a closed JSON grammar (`app/core/questionnaires.py`): `title`,
`description`, `sections[]` → `questions[]` with `key`, `type`, `text {ro,en}`,
`help`, `required`, `options`, `min`/`max`, `condition`, `controls[]`. Conditions:
`all` / `any` / `not` / `{q, op, value}`; only earlier questions; at most depth 4 and
25 nodes. Errors carry `where` (the section or question key).

### In an audit (`/audits/{audit_id}`)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/questionnaires` | audit read | the client sees only sent ones |
| GET | `/questionnaire-versions` | questionnaire:manage | published versions of the audit's provider |
| POST | `/questionnaires` | questionnaire:manage | `{template_version_id, due_date, assignee_user_id?, instructions?, send?}`, `Idempotency-Key` |
| GET / PATCH | `/questionnaires/{qid}` | read / manage | PATCH only in DRAFT |
| POST | `/questionnaires/{qid}/send` · `cancel` · `return` · `complete` | questionnaire:manage | `{version}` (`return` also `note`) |
| POST | `/questionnaires/{qid}/answers/{key}/review` | questionnaire:manage (+ request:manage with `open_request`) | `{version, decision, note?, open_request?, request_due_date?}` |
| PUT | `/questionnaires/{qid}/answers/{key}` | questionnaire:answer (client) | `{version, value}`; returns the cleared answers |
| POST | `/questionnaires/{qid}/answers/{key}/files` | questionnaire:answer | multipart; quarantined and scanned |
| GET | `/questionnaires/{qid}/files/{file_id}/download` | audit read | clean files only |
| POST | `/questionnaires/{qid}/submit` | questionnaire:answer | 422 `questionnaire.incomplete` naming the missing questions |
| GET | `/questionnaires/{qid}/history` | provider side | 404 for the client |
| GET | `/questionnaires/linked?framework=&control_id=` | provider side | submitted answers linked to a control |
| GET | `/questionnaires/control-counts` | provider side | |

New audit permission hints: `manage_questionnaires`, `answer_questionnaires`.


## Sprint 09 — organisational risk register

Full description: `docs/sprints/SPRINT_09.md`. Sources never set a level, a treatment
or a status; nothing is created, rated or closed automatically.

### Methodology library (provider organisation administrators and lead auditors)

| Method | Path | Notes |
|---|---|---|
| GET | `/risk-methodologies?include_archived=` | methodologies of the provider organisations where the caller has `risk:manage` (others: empty list) |
| POST | `/organizations/{org_id}/risk-methodologies` | `{name, from_starter?, definition?}`; version 1 is a DRAFT (the synthetic 5×5 starter by default). Not a member: 404; client organisation or no permission: 403 |
| GET | `/risk-methodologies/{id}` | with version summaries; 404 outside the caller's organisations |
| GET / PUT | `/risk-methodologies/{id}/versions/{vid}` | PUT `{revision, definition}` only on a DRAFT (409 `risk.version_frozen` otherwise; stale revision 409) |
| POST | `.../versions/{vid}/publish` | `{revision}`; computes the SHA-256 of the canonical definition |
| POST | `.../versions/{vid}/retire` | PUBLISHED → RETIRED; registers that use it keep working |
| POST | `/risk-methodologies/{id}/versions` | new DRAFT copied from the latest (409 `risk.draft_exists`) |
| POST | `/risk-methodologies/{id}/archive` | |
| GET | `/risk-methodologies/{id}/history` | append-only |

The definition is a closed JSON grammar (`app/core/risks.py`): `title {ro,en}`,
`description?`, `likelihood[]` and `impact[]` (3–5 items `{value, label {ro,en},
description?}` numbered from 1), `matrix` (one row per likelihood, one level per impact;
`low` / `medium` / `high` / `critical`, non-decreasing to the right and upwards),
`categories[]` (1–12 `{key, label}`) and `acceptance_threshold`. Errors carry `where`.

### In an audit (`/audits/{audit_id}`)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/risk-methodology-versions` | risk:manage | published versions of the audit's provider |
| GET | `/risk-register` | audit read | with methodology, heat maps (`inherent`, `residual`), counts and risks; the client: 404 until shared, then only assessed risks |
| POST | `/risk-register` | risk:manage | `{methodology_version_id}`; one per audit (409 `risk.register_exists`) |
| POST | `/risk-register/share` | risk:manage | `{version}`; notifies the client |
| GET | `/risk-register/history` · `/risk-register/suggestions` | provider side | suggestions: confirmed high / critical vulnerabilities and findings, compliance gaps, reviewed answers not yet linked |
| POST | `/risks` | risk:manage | `{title, description?, threat?, vulnerability?, consequence?, categories?, asset_ids?, existing_controls?, control_refs?, treatment?, treatment_plan?, owner_user_id?, due_date?}`, `Idempotency-Key`; numbered `RSK-nnn` |
| GET / PATCH | `/risks/{rid}` | read / risk:manage | PATCH `{version, ...fields}` |
| POST | `/risks/{rid}/ratings` | risk:manage | `{version, kind: inherent|residual, likelihood, impact, rationale}`; the level comes from the matrix; residual only from TREATMENT_PLANNED on |
| POST | `/risks/{rid}/status` | risk:manage | `{version, status, note?}`; TREATMENT_PLANNED needs treatment, owner, due date (and a plan unless `accept`); MONITORED needs a residual rating; CLOSED needs a reason |
| POST | `/risks/{rid}/sources` · `/sources/{sid}/remove` | risk:manage | `{kind, source_id, note?}`; links only |
| POST | `/risks/{rid}/acceptance` | risk:respond (the owner) | `{version, justification, review_until?}`; within the threshold: approved at once; above: PENDING |
| POST | `/risks/{rid}/acceptance/decision` | risk:approve (team reviewer, not the lead) | `{decision: approve|reject, note?}`; a reject needs a note; 403 `risk.four_eyes` for the requester or the latest rater |
| POST | `/risks/{rid}/updates` | risk:respond | `{kind: comment|treatment_proposal|progress, body, proposed_treatment?, proposed_due_date?}`; proposals and progress only from the owner |
| POST | `/risks/{rid}/updates/{uid}/review` | risk:manage | `{version, decision: apply|decline, note?}` |
| GET | `/risks/{rid}/history` | provider side | 404 for the client |

`GET /audits/{id}` permissions gain the UI hints `manage_risks`, `approve_risks` and
`respond_risks`. Report kind `risk_register` is added to `POST /audits/{id}/reports`.

## Sprint 10 — client document library

Full description: `docs/sprints/SPRINT_10.md`. A document informs the auditor: reviewing
or linking it never sets a compliance status, a risk level, a finding or the verdict.

### Library (client administrators and client users of the document's organisation)

Outside the organisation every path answers 404. Restricted documents are visible only to
the client's administrators, the owner and the creator (404 for anyone else).

| Method | Path | Notes |
|---|---|---|
| GET | `/organizations/{org_id}/library/documents?include_archived=&q=` | visible documents with the latest clean version, `review_due` / `expiring` (within 30 days) and the number of open shares |
| POST | `/organizations/{org_id}/library/documents` | `{title, doc_type, classification, description?, owner_user_id?, tags?, review_date?, expiry_date?}`, `Idempotency-Key` (a replay answers 200 with the same document); numbered `DOC-nnn`; status DRAFT |
| GET / PATCH | `/library/documents/{id}` | PATCH `{version, ...fields}` (stale version 409; archived 409 `library.archived`) |
| POST | `/library/documents/{id}/status` | `{version, status, note?}`: DRAFT → ACTIVE / ARCHIVED, ACTIVE → ARCHIVED, ARCHIVED → ACTIVE; ACTIVE needs a clean version (409 `library.no_clean_version`). There is no DELETE |
| POST | `/library/documents/{id}/versions` | multipart `file`, `note?`, `version?`; validated like every upload, quarantined and scanned; versions are immutable (service and trigger `library_version_guard`) |
| GET | `/library/documents/{id}/versions/{vid}/download` | CLEAN only (pending 409, infected 410); attachment headers; audited |
| GET | `/library/documents/{id}/history` | append-only |
| POST | `/library/documents/{id}/shares` | `{audit_id, version_id, note?}`: the owner or an administrator; the document ACTIVE, the version CLEAN, the audit of the same client and open; one open share per audit and version (409 `library.already_shared`). Restricted → PENDING_APPROVAL, otherwise ACTIVE |
| POST | `/library/shares/{sid}/decision` | `{decision: approve|reject, note?}`: another administrator (403 `library.four_eyes` for the requester; the database refuses `decided_by = requested_by`); a reject needs a note |
| POST | `/library/shares/{sid}/revoke` | `{version?, note}`: the owner, an administrator or the requester, while the audit is open; withdraws the team's links and risk sources |
| GET | `/organizations/{org_id}/library/shareable-audits` · `/library/pending-approvals` | open audits of the organisation; restricted shares waiting for this administrator |

### In an audit (`/audits/{audit_id}`)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/documents` | audit read | the client: every share of the audit; the provider: ACTIVE and REVOKED shares that were shared (never pending or rejected), with the frozen version, reviews (internal notes for the provider only), links and risk sources |
| GET | `/documents/{sid}/download` | audit read | ACTIVE shares; restricted ones only for the audit's lead and team reviewers on the provider side (403 `library.download_restricted`); every attempt is audited |
| POST | `/documents/{sid}/reviews` | document:review (team) | `{status: accepted|outdated|insufficient, note?, internal_note?}`; a non-accepted review needs a note; append-only |
| POST | `/documents/{sid}/links` | document:review (team) | `{kind: compliance|finding|vulnerability|risk, target_id?, framework?, control_id?, note?}`; the target must belong to the audit (422 `library.invalid_target`); `risk` also needs risk:manage and is stored as a risk source of kind `document` |
| POST | `/documents/{sid}/links/{lid}/remove` | document:review (team) | |
| GET | `/documents/links?kind=&target_id=&framework=&control_id=` | provider side | documents linked to a target |
| GET | `/documents/reusable` | document:manage (client) | library versions usable for an answer (`usable` false for a restricted document without an active share) |
| POST | `/requests/{rid}/files/from-library` | request:respond + document:manage | `{library_version_id, version?}`; shares the version if needed (origin `request`), copies the bytes through quarantine and scan, records the library version in the file's provenance |
| POST | `/questionnaires/{qid}/answers/{key}/files/from-library` | questionnaire:answer + document:manage | same, for a FILE question (origin `questionnaire`) |

`GET /audits/{id}` permissions gain the UI hints `manage_documents` and
`review_documents`. Risk sources accept `kind: document` (the share id). The report
snapshot gains `library_documents`; compliance template v4 and risk-register template v2
add the section "Client documents the audit relied on" (metadata and SHA-256 only).

## Sprint 11 — formal contestation of findings

Full description: `docs/sprints/SPRINT_11.md`. Opening a contestation never changes a
finding, a vulnerability, a risk or a compliance assessment; only the independent
reviewer's decision can, through one change of a closed list.

All paths are under `/audits/{audit_id}/contestations`. Anyone who can read the audit can
read its contestations; other tenants get 404. For the client `responded_by`,
`decided_by`, internal notes and the names of provider staff in the history are null.

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/?status=` | audit read | newest first; `overdue` is computed from the due dates |
| POST | `/` | finding:contest (client administrator), or the owner of the vulnerability's remediation | `{target_kind: finding\|vulnerability, target_id, grounds, statement, proposed_outcome?}`; `Idempotency-Key` (a replay answers 200); numbered `CTS-nnn`; one open contestation per item (409 `contestation.already_open`); refused after a decision until the team reviews the item again (409 `contestation.already_decided`) and once an executive or technical report is approved (409 `contestation.report_final`) |
| GET | `/{id}` | audit read | statement, evidence, response, decision, history, `allowed_actions`, `changes` |
| POST | `/{id}/files` | the client side that may contest | multipart `file`; quarantine and antivirus scan; at most 10 pieces of evidence, before the team's response |
| GET | `/{id}/files/{file_id}/download` | audit read | clean files only; audited |
| POST | `/{id}/documents` | as above + document:manage | `{library_version_id}`; shares the version with the audit if needed |
| POST | `/{id}/reply` | the client side that may contest | `{version, note}`: answers the team's request for evidence |
| POST | `/{id}/withdraw` | the client side that may contest | `{version, note}`; while open |
| POST | `/{id}/request-info` | finding:contest_respond (team) | `{version, note}`; once; the response date starts again |
| POST | `/{id}/respond` | finding:contest_respond (team) | `{version, response, internal_note?}`; final |
| POST | `/{id}/extend` | the audit's lead auditor | `{version, stage: response\|decision, until, note}`; once per stage, at most 30 days |
| POST | `/{id}/decide` | finding:contest_decide (team reviewer) | `{version, outcome: UPHELD\|PARTIALLY_UPHELD\|DISMISSED, note, internal_note?, change?}`; 403 `contestation.four_eyes` for the confirmer and the responder |

`change` is required when upheld (also partially) and forbidden when dismissed:

| `kind` | Applies to | Effect |
|---|---|---|
| `false_positive`, `out_of_scope` | both | finding REJECTED, vulnerability FALSE_POSITIVE |
| `severity` `{severity}` | finding | a lower severity |
| `priority` `{priority}` | vulnerability with a remediation | a lower remediation priority; the risk score is not recomputed |
| `exception` `{exception: {compensating_controls, responsible_name, responsible_email?, starts_on, expires_on, review_every_days?}}` | vulnerability | an exception request in PENDING, approved by the client side as before |

Other changes:

- findings and vulnerabilities gain `contestation_id`, `contestation_label` and
  `can_contest`; risk sources gain `contested`;
- `GET /audits/{id}` permissions gain `contest_findings`, `respond_contestations` and
  `decide_contestations` (UI hints);
- approving a report answers 409 `report.contestations_open` while a contestation is
  open, and `report.contestations_newer` when one was opened or closed after the version
  was generated; completing an audit with an open contestation is refused;
- dashboards gain `contestations_to_answer` and `contestations_overdue` (lead),
  `contestations_to_decide` (reviewer) and `open_contestations` (client); the limitation
  `contested_means_needs_review` is gone;
- the report snapshot gains `contestations`; technical template v2 lists them and
  executive template v2 counts them (earlier versions unchanged).

## Sprint 12 — data retention, legal hold and controlled disposal

Full description: `docs/sprints/SPRINT_12.md`. Paths are under
`/organizations/{org_id}/retention`. Provider endpoints answer only to administrators of
that provider (403 for its other roles, 404 for everybody else, platform administrators
without a membership included). Every decision by the person who proposed it answers 409
`retention.four_eyes`; an outdated `version` answers 409.

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/` | retention:manage | policies, limits and examples, `minimum_days` (platform minimum), `approvers`, files due per class, holds, lists, and what a hold can be placed on |
| POST | `/policies` | retention:manage | `{periods: {class: months}, note?}`, every class required; one draft at a time |
| PUT | `/policies/{id}` | retention:manage | `{version, periods, note?}`; drafts only; whoever edits becomes the author |
| POST | `/policies/{id}/approve` | retention:approve | `{version}`; another administrator; replaces the version in force |
| POST | `/holds` | retention:manage | `{scope: audit\|client, target_id, reason, case_reference?}`; numbered `HLD-nnn`; applies at once |
| POST | `/holds/{id}/request-release` | retention:manage | `{version, note}`; the hold still applies |
| POST | `/holds/{id}/release` | retention:approve | `{version}`; another administrator |
| POST | `/holds/{id}/keep` | retention:manage | `{version}`; refuses the request; the hold stays |
| POST | `/lists` | retention:manage | builds the list the monthly job would build; numbered `DSP-nnn`; 409 `retention.nothing_due`, `retention.no_policy` or `retention.list_open` |
| GET | `/lists/{id}` | retention:manage | items with class, dates, SHA-256, status, `held` (a hold placed since), and the history |
| POST | `/lists/{id}/items` | retention:manage | `{version, item_ids, excluded, note?}`; drafts only; a note is required to exclude |
| POST | `/lists/{id}/submit` | retention:manage | `{version}` |
| POST | `/lists/{id}/cancel` | retention:manage | `{version, note}`; before approval |
| POST | `/lists/{id}/approve` | retention:approve | `{version, note?}`; another administrator; the deletion then runs in the worker |
| POST | `/lists/{id}/reject` | retention:approve | `{version, note}` |
| GET | `/lists/{id}/record?locale=` | retention:manage | HTML attachment, for approved lists |
| GET | `/client` | retention:read (client administrator) | periods per provider, holds without a reason, files due within 90 days (at most 200), disposals |
| GET | `/client/lists/{id}/record?locale=` | retention:read | only this client's deleted files, without the administrators' names |

Classes: `authorization`, `operation_file`, `library_version`, `vulnerability_document`,
`evidence`, `notification`. Item statuses: `PENDING`, `EXCLUDED`, `DISPOSED`, `SKIPPED`
(kept: `error` is `legal_hold`, `not_eligible`, `already_disposed` or `missing`), `FAILED`
(retried daily; `error` is the storage's short code).

Other changes:

- files gain `disposed_at`; downloading, verifying or reusing one whose content was deleted
  answers 410 `document.disposed`;
- `GET /audits/{id}` gains `legal_holds` (`label`, `scope`, `since`; never the reason);
- dashboards gain `disposal_lists_to_review`, `retention_to_approve`, `legal_holds_active`
  and `disposals_failed` (provider administrators), `files_due_90d` and `legal_holds`
  (client administrators);
- notification kinds `retention_list_ready`, `retention_approval_required`,
  `retention_disposed`, `legal_hold_placed` and `legal_hold_released`.

## Sprint 13 — single sign-on (OIDC) per organisation

Full description: `docs/sprints/SPRINT_13.md`.

**Sign-in** (`/auth/sso`)

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/start` | public | `{email, locale}` → `{authorization_url}`; 404 `sso.not_available` depends on the domain only; 503 when the provider is down; limited per IP |
| GET | `/callback` | the provider's redirect | always 303 to a page of the site: `/mfa`, `/login?sso=confirm`, `/login?sso=failed`, or the settings page after a test |
| GET | `/link` | full password session | the company account waiting to be linked to this person; 404 if none |
| POST | `/link` | full password session | links it; 409 `sso.link_expired` |
| DELETE | `/link` | full password session | refuses it |

**Settings** (`/organizations/{org_id}/sso`; permission `sso:manage`: `org_admin` and
`client_admin`; 403 for other members and platform administrators, 404 for non-members).
Except for `/draft/test` and `/domains`, every answer is the whole overview.

| Method | Path | Notes |
|---|---|---|
| GET | `/` | `redirect_uri`, active version, draft, earlier versions, domains, members with their link, history. Never the secret |
| POST | `/draft` | `{display_name, issuer, client_id, client_secret?, secret_expires_on?, domains, sso_required?}`; the secret may be left out only for the same issuer and client |
| PUT | `/draft` | the same plus `version`; the editor becomes the author and the test is cleared |
| POST | `/draft/test` | `{version}` → `{authorization_url}`; domains must be proven and free |
| POST | `/draft/approve` | `{version}`; permission `sso:approve`; 403 `sso.approver_is_author`, 409 `sso.not_tested` |
| POST | `/draft/discard` | `{version}` |
| POST | `/disable` | at once; closes the sessions the connection opened and makes SSO optional |
| POST | `/requirement/lift` | makes SSO optional, keeps the connection |
| DELETE | `/identities/{id}` | removes a member's link and closes their SSO sessions |
| POST | `/domains`, `/domains/{id}/check`, `/domains/{id}/revoke` | the DNS proof of Sprint 03, for provider organisations too |

**The person** (`/users/me`): `GET /sessions`, `DELETE /sessions/{id}` (409
`session.current` for the one in use), `POST /sessions/close-others`, `GET /identities`,
`DELETE /identities/{id}`.

Other changes:

- `GET /auth/session` gains `auth_method`, `sso_organization` (the only one the session
  opens) and `sso_required` (organisations this password session leaves closed);
  `user.has_password` is new, and `user.memberships` lists only what the session opens;
- with an SSO session every other organisation answers 404, and lists, dashboards and
  notifications leave it out;
- dashboards gain `sso_to_approve` and `sso_unlinked` for administrators, when the
  organisation has a connection;
- notification kinds `sso_approval_required`, `sso_activated`, `sso_disabled`,
  `sso_expiring`, `sso_failures`, `sso_recovery_used` and `sso_linked`.

## Sprint 14 — a client's risks across audits

Full description: `docs/sprints/SPRINT_14.md`.

**The client's list** (`/organizations/{org_id}/client-risks`; permission `client_risk:read`:
every member of the client; `client_risk:manage`: `client_admin`; 404 for non-members).
Writes carry the entry's `version`; an outdated one gets 409.

| Method | Path | Notes |
|---|---|---|
| GET | `/` | entries with their latest level, audits to bring in, running audits (the last two for administrators) |
| GET | `/record?locale=ro\|en` | the list as an HTML file |
| POST | `/import` | manage; `{audit_id}` → `{count}`; a completed audit of this client |
| POST | `/share` | manage; `{audit_id, entry_ids}` → `{count}`; a running audit of this client |
| GET | `/{id}` | the entry with assessments, updates, shares and history |
| PATCH | `/{id}` | manage; `{version, owner_user_id?, treatment_plan?, due_date?}` |
| POST | `/{id}/updates` | the owner or manage; `{version, kind, body, proposed_due_date?}`; kinds `progress`, `due_date`, `done`, `reopen` |
| POST | `/{id}/updates/{update_id}/decision` | manage; `{version, decision: apply\|decline, note?}`; declining needs a note |
| POST | `/{id}/merge` | manage; `{version, into_id}`; the entry kept must hold the most recent assessment |
| POST | `/{id}/unmerge` | manage; `{version}` |
| POST | `/{id}/shares/{share_id}/withdraw` | manage; until the team uses it |

**The audit's team**

| Method | Path | Notes |
|---|---|---|
| GET | `/audits/{id}/client-risks` | what the client shared with this audit; another firm is not named |
| POST | `/audits/{id}/client-risks/{share_id}/pick` | permission to manage the audit's risks; creates an unrated risk linked to the entry |
| GET | `/audits/{id}/risk-register/before-completion` | risks that stay open, unrated risks, shared entries not taken over |

Other changes:

- audit risks gain `origin` (the earlier levels and declarations) and, for the client only,
  `origin_id`;
- closing an unrated risk answers 422 `risk.rating_required` instead of failing;
- completing an audit fills the client's list in the same transaction;
- dashboards gain `client_risks_open`, `client_risks_high`, `client_risks_overdue` and
  `client_risks_acceptance_expired` for client members;
- notification kinds `client_risks_received`, `client_risk_assigned`, `client_risk_due`,
  `client_risk_update`, `client_risk_owner_missing`, `client_risks_shared`,
  `risk_acceptance_expiring` and `risk_acceptance_expired`.

## Sprint 15 — page policy reports

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/security/csp-reports` | – (sent by browsers) | the `csp-report` format, at most 16 KiB. Always 204, also when the report is dropped by a limit or cannot be read |

`DELETE /auth/sso/link` now uses the sensitive rate limit (429 + `Retry-After`). There is no
endpoint for replacing the encryption key; it is a command on the server.

## Sprint 16 — a client's problems to fix across audits

Full description: `docs/sprints/SPRINT_16.md`.

**The client's list** (`/organizations/{org_id}/client-fixes`; `client_fix:read`: every
member of the client; `client_fix:work`: `client_admin`, and `client_user` for the entries
they own; `client_fix:manage`: `client_admin`; 404 for non-members). Writes carry the entry's
`version`; an outdated one gets 409.

| Method | Path | Notes |
|---|---|---|
| GET | `/` | entries, audits to bring in, running audits (the last two for administrators) |
| GET | `/record?locale=ro\|en` | the list as an HTML file |
| POST | `/import` | manage; `{audit_id}` → `{count}`; a completed audit of this client |
| POST | `/share` | manage; `{audit_id, entry_ids}` → `{count}`; a running audit of this client |
| GET | `/{id}` | the entry with every audit that found it, updates, verifications, files, shares, history |
| PATCH | `/{id}` | manage; `{version, owner_user_id?, plan?, due_date?, client_risk_id?}`; only the fields sent change |
| POST | `/{id}/updates` | the owner or manage; `{version, kind, body, proposed_due_date?}`; kinds `progress`, `due_date`, `done`, `reopen` |
| POST | `/{id}/updates/{update_id}/decision` | manage; `{version, decision: apply\|decline, note?}` |
| POST | `/{id}/files` | the owner or manage; multipart `file`; scanned |
| GET | `/{id}/files/{file_id}/download` | clean files only |
| POST | `/{id}/shares/{share_id}/withdraw` | manage; until the team records a verification |

No field sets a severity, a verification or the status "verified" (unknown fields: 422).

**The audit's team** (404 for the client)

| Method | Path | Notes |
|---|---|---|
| GET | `/audits/{id}/client-fixes` | what the client shared and, once completed, this audit's own problems; another firm is not named |
| GET | `/audits/{id}/client-fixes/before-completion` | problems that stay unfixed, shared ones not verified |
| POST | `/audits/{id}/client-fixes/{entry_id}/files` | `finding:review`; a file of the team, shown to the client |
| GET | `/audits/{id}/client-fixes/{entry_id}/files/{file_id}/download` | while the entry is visible to this audit |
| POST | `/audits/{id}/client-fixes/{entry_id}/verifications` | `finding:review`; `{result: FIXED\|NOT_FIXED\|NOT_VERIFIED, note, evidence_ids, file_ids}`. `FIXED` needs evidence of this audit or a file of the team, newer than the last time the problem was found |

Other changes:

- **every write inside a completed or cancelled audit answers 409 `audit.closed`**, except the
  short list in `app/api/frozen.py` (remediation, retest and exceptions of vulnerabilities;
  reports; safety stops; read receipts; integrity check; verifications of this list). Until
  now a finding could still be reviewed;
- findings of an ended audit have an empty `allowed_transitions`;
- in a completed audit a retest with the result `FIXED` needs a scanned document or evidence
  newer than the audit's end (422 `client_fix.evidence_older`);
- completing an audit fills the client's list in the same transaction;
- results sent by an agent after the end of the audit are kept as incomplete evidence and
  create no finding; the task is blocked with the reason `audit_closed`;
- dashboards gain `client_fixes_open`, `client_fixes_high`, `client_fixes_overdue` and
  `client_fixes_declared`. Vulnerabilities in the list are no longer counted among
  `open_remediations` and `overdue_remediations` of client members;
- notification kinds `client_fixes_received`, `client_fix_assigned`, `client_fix_due`,
  `client_fix_update`, `client_fix_owner_missing`, `client_fixes_shared`,
  `client_fix_checked`, `client_fix_kev` and `client_fix_ready`.

## Sprint 17 — compliance that can be proven and followed

Full description: `docs/sprints/SPRINT_17.md`.

**An organisation's own lists of controls** (`/organizations/{org_id}/compliance`; members
read; `control_list:manage`: administrators of the firm or of the client;
`control_list:offer`: `client_admin`; 404 for non-members)

| Method | Path | Notes |
|---|---|---|
| GET | `/lists` | the lists with source, licence, status, number of audits; for a client administrator also the offers and the running audits |
| POST | `/catalogs/import-file` | manage; multipart `file` (CSV or JSON, at most 2 MiB and 5 000 rows), `metadata` (JSON), `dry_run`. 200 with the preview or with `errors` (row, code, detail); a file with any error stores nothing |
| GET | `/catalogs/{id}/export` | manage; CSV, cells safe for spreadsheets |
| POST | `/catalogs/{id}/offers` | offer; `{audit_id}`; a running audit of this client |
| POST | `/catalogs/{id}/offers/{offer_id}/withdraw` | offer; until the audit has used the list |
| GET | `/overview` | `client_compliance:read`: published conclusions, per framework and version, audits side by side |

**The audit's team** (404 for the client, except the first row)

| Method | Path | Notes |
|---|---|---|
| GET | `/audits/{id}/scope/frameworks` | team and client: the frameworks a scope can contain and whether this audit has a list for each |
| GET | `/audits/{id}/compliance` | progress per framework, the list used, why a framework of the scope has no conclusion (`no_list`, `not_assessed`) |
| GET | `/audits/{id}/compliance/framework?framework=&list_id=` | every control with its state |
| GET | `/audits/{id}/compliance/control?framework=&control_id=&list_id=` | history with sources, linked documents and answers, related controls, the non-compliance the client showed |
| GET | `/audits/{id}/compliance/sources` | what can be cited now |
| POST | `/audits/{id}/compliance/not-applicable` | `compliance:assess`; `{framework, control_ids, justification, list_id?}`; one assessment per control |
| GET | `/audits/{id}/compliance/before-completion` | not assessed, without a source, non-compliances and whether they are published |

Changes to existing endpoints:

- `POST /audits/{id}/compliance/assessments` also takes `list_id`, `document_share_ids`,
  `answer_ids`, `observations` (`method: interview|inspection`, `observed_on`, `who`, `text`)
  and `previous_id`. **`COMPLIANT` and `PARTIALLY_COMPLIANT` without a source, and
  `PARTIALLY_COMPLIANT` and `NON_COMPLIANT` without a recommendation, now get 422.** With
  `previous_id`, an assessment made meanwhile by a colleague gets 409;
- a scope accepts the key of an organisation's own framework when the audit can use its list
  (422 `scope.unknown_framework` otherwise);
- `client-fixes` entries gain the kind `compliance` with `framework`, `control_id` and
  `conclusion`; they have no severity. A verification accepts `assessment_id`: the current
  assessment of the same control in this audit, with a source, newer than the finding;
- publishing a compliance report of a completed audit fills the client's list;
- notification kind `control_list_offered`.

## Sprint 18 — the client's data export, ending a relationship

Full description: `docs/sprints/SPRINT_18.md`. The archive: `docs/DATA_EXPORT.md`.

**The client's administrators** (`client_data:export`; 403 for other members and for a platform
administrator, 404 for everybody else and for an audit firm's organisation)

| Method | Path | Notes |
|---|---|---|
| GET | `/organizations/{org_id}/data-export` | the latest exports with state, progress, figures, parts and steps; `kept_days`; `access_ends_on` |
| POST | `/organizations/{org_id}/data-export` | `{password, code, lang}`; `password` only for an account that has one, `code` a new authenticator code. 201. 400 `auth.current_password_invalid`, `auth.mfa_invalid_code`; 409 `export.in_progress`; 429 `export.daily_limit` |
| GET | `/organizations/{org_id}/data-export/{export_id}/parts/{number}` | ZIP, `X-Content-SHA256`; recorded. 409 `export.not_available` when expired, deleted or not ready |
| DELETE | `/organizations/{org_id}/data-export/{export_id}` | stops it or deletes it for good; 409 when it has already ended |

States: `QUEUED`, `RUNNING`, `READY`, `FAILED` (`error_code`: `timeout`, `too_large`,
`requester_gone`, `read_error`, `storage_error`, `internal_error`, `lease_expired`), `EXPIRED`,
`DELETED`.

**Platform administrators** (403 for everybody else, also for an organisation that does not
exist)

| Method | Path | Notes |
|---|---|---|
| GET | `/admin/organizations/{org_id}/impact` | what a deactivation affects: open audits, valid authorisations, active agents, live tests, active links |
| GET | `/admin/organizations/{org_id}/ending` | the checklist, clients only |
| PUT | `/admin/organizations/{org_id}/ending` | `{planned_on}`: announces or changes the date; the client's administrators are told. 409 `organization.inactive`, 422 `organization.ending_in_past` |
| DELETE | `/admin/organizations/{org_id}/ending` | withdraws the date; they are told |

The testing gate has a new check, `organizations_active`: false when the client or the audit
firm is inactive. Notification kinds: `data_export_requested`, `data_export_ready`,
`data_export_failed`, `relationship_ending`, `relationship_continues`. Audit events:
`data_export.*` (requested, ready, downloaded, deleted, replaced, expired, erased, failed),
`auth.identity_confirm`, `organization.ending_planned`, `organization.ending_withdrawn`.

## Sprint 19 — people who leave, personal data

Full description: `docs/sprints/SPRINT_19.md`. What is held: `docs/PERSONAL_DATA.md`.
`{password, code}` below is the identity confirmed again: `password` only for an account that has
one, `code` a new authenticator code (400 `auth.current_password_invalid`,
`auth.mfa_invalid_code`).

**Leaving an organisation** (`members:manage`; 404 outside the organisation)

| Method | Path | Notes |
|---|---|---|
| GET | `/organizations/{org_id}/members/{user_id}/open-work` | `{total, kinds: [{kind, count, items}], last_admin}`; also for somebody who has left |
| POST | `/organizations/{org_id}/members/{user_id}/leave` | `{successors: {kind: user_id or null}, reason}`; answers what was given to whom. 409 `membership.last_admin` (a platform administrator goes on with `reason`), 422 `departure.invalid_successor` |
| DELETE | `/organizations/{org_id}/invitations/{user_id}` | takes back an invitation nobody accepted. 409 `invitation.already_accepted`, `invitation.person_named` |

Kinds: `lead`, `places`, `tasks` (audit firm); `requests`, `questionnaires`, `risks`,
`followed_risks`, `remediations`, `followed_fixes`, `documents` (client); `meetings` (both).
`PATCH …/members/{user_id}` with `is_active: false` still ends access for a while: nothing is
handed over, the people responsible are told.

**The person** (any signed-in account; 403 `person.password_session` in a session opened with a
company account)

| Method | Path | Notes |
|---|---|---|
| GET | `/users/me/personal-data` | places, own request, what stands in the way, `wait_days` |
| POST | `/users/me/personal-data/copy` | `{password, code}`: ZIP |
| POST | `/users/me/personal-data/removal` | `{password, code, reason}`. 201. 409 `removal.already_open`, 422 `removal.names_person` |
| POST | `/users/me/personal-data/removal/cancel` | until the day |

**An organisation's administrators** (`person_data:manage`: `org_admin`, `client_admin`)

| Method | Path | Notes |
|---|---|---|
| GET | `/organizations/{org_id}/people/{user_id}/removal` | the organisation's own request and what stands in the way here |
| POST | `/organizations/{org_id}/people/{user_id}/removal`, `…/cancel` | ask for a member or former member; stop one's own request |
| POST | `/organizations/{org_id}/people/search` | `{q}`: people named in fields made for a person |

**Platform administrators** (403 for everybody else)

| Method | Path | Notes |
|---|---|---|
| GET | `/admin/people/removals` | open requests first; `administrators`, `wait_days` |
| POST | `/admin/people/removals/{id}/prepare`, `…/approve` | `{password, code}`. 409 `removal.blocked`, `removal.state`; 403 `removal.own`, `removal.second_person` |
| POST | `/admin/people/removals/{id}/refuse`, `…/cancel` | `{note}` to refuse |
| GET | `/admin/people/users/{user_id}/places` | where the person appears |
| POST | `/admin/people/users/{user_id}/removal` | a request that came another way |
| POST | `/admin/people/search` | `{q}`, in all organisations |

States: `REQUESTED`, `PREPARED`, `SCHEDULED`, `DONE`, `REFUSED`, `CANCELLED`. Blockers:
`membership`, `open_work`, `legal_hold`, `platform_admin`. `POST /admin/users/{id}/deactivate`
takes `{reason}` when the person is the last administrator of an organisation (409
`admin.last_org_admin`; `GET /admin/users/{id}/impact` names them). Notification kinds:
`work_handed_over`, `work_without_owner`, `person_removal_requested`, `person_removal_prepared`,
`person_removal_blocked`. Audit events: `membership.leave`, `invitation.cancel`, `person.copy`,
`person.search`, `person.removal_*`, `person.removed`. A request that arrives while its person is
being removed is answered 404.

## Security log (Sprint 20)

See `docs/SECURITY_LOG.md` for who is shown what.

| Method | Path | Notes |
|---|---|---|
| GET | `/organizations/{org_id}/audit-events` | `audit_log:read`. Query: `since`, `until` (not included), `category`, `outcome`, `audit_id`, `person_id`, `before_id`, `limit` (up to 200) |
| GET | `/organizations/{org_id}/audit-events/filters` | people, audits and categories to search by; `complete_since`, `file_max_days` |
| POST | `/organizations/{org_id}/audit-events/file` | `{password, code, format: csv or jsonl, since, until, category?, outcome?, audit_id?, person_id?}`; headers `X-Content-SHA256`, `X-Log-Events`. 422 `security_log.period`, `security_log.period_too_long`, `security_log.too_many`; 503 `security_log.busy` |
| GET | `/admin/audit-events` | platform administrators; the same query, with `action` (a prefix) and `organization_id` |
| POST | `/admin/audit-events/file?organization_id` | the same body |

An event: `id`, `occurred_at`, `category`, `action`, `what` (in the language of the request),
`outcome`, `actor_kind` (`person`, `platform_admin`, `other`, `nobody`), `actor_name`,
`actor_email`, `actor_organization`, `organization` (only for platform administrators),
`target_type`, `target_id`, `target_name`, `audit_id`, `audit_reference`, `ip_address`, `browser`,
`details`. What the reader may not see is empty.

Categories: `sign_in`, `people`, `settings`, `assets`, `audits`, `tests`, `files`, `data`,
`platform`. `GET /audits/{id}/history` has `what`, `actor_kind`, `actor_name` and
`actor_organization` too, and `actor_email` only for the reader's own organisation. Notification
kinds: `admin_added`, `member_mfa_reset`, `member_account_locked`, `many_downloads`. Audit event:
`security_log.file`.

## Own account and platform administrators (Sprint 21)

`{password, code}` is the identity confirmed again, as in Sprint 19.

**The person**

| Method | Path | Notes |
|---|---|---|
| GET | `/users/me/security` | `has_password`, `recovery_codes_left`, `recovery_codes_made_at`, `recovery_codes_few` (2 or fewer), `email_change`, `platform_admin_offer` |
| GET | `/users/me/security/events` | latest security events of the own account; `limit` (up to 100), `before_id`. What an administrator did has no IP address and no name |
| POST | `/users/me/email-change` | `{email, password, code}`. 201, the same answer whether or not the address is in use. 422 `email_change.same`, 403 `person.password_session`. 5 an hour |
| DELETE | `/users/me/email-change` | withdraws it. 404 when nothing waits |
| POST | `/auth/email-change/confirm` | public, `{token}` from the link sent to the new address; answers `{email}`. 400 `auth.token_invalid`, 409 `email_change.taken` |
| | | A changed or reset password and `/admin/users/{id}/mfa-reset` also end a change that waits |
| POST | `/auth/email-change/stop` | public, `{token}` from the link sent to the old address. Closes every session |
| POST | `/users/me/recovery-codes` | `{password, code}`: ten new codes, shown once |
| POST | `/users/me/platform-admin/accept` | `{password, code}`. 404 without an offer, 409 `platform_admin.has_access` |
| POST | `/users/me/platform-admin/decline` | |

**Platform administrators** (403 for everybody else)

| Method | Path | Notes |
|---|---|---|
| GET | `/admin/platform-admins` | `administrators`, `proposals`, `past`, `can_propose`, `offer_days` |
| POST | `/admin/platform-admins` | `{email, full_name, locale, reason, password, code}`. 409 `platform_admin.only_one`, `.already`, `.already_proposed`, `.has_access`, `.account_closed` |
| POST | `/admin/platform-admins/{id}/approve` | `{password, code}`; not by whoever proposed: 409 `platform_admin.second_person`, `.proposer_left`, `.closed`. Creates the account if there is none |
| POST | `/admin/platform-admins/{id}/refuse` | `{reason?}`; by whoever proposed it, or once approved, it is recorded as withdrawn |
| POST | `/admin/platform-admins/users/{user_id}/end` | `{reason, password, code}`; also one's own. 409 `admin.last_platform_admin` |

Adding, inviting or reactivating a platform administrator in an organisation answers 409
`invitation.account_unavailable`.

Events of the log have `actor_name_now`, `actor_name_unsure` and `target_name_now`. Audit events:
`user.name_change`, `user.email_change`, `user.email_change_request`, `user.email_change_stop`,
`user.email_change_withdraw`, `auth.recovery_codes_renew`, `platform_admin.propose`, `.approve`,
`.refuse`, `.withdraw`, `.accept`, `.decline`, `.expire`, `.end`. Notification kinds:
`member_name_changed`, `member_email_changed`, `recovery_codes_low`, `platform_admin_proposed`,
`platform_admin_offered`, `platform_admin_changed`.

## Passkeys and security keys (Sprint 22)

**The identity confirmed again** is now `{password, code}` or `{password, key}`, everywhere it is
asked for: exactly one of the two (422 otherwise). `password` is left out by an account without one.
`key` is the answer to `POST /users/me/keys/confirm`:
`{id, client_data, authenticator_data, signature, user_handle?}`, bytes as base64url.
`POST /auth/mfa/replace` takes `{current_password?, code | key}`.

Within 15 minutes of a sign-in with a recovery code, `{password}` alone is enough for replacing the
authenticator, adding or removing a key and turning codes on again. For nothing else.

**The person**

| Method | Path | Notes |
|---|---|---|
| GET | `/users/me/keys` | `{keys, codes_off, can_add, can_turn_codes_off, can_remove}`; a key has `name`, `alone` (signs in without a password), `synced`, `created_at`, `last_used_at` |
| POST | `/users/me/keys/confirm` | `{options}` for the browser. 409 `keys.none` |
| POST | `/users/me/keys/new` | identity; `{options}`. 409 `keys.limit` (10) |
| POST | `/users/me/keys` | `{name, id, client_data, attestation, transports, discoverable}`. 400 `auth.key_invalid`, 409 `keys.already`, `keys.limit` |
| PATCH | `/users/me/keys/{id}` | `{name}` |
| POST | `/users/me/keys/{id}/remove` | identity. Ends the other sessions. 409 `keys.two_stay` while codes are off |
| POST | `/users/me/keys/codes-off` | `{password, key}`: 400 `keys.with_a_key` with a code; 409 `keys.two_needed` |
| POST | `/users/me/keys/codes-on` | identity |

**Signing in**

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/mfa/key/options`, `/auth/mfa/key` | after the password or the company account, in place of `/auth/mfa/verify` |
| POST | `/auth/key/options`, `/auth/key` | without a password. The options name no account. Every refusal is the same 401 `auth.key_invalid` |

The session has `has_keys`, `codes_off` and `key_required`; the list of sessions has `mfa_method`
(`totp`, `recovery_code`, `key`, `passkey`, or null when opened before the upgrade).

New answers: 401 `auth.session_ended` (five wrong answers in this session: it is closed), 400
`auth.code_needed`, `auth.codes_off`, 403 `auth.key_required` (a platform administrator without a
key, where the installation asks for one: only `/auth`, `/users/me` and `/notifications` answer).

Audit events: `auth.session_ended`, `auth.key_added`, `.key_removed`, `.key_sign_in`, `.key_copied`,
`.codes_off`, `.codes_on`; `auth.identity_confirm` has `method`.

## Stored files (Sprint 23)

| Method | Path | Notes |
|---|---|---|
| GET | `/admin/stored-files` | platform administrators. `{total, never_checked, late, days, oldest_check_at, last_check_at, keys: [{name, files, current}], problems: [{source, result, count, since}]}`. Numbers and names of keys; no file, no client |

No endpoint encrypts files again or changes a key: that is only on the server's command line
(`docs/OPERATIONS.md` §43).

**Downloads.** A file that is missing, damaged, refused by the storage or needs a key that is not there
answers 409 `document.unavailable` on every download, and is recorded in the log with the reason. A storage
that does not answer gives 503 `server.unavailable`, as for uploads.

Audit events: `file.check` (a problem found by the regular check, or over), `storage.reencrypted`.
Notification kind: `stored_files_problem`.

## Signing with the auditor's own certificate

With `CA_REPORT_SIGNATURE_PROVIDER=own_certificate`. `allowed_actions` of a version has two
new values: `cancel_signature` and, for the person who asked to sign, `upload_signed`.

| Method and path | Permission | Notes |
|---|---|---|
| `POST …/versions/{vid}/signature/signed-copy` (multipart `file`) | `report:manage`, only the person who asked | 200 with the version; the signature is then checked by a worker. 403 `report.signed_copy_other_person`; 409 `report.signature_not_pending`, `report.signed_copy_in_check`; 422 `report.signed_copy_other_document`, `_unreadable`, `_one_signature`, `_changed`, `_stamp_over_text`, `_infected`; 503 `_not_scanned`. Upload limit. Every attempt is in the security log |
| `GET …/versions/{vid}/signed-copy` | audit read; client: published versions | the PDF with its signature inside; 404 when the version has no such signature; 409 `report.artifact_unavailable`. Download limit |

A failed signature carries `error_code` (for example `not_qualified`, `validation_failed`)
and the checks that failed in `validation.checks`.
