# Sprint 07 — Audit operations, client delivery and platform workflow

**Starting point:** commit `11e6f8a` (Sprint 06.9, stages A–B prepared), branch
`claude/awesome-feynman-8tq4ej`.

**Scope and constraints:**
- the work of an audit engagement: team, calendar, tasks, client requests,
  remediation, notifications, communication, role dashboards;
- independent of the Vault pilot: no Vault change, the pilot was not started;
- no external calendar, chat or e-mail service is invented or contacted;
- the product is **not production-ready**;
- Sprint 08 does not start before Sprint 07 is evaluated and accepted.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Principles

- **The server decides.** Every operation goes through `load_audit_access`, which
  returns 404 to outsiders. A permission check (RBAC + team role) follows, plus a
  check that the audit is not closed. The UI only reflects permission hints.
- **History is never rewritten.** Every history table is append-only, protected twice:
  - the runtime role has `SELECT, INSERT` only (`app/db/roles.py`);
  - the `vuln_append_only_guard` trigger blocks `UPDATE`, `DELETE` and `TRUNCATE`.
- **Workflow rows are never deleted.** Tasks, events, requests, files and
  conversations are `NO_DELETE`: they are cancelled or expired, never removed.
- **Operations have no authority over the audit's conclusions:**
  - closing a task never validates a vulnerability;
  - an upload never changes a risk score or a verdict;
  - a client declaration never verifies a remediation.
- **Concurrency.** Each record carries a version (`check_version`, 409 on conflict).
  Advisory locks protect overlap checks, request numbering and idempotency keys.
  The `Idempotency-Key` header is supported on every create.

## 2. Modules

### 2.1 Team (`audit_team_members`, `audit_team_events`)

**Engagement roles:**
- `lead_auditor`, `auditor`, `technical_specialist`, `compliance_specialist`,
  `reviewer`, `observer`.
- These cover the requested Lead / Technical / Compliance Auditor, Reviewer and
  Observer roles.

**Fields:**
- responsibilities;
- technical domains (11 fixed values);
- start date and deadline (`starts_on`, `ends_on`);
- status `active` / `suspended` / `withdrawn` with a mandatory reason.

**Rules:**
- A team role gives rights only while it is `active` and today falls within the
  period (`team_role_of`). Rights stop at once on suspension or withdrawal.
- There is no self-change. The lead is changed only through the audit's lead field.
- The client cannot change the team: 403 on every write, and the UI shows a
  read-only notice.
- The Lead Auditor cannot approve their own report. The reviewer must be another
  person. Both rules are inherited from the Sprint 06 four-eyes rule and remain
  tested.
- Every change (add, role, details, status, remove) is appended to
  `audit_team_events`.

### 2.2 Calendar (`calendar_events`, `calendar_event_attendees`, `calendar_event_history`)

**Kinds:**
- meetings: opening, technical, results, other;
- milestone;
- delivery deadline;
- remediation deadline.

**Rules:**
- The time zone is an explicit IANA name; naive datetimes are refused (`AwareDatetime`).
- Meetings must end after they start and last at most 14 days. Deadlines are
  points in time.
- **Overlap prevention:** an attendee cannot be in two scheduled meetings at once.
  This holds across audits, under an advisory lock per user, and an overlap gets 409
  `calendar.overlap`.
- Visibility is `team` or `engagement`. Clients see only `engagement` events of their
  own organisation.
- Changes are audited:
  - rescheduling keeps the duration, re-checks overlaps and records `reschedule`
    in the history;
  - cancelling needs a reason and is idempotent.
- Reminders go out `remind_minutes` before the start, once only (`reminded_at`).
- **Views** (`GET /calendar`): general, per auditor and per client.
  - Provider managers may look at their colleagues' agendas.
  - Team-scoped auditors may only look at their own.
  - The range is limited to 93 days.

### 2.3 Tasks (`audit_tasks`, `audit_task_events`)

**Fields:**
- title, description, owner, priority, deadline, status;
- the audit;
- optional links to technical evidence or a document request (they must belong to
  the same audit);
- `client_visible` flag;
- history.

**Statuses:** TODO / IN_PROGRESS / BLOCKED / WAITING_CLIENT / WAITING_REVIEW /
DONE / CANCELLED. The transition map is in `app/core/operations.py`.

**Rules:**
- `task:manage` creates, assigns and edits tasks.
- `task:work` lets a member move only their own tasks, and never to CANCELLED.
- WAITING_REVIEW → DONE is never done by the assignee (`task.review_by_other`).
- BLOCKED and CANCELLED need a reason.
- The owner must be a working member of the team.
- The client sees only `client_visible` tasks, read-only.

### 2.4 Client requests (`document_requests`, `document_request_events`, `operation_files`)

**Kinds:** document, clarification, evidence.

**Statuses:** OPEN / CLIENT_RESPONDED / UNDER_REVIEW / ACCEPTED / REJECTED / EXPIRED.

**Workflow:**
- Each request gets a number (`REQ-001`) under an advisory lock.
- The deadline is today or later.
- The client answers with text and/or files, which moves the request to
  CLIENT_RESPONDED.
- The audit team starts a review and decides:
  - accepting a document or evidence needs a CLEAN file;
  - accepting a clarification needs a text answer;
  - rejecting needs a note and notifies the client (`evidence_rejected`).
- Past their deadline, OPEN and REJECTED requests expire (maintenance task).
- An expired request can be reopened with a new deadline.

**Files** use the Sprint 03 / 05 pipeline:
- Antivirus scan:
  - mandatory;
  - inline in the E2E stack, Celery in deployment;
  - downloads are blocked until the file is clean (409 pending, 410 infected).
- The real type is checked from the content (`read_validated_upload`), with a size
  limit.
- SHA-256 is computed.
- Provenance is recorded: who uploaded it and from which side.
- Files are versioned (`version`, `supersedes_id`).
- Storage keys sit under the tenant prefix.
- Downloads are served with `Content-Security-Policy: sandbox`, `nosniff` and
  `no-store`.
- Every upload and download goes to the audit trail.

### 2.5 Remediation lifecycle (`remediations.lifecycle_status`, `remediation_events`)

**Statuses:** OPEN / PLANNED / IN_PROGRESS / IMPLEMENTED / RETEST_REQUIRED /
VERIFIED / ACCEPTED_RISK / REOPENED. This is an operational view kept beside the
Sprint 05 status. Lifecycle changes come from hooks in the Sprint 05 workflow:
- **auditor requires remediation:** OPEN, or REOPENED if a remediation existed before;
- **client plans:** PLANNED, with measure, owner (a client member) and due date;
- **client reports progress:** IN_PROGRESS;
- **client declares a fix:** IMPLEMENTED. The client never reaches VERIFIED;
- **auditor requests a retest:** RETEST_REQUIRED;
- **auditor retest FIXED, with evidence:** VERIFIED. This is the only way to VERIFIED;
- **auditor retest NOT_FIXED:** REOPENED;
- **four-eyes approval of a risk acceptance:** ACCEPTED_RISK. The finding is kept,
  never deleted;
- **acceptance revoked or expired:** REOPENED.

Overdue remediations notify the client once a day (`overdue_notified_on`).

### 2.6 Notifications

New kinds:
- task assigned, deadline approaching;
- document requested, document received, evidence rejected;
- finding confirmed, remediation overdue, retest required;
- report ready, approval required;
- message received, meeting scheduled, meeting cancelled.

**Channels:**
- **In-app:** always available.
- **E-mail:** sent through the existing SMTP provider, with retry from the Celery
  task. If no SMTP host is configured, the e-mail state is reported as
  `unavailable` (`GET /notifications/email-delivery`); in-app delivery keeps working.

**E-mail delivery states** (`notifications.email_status`):
- `disabled`: the user's preference;
- `unavailable`: no SMTP relay;
- `rate_limited`: at most `notification_email_per_hour` per user (default 30);
- `queued`, then `sent`;
- `failed`: the broker or the relay refused it.

**Safeguards:**
- Idempotency: a dedupe key per user (`uq_notification_user_dedupe`).
- Preferences: per kind, for in-app and e-mail.
- No secret appears in a notification. Parameters are references and titles only.

### 2.7 Communication (`conversations`, `messages`, `message_receipts`)

- A conversation is linked to one subject:
  - the audit, a finding, a document request, a remediation, a report or a task;
  - findings and tasks are provider-only subjects;
  - a report is shown to the client only once published.
- One conversation per subject and title (`uq_conversations_subject`).
- `internal` conversations are for the audit team only.
- Messages are immutable: they are append-only and the API has no edit or delete.
- Attachments go through the secure file pipeline. Only CLEAN files of the same
  conversation, uploaded by the author, can be attached.
- Read and acknowledgement receipts are append-only and idempotent.
- There is no public chat and no messaging between tenants: every conversation
  belongs to one engagement, behind `load_audit_access`.

### 2.8 Dashboards (`GET /dashboards/{platform|lead|reviewer|client}`)

All figures are computed server-side for the caller's role and organisations. A
dashboard the caller has no right to answers 404.

- **Platform:**
  - active and blocked audits, clients, auditors, team load;
  - failed notifications, failed jobs (render, technical, feed sync);
  - operational risks.
- **Lead:**
  - assigned audits, progress, open, overdue and blocked tasks;
  - deadlines, pending client answers, findings to review.
- **Reviewer:**
  - reports awaiting approval, recent decisions;
  - findings needing review, approvals.
- **Client:**
  - progress (client-visible tasks only), open requests, missing documents;
  - remediations, published reports.

Declared limitations: `email_unavailable`, and `contested_means_needs_review`. There
is no formal contestation workflow: "contested" counts findings waiting for a
reviewer decision.

## 3. Database (revision `0012`)

**New tables:**
- `audit_team_events`
- `calendar_events`, `calendar_event_attendees`, `calendar_event_history`
- `audit_tasks`, `audit_task_events`
- `document_requests`, `document_request_events`
- `operation_files`
- `conversations`, `messages`, `message_receipts`
- `remediation_events`

**New columns:**
- `audit_team_members`: responsibilities, domains, `starts_on`, `ends_on`, status,
  `status_reason`, `status_changed_at`, `status_changed_by_user_id`;
- `notifications`: `email_status`, `email_error`, `email_updated_at`;
- `remediations`: `lifecycle_status`, measure, owner, `retest_requested_at`,
  `overdue_notified_on`.

**Integrity:**
- Constraints: foreign keys, CHECKs on statuses and periods, unique keys (request
  number, idempotency keys, receipts, conversation subject).
- Indexes for every list filter: status, assignee, due date, audit, start/end.
- Existing remediations get a lifecycle status derived from their Sprint 05 status.

**Migration checks:**

| Check | Result |
|---|---|
| upgrade → downgrade → upgrade on a scratch database | **PASS** |
| `alembic check` (models = migrations) | **PASS** |
| existing `test_migration_downgrade_and_upgrade` (down to 0006 and back to head) | **PASS** |

**PostgreSQL roles:** no existing role was changed. Only `TABLE_CLASSES` gained the
new tables (APPEND_ONLY / NO_DELETE / DML). `test_db_roles` checks:
- every table is classified;
- the runtime role cannot UPDATE or DELETE history.

Grants are applied after the migration, as before (`app.cli db-grants`). The
downgrade/upgrade test now re-applies them, as the deployment does.

## 4. API (all under `/api/v1`)

**Team:**
- `GET /audits/{id}/team/history`
- `POST /audits/{id}/team/{member}/status`
- `PATCH /audits/{id}/team/{member}`, which now also takes responsibilities, domains
  and period.

**Calendar:**
- `GET|POST /audits/{id}/calendar`
- `PATCH /audits/{id}/calendar/{event}`
- `POST /audits/{id}/calendar/{event}/cancel`
- `GET /audits/{id}/calendar/{event}/history`
- `GET /calendar?from&to&audit_id&client_id&user_id&include_cancelled`

**Tasks:**
- `GET /audits/{id}/tasks?status&assignee_id&priority&q&overdue&page&page_size`
- `POST /audits/{id}/tasks`
- `PATCH /audits/{id}/tasks/{task}`
- `POST /audits/{id}/tasks/{task}/transition`
- `GET /audits/{id}/tasks/{task}/history`
- `GET /tasks/mine`

**Requests:**
- `GET|POST /audits/{id}/requests`
- `GET /audits/{id}/requests/{req}`
- `POST /audits/{id}/requests/{req}/files`
- `POST /audits/{id}/requests/{req}/respond`, `.../review`, `.../decide`, `.../reopen`
- `GET /audits/{id}/requests/{req}/history`
- `GET /audits/{id}/requests/{req}/files/{file}/download`

**Remediation:**
- `GET /audits/{id}/vulnerabilities/{match}/remediation/lifecycle`
- `POST .../remediation/plan` (client)
- `POST .../remediation/request-retest` (auditor)

**Conversations:**
- `GET|POST /audits/{id}/conversations`
- `GET|POST /audits/{id}/conversations/{c}/messages`
- `POST /audits/{id}/conversations/{c}/attachments`
- `GET /audits/{id}/conversations/{c}/attachments/{f}/download`
- `POST /audits/{id}/conversations/{c}/messages/{m}/receipts`

**Notifications and dashboards:**
- `GET /notifications/email-delivery`
- `GET /dashboards/platform|lead|reviewer|client`

**Audit detail:** `permissions` gains UI hints: `manage_tasks`, `work_tasks`,
`manage_calendar`, `manage_requests`, `respond_requests`, `post_messages`,
`remediate`.

**Web proxy:** it now forwards the `Idempotency-Key` header (allow-list).

## 5. Web UI (Next.js, existing components, RO/EN)

- `/app/audits/[id]/operations?tab=tasks|calendar|requests|messages`:
  - task board with server-side filters, search and pagination;
  - calendar with time-zone-explicit forms, rescheduling and cancellation;
  - client requests with secure upload, response, review, decision and reopening;
  - conversations with attachments and acknowledgements.
- `/app/audits/[id]/team`: the team operations card (details, domains, period,
  suspend / withdraw / reinstate with a reason) and the team history.
- Vulnerability detail: the remediation lifecycle card (plan, request retest,
  history).
- `/app/calendar`: general, mine, per auditor and per client views.
- `/app/operations`: role dashboards.
- Navigation: "Operations dashboard" and "Calendar". The audit tab bar gains
  "Operations".
- States: loading, error and empty states; forms validated on the client and again
  on the server; confirmations for destructive actions (cancel, reject, withdraw).
- Accessibility: labelled controls, `aria-expanded`, `aria-current`, `role=status`
  and `role=alert`.
- Client text is always rendered as text, never as HTML.
- No parallel design system: only `@/components/ui`.

## 6. Tests

**Backend** (pytest, real PostgreSQL, runtime role):

`tests/test_operations.py` (22 tests; names in the file) covers:
- **team:** status, history, client refusal, future assignment, append-only history;
- **tasks:** workflow, idempotency, filters, client visibility, links;
- **calendar:** time zone, overlap, rescheduling, cancellation, visibility,
  one-time reminders;
- **requests:**
  - the full cycle, infected uploads, clarifications, expiry;
  - stored XSS kept verbatim;
  - tenant isolation and IDOR;
- **e-mail:** unavailable without SMTP, budget and dedupe;
- **conversations:** RBAC, immutability, receipts, attachment AV;
- **remediation lifecycle:**
  - reviewer notified;
  - failed retest and accepted risk;
  - overdue;
- **dashboards:** role and tenant scope.

`tests/test_operations_concurrency.py` (committed data, real threads, CI concurrency
job) covers:
- 6 simultaneous overlapping bookings, exactly one wins;
- 6 simultaneous transitions with the same version, exactly one wins;
- 6 simultaneous request creations get distinct numbers 1..6;
- 6 simultaneous retries with one idempotency key store one message.

Existing suites are unchanged, except for one strengthened check: the downgrade test
re-applies the grants.

**Frontend** (Vitest):
- `tests/unit/operations.test.ts`:
  - status rules, time zones (summer and winter, DST);
  - validations and idempotency key format;
  - translation coverage of every status, kind, domain and notification.
- `tests/unit/operations-components.test.tsx`: components rendered with next-intl.
  - **TaskBoard:** permissions, worker-only-own-task, RO empty state;
  - **RequestsPanel:** upload and response only while answerable, no download before
    a clean scan, client text escaped, review decisions;
  - **RemediationLifecycle:** the client cannot request a retest or verify;
  - **TeamOperations:** read-only for clients.

**E2E** (Playwright, real stack, synthetic data):
- `tests/e2e/operations.spec.ts`, 8 scenarios:
  - team assignment, suspension and reinstatement with history (a suspended auditor
    is refused);
  - the client cannot change the team;
  - a task created, assigned and moved by its assignee, with history;
  - a calendar event with an explicit time zone, an overlap refused, and the client
    seeing the engagement meeting;
  - a document request answered by the client (AV-scanned PDF plus text, a script
    shown as text) and accepted by the lead;
  - a conversation with acknowledgement;
  - role dashboards in RO and EN;
  - another organisation gets 404 in the UI and the API.
- `tests/e2e/vuln.spec.ts` (Sprint 05, strengthened):
  - finding → remediation → client declaration (lifecycle IMPLEMENTED, no retest
    action for the client) → evidence-based retest (lifecycle VERIFIED) → closure.
- `tests/e2e/reports.spec.ts` (Sprint 06): report four-eyes approval and publication.

## 7. Security re-verification

| Threat | Where it is tested | Result |
|---|---|---|
| Cross-tenant access | `test_requests_are_tenant_isolated`, `test_calendar_visibility_by_role_and_tenant`, `test_conversations_rbac_immutability_and_receipts`, E2E "another organisation gets 404" | **PASS** |
| Privilege escalation | client team change → 403; `task:work` only on own tasks; reviewer ≠ lead; client cannot reach VERIFIED | **PASS** |
| IDOR | request / file / message ids of another audit → 404 | **PASS** |
| Malicious upload | EICAR → infected, download 410, cannot be attached or accepted; type from content | **PASS** |
| XSS | stored verbatim, rendered as text (unit test and E2E) | **PASS** |
| Race conditions | `test_operations_concurrency.py` (4 tests) | **PASS** |
| Access after revocation | a suspended member loses the team rights at once (API test and E2E) | **PASS** |
| CSRF / rate limits | existing middleware; every new router has `WriteLimit`, uploads `UploadLimit`, downloads `DownloadLimit` | **PASS** (existing tests) |
| Background tasks | maintenance and scan tasks run as the worker role, take no user input and use only ids from the database | **PASS** (code review and tests) |
| Technical operations on assets | Sprint 07 adds none; the authorization gate and scope checks are unchanged | **PASS** (unchanged suites) |

## 8. Limitations (declared)

- No formal contestation workflow for findings. "Contested" on the reviewer dashboard
  counts findings waiting for review.
- Organisation-level read access remains after a team suspension. A provider auditor
  with org-level `audit:read` can still read the audit, but loses every team-gated
  right (tasks, calendar, requests, messages, findings). This is the access model
  since Sprint 03.
- E-mail delivery is `unavailable` in every environment without SMTP (development,
  CI, the pilot without a real provider: R32). Notifications are in-app only there.
- No external calendar (ICS, CalDAV, Google or Microsoft). No push notifications.
- The global calendar's per-client and per-auditor filters take an id. There is no
  people or organisation picker yet.
- The request assignee on the client side is optional; the UI does not list client
  members (the provider cannot read the client's member list).
- No full-text search across conversations; message search is not implemented.
- Dashboards are computed on each request (no cache). This is fine at pilot volume
  and has not been measured at scale.

## 9. Non-regression

The full backend suite, unit tests, the E2E suites of Sprints 02–06 and CI cover:
- the authorization gate, local agent, scanner profiles, CVE intel, risk model;
- evidence provenance, report snapshots, four-eyes, signature validation, PDF/A;
- PostgreSQL role separation, backup and recovery.

Vault and the pilot were not touched. See the final report for the measured results.

## 10. Acceptance

- **Decision:** Sprint 07 was accepted by the product owner on 2026-12-23, after
  evaluating the final report.
- **State at acceptance:** commit `168e73e`, CI run 51407682254 all green.
- **Still open:** the declared limitations (§8) and risks R50–R53.
- **Not changed by this acceptance:**
  - the product is **not production-ready**;
  - Sprint 08 starts only on an explicit request.

## 11. Follow-up

The declared UI limitations of §8 were repaired in Sprint 07.1
(`docs/sprints/SPRINT_07_1.md`):
- the calendar filter pickers;
- client contacts as request assignees and meeting attendees;
- the conversation subject picker;
- one continuous E2E flow.

The other limitations remain.
