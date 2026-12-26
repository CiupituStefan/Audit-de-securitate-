# Sprint 12 — proposal: data retention, legal hold and controlled disposal (R64)

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `1e4f880` (Sprint 11 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The platform stores clients' sensitive files but cannot dispose of most of them, and
cannot protect a file needed in a dispute. Checked in the code for this proposal:

| Fact | Where |
|---|---|
| Four kinds of files get a `retain_until` date: authorization documents, operation files (requests, questionnaires, messages, contestations), library versions, vulnerability documents. **Only authorization documents are ever deleted** when it passes; the rest stay indefinitely | `services/lifecycle.py` (`purge_expired_documents`) |
| Technical evidence has no retention date at all | `models/technical.py` |
| There is no legal hold anywhere | no such model or field |
| The date counts from the scan of the upload, not from the end of the audit, with one global period for every kind and provider | `CA_DOCUMENT_RETENTION_DAYS` |
| On a **versioned** S3 bucket (which Object Lock requires) a delete without a version id only adds a delete marker: the content remains, while the record says "purged" | `services/storage.py` (`S3Storage.delete`) |
| The backup check does not cover operation files, library versions or vulnerability documents | `services/backup_verify.py` (`SOURCES`) |
| Notifications are never removed | `SECURITY.md`, known limitations |

This covers **R64** (open since Sprint 10) and goes further than its text, which only
mentions the library. It can be built and tested **entirely in the repository**.

The rule of the platform stays the same: **software computes and proposes; people
decide.** Deletion cannot be undone, so it needs two people.

## 2. Scope

### 2.1 Retention policy

- One policy per provider organisation, in **versions**: draft → approved → replaced.
  The author cannot approve their own version (four eyes); approved versions are frozen.
- A policy sets a period for each class of a **closed list**:
  - authorization documents;
  - files of requests, questionnaires, messages and contestations;
  - client library versions;
  - vulnerability documents;
  - technical evidence;
  - read notifications.
- Bounded periods, with a lower limit per class. The platform gives **no legal advice**:
  starting values are examples to be checked by a qualified person.
- Until a provider approves a policy, nothing new is deleted: today's behaviour stays.

### 2.2 When a file may be disposed of

- The period counts from the **end of the audit** (COMPLETED or CANCELLED). Audits get a
  closing date; existing ones are filled in from the audit log, or left empty (and so
  never eligible) when the log does not show it.
- A library version counts from the latest of: archived or replaced, and the end of the
  last audit it was shared with. The current version of an active document is never
  eligible.
- A file is eligible only when **all** of these hold: its period has ended, its own
  `retain_until` has passed, its audit is closed, and there is no legal hold. A policy
  can therefore never shorten a date already promised.
- Reports, signed reports, snapshots, the audit log and append-only histories are
  **never** eligible (Q4).

### 2.3 Legal hold

- `HLD-nnn` on one audit or on one client (all its audits and library documents with this
  provider), with a reason and an optional case reference.
- Placing a hold takes one provider administrator and applies at once. **Releasing it
  needs a second administrator.** Holds are never deleted.
- A hold blocks every deletion path, including the existing automatic job for
  authorization documents. It is checked again at the moment of deletion.

### 2.4 Controlled disposal

- A monthly job builds a **disposal list** (`DSP-nnn`): files, class, reason, dates. It
  deletes nothing.
- A provider administrator reviews it, may exclude items with a note, and submits it. A
  **different** administrator approves or rejects it.
- After approval a job deletes the content item by item, checking eligibility and holds
  again. A failure is recorded and retried; it never blocks the other items.
- The record stays: name, size, SHA-256, dates and who approved. Pages show "disposed on
  <date>" instead of a download.
- **Disposal record:** a downloadable list of what was deleted, with hashes, for the
  provider and the client. It states that copies in backups expire with the backup
  retention.
- Read notifications older than their period are removed automatically.

### 2.5 Storage and backups

- `S3Storage.delete` removes every version of the object, or reports "retained" when
  Object Lock refuses. A file is marked as disposed only once its content is gone.
- Tested in CI against SeaweedFS, the S3 server the storage tests already use, on a
  versioned bucket (what it does not support is tested with a stub, and said so). The
  production S3 provider remains to be checked at deployment.
- `backup_verify` covers all the file tables and ignores disposed files.

### 2.6 Dashboards, reminders and client view

- Provider administrator: lists waiting for review or approval, active holds, failed
  deletions; one reminder per list.
- The client administrator sees the periods that apply, files due within 90 days, the
  disposal records of their organisation, and that a hold exists (not its reason, Q5).
- Notifications: list ready, approval requested, disposed, hold placed or released.

### 2.7 Security

- New permissions: `retention:manage` and `retention:approve` (provider administrators),
  `retention:read` (client administrators, own organisation).
- Tenant isolation (404 outside); optimistic versions; idempotent jobs.
- Database rules: approver ≠ author, approved policies and executed lists frozen, events
  append-only.
- Concurrency tests in CI: a hold placed during a disposal wins; one execution per item.

### 2.8 Interface (RO/EN)

Provider: a "Retention" page (policy versions, holds, disposal lists); a hold badge on
the audit. Client: a "Retention" section in the portal.

### 2.9 Database and API

- Migration `0017`, reversible: policies, holds, disposal lists and items, events; audit
  closing date; `retain_until` and `purged_at` on technical evidence.
- The existing immutability triggers change only where a disposal mark needs it.
- Endpoints documented in `docs/API.md`.

### 2.10 Tests (synthetic data only)

- **Backend:** eligibility for each class and each blocking condition; hold on audit and
  client, on every deletion path; four eyes; nothing deleted without approval; hash and
  metadata kept; versioned bucket and Object Lock; failure and retry; closing-date
  backfill; backup check; isolation; the existing purge tests unchanged; concurrency.
- **Vitest:** periods, eligibility labels, components.
- **E2E:** policy approved by a second administrator; a hold removes files from a list;
  release needs a second person; a list is approved and run; the file shows "disposed";
  outsider 404.

### 2.11 Documentation

`SPRINT_12.md`, ARCHITECTURE, API, OPERATIONS (§4 and a new §32), SECURITY, DATABASE,
user guides RO/EN, risk register, roadmap, changelog.

## 3. Out of scope

- Legal advice, or periods presented as a legal requirement.
- Erasing or anonymising a person's data on request (needs a legal decision about the
  append-only audit log); exporting all data of a client.
- Deleting database history, reports or the WORM archive; editing backups.
- **Any deletion in the pilot.** The tests use only their own data.
- OIDC, SIEM export, R50, R55, R57, R60, Vault, SMTP, QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who sets the policy | one per provider organisation, approved by a second administrator (not per client contract) |
| Q2 | Starting periods, as editable examples | 10 years for authorization documents; 5 years for the other files and technical evidence; 1 year for read notifications |
| Q3 | Deletion | only from a list approved by a second administrator; the existing automatic job for authorization documents stays, but respects holds |
| Q4 | Reports, signed reports, audit log | never deleted by the platform |
| Q5 | What the client sees | that a hold exists and what was deleted, not the reason for the hold; the client cannot place a hold |
| Q6 | R50, R55, R57, R60 | unchanged |

A provider with a single administrator cannot approve a policy, a list or a release. This
is intended (two people), and will be recorded as a risk.

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated and nothing is deleted without two people, except the
  two automatic cases stated above (authorization documents, read notifications).
- A legal hold blocks every deletion path, also under concurrency. Shown by tests.
- A file marked as disposed no longer has readable content in any version of the object.
- Four eyes, isolation and server-side RBAC are proven by tests.
- History is append-only; the migration is reversible (deleted content is not recoverable
  by a downgrade, and the documentation says so).
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| OIDC single sign-on | valuable for larger clients; the final check needs a real identity provider. Good candidate for Sprint 13 |
| Cross-audit risk register (R60) | useful once clients have several audits; low risk score |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |
