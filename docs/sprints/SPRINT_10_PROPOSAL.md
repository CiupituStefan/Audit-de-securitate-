# Sprint 10 — proposal: client document library and evidence reuse

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `8159fdf` (Sprint 09 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Module 8 (document management) is still 🟡. Today a client document exists only inside
one audit, as a request answer (Sprint 07) or a questionnaire file answer (Sprint 08).
Each new audit asks the client again for the same policies, procedures and
certificates, and nothing records which version an audit relied on.

A **document library per client organisation** closes that gap, and it can be built and
tested **entirely in the repository**: it reuses the existing pipeline (real type, size,
SHA-256, quarantine, ClamAV scan, encrypted tenant-prefixed S3, safe downloads). The
other open items still need something outside:
- OIDC needs a real identity provider.
- AI document analysis (Phase 7) needs a model provider.
- A qualified signature needs a QTSP; e-mail needs an SMTP provider.

The rule of the platform stays the same: **a document informs the auditor, it never
decides.** Linking a document sets no compliance status, risk level or verdict.

## 2. Scope

### 2.1 Library (client side)

- A library belongs to a **client organisation**. It holds documents, each with
  versions.
- **A document** (`DOC-nnn`) has:
  - title, description and type (policy, procedure, plan, certificate, contract,
    report, record, other);
  - classification: public / internal / confidential / restricted;
  - owner (a client member), tags, an optional review date and an optional expiry
    date (for example a certificate);
  - status: DRAFT → ACTIVE → SUPERSEDED / ARCHIVED.
- **A version** is an uploaded file through the existing pipeline. It counts only
  once its scan is clean.
  - A version is immutable once uploaded: SHA-256, size, type, uploader and time.
  - A new version supersedes the previous one; earlier versions are kept.
  - A version is never edited or deleted from the application; only an archived
    document can be hidden from lists.
- **History:** every change is recorded append-only (events table, grants and
  trigger).

### 2.2 Sharing with an audit

- A client administrator (or the document owner) **shares a document version with an
  audit** of a provider linked to the organisation. The share freezes that version: a
  later version does not change what the audit relied on. A newer version can be
  shared explicitly.
- The provider sees **only shared versions**, never the rest of the library, and only
  within the audit (404 otherwise).
- **Restricted** documents need a second client administrator to approve the share
  (four eyes); the other classifications are shared at once.
- A share can be revoked by the client before the audit is closed. A revoked share
  stays in the history, and evidence already frozen in an issued report is unchanged.
- **Reuse in an audit:** when the client answers a document request (Sprint 07) or a
  file question (Sprint 08), they may pick a library version instead of uploading
  again; the answer then references that version.

### 2.3 Use by the audit team

- The audit team links a shared version as evidence to:
  - a compliance assessment (Sprint 06);
  - a finding or a vulnerability remediation (Sprint 05, 07);
  - a risk, as a new source kind `document` (Sprint 09).
- A link is information only: it changes nothing in the target. Tested.
- The auditor records a **review** per shared version: accepted / outdated /
  insufficient, with a note (an internal note is never shown to the client).

### 2.4 Reminders, dashboards and reports

- Reminders to the owner when a review date or an expiry date is near (once per date,
  in the existing `operations-maintenance` task), and when a shared version expires
  during an audit (to the lead).
- Dashboards: for the client, documents to review, expiring and pending share
  approvals; for the lead, shared documents to review.
- Report snapshot gains `documents_relied_on` (title, version, SHA-256, share date,
  review status; never file content). Compliance template v4 and risk-register
  template v2 list them; earlier versions are unchanged.

### 2.5 Security

- Tenant isolation (404 outside), server-side RBAC, permissions
  `document:manage` (client), `document:share` (client administrator, owner),
  `document:review` (provider, team-gated).
- Classification enforced on the server: restricted files are downloadable only by
  the users the share names (the lead and the reviewer by default), with an audit-log
  entry for each download.
- File handling unchanged: real type, size limits, quarantine, mandatory scan, safe
  download headers; text rendered as text and escaped in reports.
- Optimistic versions, `Idempotency-Key` on creation, concurrency tests in CI.

### 2.6 Interface (RO/EN)

- Client: "Documents" menu (library, document page with versions, history, shares,
  upload, share with an audit, approve a restricted share).
- Provider: the audit tab "Documents" (shared versions, review, links), and the
  "choose from library" option in request and questionnaire answers.

### 2.7 Database and API

- Migration `0015`, tables only; reversible.
- Endpoints documented in `docs/API.md`.

### 2.8 Tests (synthetic data only)

- **Backend:** document and version lifecycle; immutability (service and trigger);
  scan gate; sharing freezes the version; restricted four eyes; revocation; provider
  sees only shared versions; reuse in requests and questionnaires; links change
  nothing; reviews; reminders and dashboards; report snapshot and escaping; isolation
  and permissions; idempotency; concurrency (in CI).
- **Vitest:** classification and status helpers, components.
- **E2E:** client uploads a policy, adds a version, shares it with an audit; the lead
  reviews it and links it to a compliance control (the status does not change); a
  restricted share is refused without the second administrator, then approved; the
  client answers a request from the library; outsider 404.

### 2.9 Documentation

- New: `docs/sprints/SPRINT_10.md`.
- Updated: ARCHITECTURE, API, OPERATIONS, SECURITY, user guides RO/EN, risk register,
  roadmap and changelog.

## 3. Out of scope

- Reading or analysing document content (AI, Phase 7), OCR, full-text search.
- Online editing of documents, e-signature of documents (QTSP, R24).
- A provider-side document library (templates for clients).
- Questionnaire and methodology import / export.
- OIDC, SIEM export, Vault, the pilot, the custody ceremony, SMTP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who may upload and manage library documents | client organisation administrators and client users; sharing by administrators and the document owner |
| Q2 | Four eyes for sharing | only for **restricted** documents (a second client administrator) |
| Q3 | What the provider sees | only versions shared with the audit, frozen at share time |
| Q4 | Can a version be deleted | no; documents are archived (deletion stays an operator retention task, as today) |
| Q5 | Reuse in requests and questionnaires | yes, a library version may answer a request or a file question |
| Q6 | R50, R51, R55, R57 | unchanged |

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated in the existing client portal and audit.
- Isolation, server-side RBAC, classification and four-eyes sharing are proven by
  tests.
- A document never sets a compliance status, a risk level or the verdict, shown by
  tests.
- Versions are immutable; history is append-only; the migration is reversible.
- All existing tests pass, unchanged; Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.
