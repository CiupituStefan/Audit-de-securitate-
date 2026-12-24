# Sprint 08 — proposal: questionnaires and evidence feeding compliance

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `6c9c6e5` (Sprint 07.1), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The next phase of the roadmap that can be built and tested **entirely in the
repository** is Phase 4 (questionnaires and documents). It connects to Phase 5
(compliance). The other open phases depend on something outside:
- OIDC needs a real identity provider.
- AI document analysis needs a model provider and its credentials.
- A qualified signature needs a QTSP.
- E-mail needs a real SMTP provider.

Today the compliance assessment (Sprint 06) is filled in by the auditor from nothing.
The client has no structured way to describe its controls. Document requests
(Sprint 07) are free-form. This sprint adds the missing structured input. The rule of
the platform stays the same: **client answers inform the auditor, never decide.**

## 2. Scope

### 2.1 Questionnaire templates (provider side)

- A template belongs to a provider organisation. It is versioned: a published version is
  frozen, and any change creates a new version.
- **Content:** sections and questions, in RO and EN.
- **Question types:**
  - yes / no / not applicable;
  - single choice, multiple choice;
  - short and long text;
  - number;
  - date;
  - file evidence required.
- **Conditional logic:** show a question only when an earlier answer matches. The
  conditions are a validated, non-executable expression list, never code. Cycles and
  references to later questions are refused.
- **Mapping to compliance:** a question may reference control identifiers from the
  versioned catalogue (`iso_27001` A.5.15, `nis2` Art. 21(2)(j), …). Only identifiers are
  stored. **No text of a licensed standard is reproduced**, the same rule as the
  Sprint 06 catalogue.
- **Starter template:** one synthetic template written for this project, about access
  control, backups, incident handling and MFA. It is marked as an example and contains
  no copied standard text.

### 2.2 Questionnaire in an audit

- The lead sends a published template version to the audit. The audit keeps a
  reference to that exact version, so later edits of the template change nothing.
- **Due date and client contacts** as in Sprint 07. Reminders and overdue notices go
  through the existing maintenance task.
- **Statuses:** DRAFT → SENT → IN_PROGRESS → SUBMITTED → UNDER_REVIEW → COMPLETED. A
  questionnaire can also be RETURNED (more information needed) or CANCELLED.

### 2.3 Client completion

- Answers are saved per question, with optimistic versioning (409 on conflict between
  two client users).
- Answers are validated on the server against the question type and the conditional
  logic. Hidden questions are not required, and their answers are not accepted.
- Evidence files use the Sprint 07 pipeline: antivirus scan, real type, SHA-256,
  versions.
- Submission:
  - all visible required questions must be answered;
  - after submission the answers are read-only for the client until the auditor
    returns the questionnaire;
  - every change before submission is kept in an append-only history.

### 2.4 Auditor review

Each answer gets a review: accepted / clarification needed / not verifiable.

- "Clarification needed" can open a Sprint 07 document request linked to the question.
- **The auditor's compliance assessment stays a separate, explicit decision.** The
  assessment form of a control shows the answers and evidence mapped to it. The status
  is never set automatically: a "yes" from the client does not make a control compliant.

### 2.5 Report and dashboards

- The report snapshot gets a section "information provided by the client". It is kept
  apart from verified evidence, as the Sprint 06 separation requires.
- Dashboards:
  - lead: open questionnaires, overdue questionnaires, answers to review;
  - client: questionnaires to fill in.

### 2.6 Security (re-verified)

- Tenant isolation (404 outside the engagement) and server-side RBAC:
  - new permissions `questionnaire:manage` (provider) and `questionnaire:answer` (client);
  - team-gated, as in Sprint 07.
- The conditional logic is evaluated by a small interpreter over a closed grammar. No
  `eval`; depth and size limits apply.
- XSS in questions and answers is rendered as text. Uploads are AV-scanned. CSRF, rate
  limits and the idempotency key apply.
- History is append-only (grants + trigger), as in the earlier sprints. There is no
  delete, only cancellation.

### 2.7 UI

- Template editor:
  - sections, questions, types, conditions, control mapping;
  - preview in RO and EN;
  - publish with a confirmation.
- Client form:
  - progress per section;
  - conditional questions shown and hidden live;
  - validation messages from the server;
  - evidence upload.
- Auditor review screen with per-answer decisions. The compliance form shows the linked
  answers.
- Existing components and design system only; RO/EN; loading, error and empty states.

### 2.8 Database and API

- One reversible Alembic migration (`0013`):
  - templates, template versions, sections, questions, conditions, control mappings;
  - audit questionnaires, answers, answer events, reviews.
- PostgreSQL roles unchanged; the new tables are classified in `app/db/roles.py`.
- Endpoints under `/questionnaire-templates` and `/audits/{id}/questionnaires`,
  documented in `docs/API.md`.

### 2.9 Tests (synthetic data only)

- **Backend:**
  - template versioning and freezing;
  - condition grammar: valid, invalid, cycles, limits;
  - answer validation by type and visibility;
  - concurrency on answers;
  - submission and return rules;
  - review rules, and no automatic compliance status;
  - isolation and IDOR;
  - XSS stored verbatim;
  - AV on evidence;
  - append-only history.
- **Vitest:** the condition evaluator (the same cases as the server) and the form
  components.
- **E2E:**
  1. the lead builds and publishes a template and sends it to an audit;
  2. the client fills it in, with conditional questions and an evidence upload, and
     submits;
  3. the auditor asks for a clarification, the client answers, and the auditor accepts;
  4. the compliance assessment shows the answers, and its status is set by the auditor;
  5. the report shows the client-provided section;
  6. another tenant gets 404.

### 2.10 Documentation

- New: `docs/sprints/SPRINT_08.md`.
- Updated: ARCHITECTURE, API, OPERATIONS, SECURITY, user guides RO/EN, risk register,
  roadmap and changelog.

## 3. Out of scope

- AI assistance in questionnaires (Phase 7, needs a model provider).
- Importing the text of licensed standards (ISO/IEC, CIS): identifiers only.
- An organisational risk register (Phase 5, proposed for Sprint 09).
- Vault, the pilot, the custody ceremony, QTSP, SMTP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who may author and publish templates | provider organisation administrator and lead auditor |
| Q2 | Starter template | one synthetic template written for the project (no standard text) |
| Q3 | Do you want your own question bank imported instead of the starter | no, unless provided |
| Q4 | Include R51 (formal finding contestation) in this sprint | no: a separate decision and sprint |
| Q5 | R50 (read access after team suspension) | unchanged until decided |

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated in the existing audit.
- Isolation and server-side RBAC are proven by tests.
- No automatic compliance status, demonstrated by tests.
- Complete append-only history; the migration is reversible.
- All existing tests pass, unchanged; Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.
