# Sprint 11 — proposal: formal contestation of findings (R51)

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `eae79e4` (Sprint 10 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The client sees confirmed technical findings (Sprint 04) and confirmed vulnerability
matches (Sprint 05), and can report remediation progress (Sprint 07). It **cannot
formally disagree** with a finding. Today a disagreement goes into a comment or a
conversation, which records no grounds, no decision, no decider and no outcome. The
reviewer dashboard even carries the limitation `contested_means_needs_review`, because
"contested" has no meaning of its own. This is **R51**, open since Sprint 07.

A formal contestation workflow:
- closes R51;
- can be built and tested **entirely in the repository**, with no external service;
- reuses what exists: confirmed findings and matches, team roles with an independent
  reviewer, four eyes, AV-scanned attachments, the document library, notifications,
  dashboards, reminders and the report snapshot.

The rule of the platform stays the same: **a contestation is the client's position; a
human auditor decides.** Opening a contestation changes nothing in the finding.

## 2. Scope

### 2.1 Opening a contestation (client side)

- A client administrator (or the remediation owner) contests a **client-visible**
  item:
  - a technical finding in CONFIRMED / REMEDIATION_IN_PROGRESS / REOPENED;
  - a vulnerability match in CONFIRMED / RISK_ASSESSED / REMEDIATION_REQUIRED /
    REMEDIATION_IN_PROGRESS.
- **A contestation** (`CTS-nnn` per audit) has:
  - grounds: false positive, out of scope, compensating control, severity / priority
    too high, already fixed before the test, other;
  - a statement (bounded text), an optional proposed outcome (e.g. a lower severity);
  - evidence: AV-scanned uploads (existing pipeline) and / or shared library versions
    (Sprint 10).
- At most **one open contestation per item**; the audit must be open, and the item's
  report must not be approved yet (see Q4).
- The client may **withdraw** an open contestation (with a note).

### 2.2 Handling (provider side)

- Status: OPEN → RESPONDED → DECIDED (UPHELD / PARTIALLY_UPHELD / DISMISSED), or
  WITHDRAWN. Every step is recorded in an append-only history.
- **Response:** the audit team (lead, auditor, compliance specialist) writes a reasoned
  response, optionally asking the client for more evidence (the contestation goes back
  to the client once; the response due date restarts).
- **Decision (four eyes):** an **independent team reviewer** decides:
  - never the lead auditor;
  - never the person who confirmed the finding or match, or who wrote the response;
  - the database checks that the decider differs from the person who confirmed the item.

  A decision needs a reasoning text and is final at this level (no appeal, see Q3).
- **Applying the outcome:** UPHELD or PARTIALLY_UPHELD lists the change the reviewer
  decided, from a closed set:
  - reject the finding / mark the match a false positive;
  - change severity or priority;
  - mark the finding out of scope;
  - record the compensating control as an exception request (the existing four-eyes
    exception flow).

  The change is applied through the **existing** transitions and services, in the
  same transaction, recorded with the contestation id. DISMISSED changes nothing.
- While a contestation is open the item is marked "contested"; its remediation
  workflow continues (it is not paused, see Q5).

### 2.3 Deadlines and reminders

- A response due date (default 10 days after opening, Q2) and a decision due date
  (5 days after the response). The audit lead may extend either date once, with a
  note.
- `operations-maintenance` reminds the team before a response is due, the reviewer
  before a decision is due, and the lead when a date has passed (once per date).
- Nothing is decided automatically when a date passes.

### 2.4 Reports, dashboards and other modules

- Report snapshot gains `contestations`: reference, item, grounds, status, outcome
  and decision date, with the client statement and the reasoning as escaped text.
  Never the internal notes.
- Technical report template v2 (v1 plus a "Contestations" section) lists them; the
  executive summary gains only a count in its next version. Earlier versions are
  unchanged.
- **Report approval** is refused while the audit has an open contestation (Q4).
- Dashboards:
  - the reviewer gets "contestations to decide", which **replaces** the
    `contested_means_needs_review` limitation;
  - the lead gets "contestations to answer" and "overdue";
  - the client gets "my open contestations".
- Risk register (Sprint 09): a risk whose source is a contested item shows a
  "contested" badge. Its level does not change.
- Notifications: opened, responded, more evidence requested, decided, withdrawn,
  reminders.

### 2.5 Security

- Tenant isolation (404 outside); server-side RBAC with new permissions:
  - `finding:contest` (client administrator, remediation owner);
  - `finding:contest_respond` (provider, team-gated);
  - `finding:contest_decide` (team reviewer only, like `risk:approve`).
- The client never sees internal notes, the response draft, or who on the team wrote
  the response (only "the audit team").
- Attachments: real type, size limits, quarantine, mandatory scan, safe download
  headers. Text is rendered as text and escaped in reports.
- Optimistic versions, `Idempotency-Key` on opening, concurrency tests in CI (one open
  contestation per item, one decision).

### 2.6 Interface (RO/EN)

- Client: a "Contest" action on the finding and vulnerability pages (grounds,
  statement, evidence from an upload or the library); a list of the audit's
  contestations; withdraw; reply with more evidence.
- Provider: an audit tab "Contestations" (queue with due dates, response, request for
  evidence, decision form with the closed set of outcomes, history); a "contested"
  badge on findings, vulnerabilities and risks.
- Dashboard labels.

### 2.7 Database and API

- Migration `0016`, tables only (contestations, evidence, events); reversible.
- Endpoints documented in `docs/API.md`.

### 2.8 Tests (synthetic data only)

- **Backend:**
  - opening rules (visibility, statuses, one open per item, closed audit, approved
    report);
  - withdrawal; response and evidence round trip;
  - four eyes: the lead, the confirmer and the responder are refused;
  - each outcome applied through the existing transitions;
  - DISMISSED changes nothing;
  - opening changes nothing (tested on the finding, the match, the risk and the
    compliance assessments);
  - report blocked while open; snapshot and escaping;
  - deadlines and reminders; dashboards (the limitation is gone);
  - isolation and permissions; idempotency;
  - concurrency (in CI).
- **Vitest:** grounds, outcome and deadline helpers; components.
- **E2E:**
  - the client contests a confirmed finding with a hostile statement and a library
    document;
  - the lead responds;
  - the lead cannot decide; the reviewer upholds it, lowering the severity;
  - a second contestation is dismissed;
  - report approval is refused while one is open;
  - outsider 404.

### 2.9 Documentation

- New: `docs/sprints/SPRINT_11.md`.
- Updated:
  - ARCHITECTURE, API, OPERATIONS (§31), SECURITY;
  - user guides RO/EN;
  - risk register (R51 closed or narrowed, new entries);
  - roadmap (module 11) and changelog.

## 3. Out of scope

- An appeal to a second level, or arbitration outside the platform.
- Contesting compliance assessments, risk ratings or questionnaire reviews (findings
  and vulnerability matches only).
- Legal effect of a decision (the platform records it; contract terms decide its
  weight).
- R50 (read after suspension), OIDC, SIEM export, AI analysis, Vault, the pilot, the
  custody ceremony, SMTP, QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who may contest | client administrators and the remediation owner of the item (not every client user) |
| Q2 | Deadlines | response within 10 days, decision within 5 days after the response; one extension each by the lead; nothing automatic when a date passes |
| Q3 | Who decides, and appeal | an independent team reviewer (not the lead, the confirmer or the responder); no appeal within the platform |
| Q4 | Effect on reports | report approval is refused while the audit has an open contestation; contestations are listed in the new template versions |
| Q5 | Effect on remediation | remediation continues during a contestation (no pause); an upheld outcome is applied through the existing transitions |
| Q6 | R50, R55, R57, R60 | unchanged |

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated in the existing audit, client portal and reports.
- Opening a contestation never changes a finding, a match, a risk or a compliance
  assessment; only a reviewer's decision does, through the existing transitions.
  Shown by tests.
- Four eyes, isolation and server-side RBAC are proven by tests.
- History is append-only; the migration is reversible.
- All existing tests pass. Any pinned template version is updated transparently,
  never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.
