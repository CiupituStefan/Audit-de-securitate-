# Sprint 09 — proposal: organisational risk register

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `6b5da6b` (Sprint 08 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The last part of Phase 5 (compliance and risk) is the **organisational risk register**
(likelihood × impact). It is the only open roadmap phase that can be built and tested
**entirely in the repository**. The others need something outside:
- OIDC needs a real identity provider.
- AI document analysis (Phase 7) needs a model provider and its credentials.
- A qualified signature needs a QTSP; e-mail needs a real SMTP provider.

Today the platform holds the inputs of a risk register but not the register itself:
- technical risk per vulnerability (Sprint 05, model v2);
- compliance gaps per control (Sprint 06);
- client-declared information (Sprint 08 questionnaires);
- remediation and accepted risk (Sprint 05, 07).

An audit report can list them, but nothing states the organisation's **business
risks**: what can happen, how likely, how bad, who owns it, and what is being done.

The rule of the platform stays the same: **sources inform the auditor, never decide.**
No risk is created, scored or closed automatically.

## 2. Scope

### 2.1 Methodology (provider side, versioned)

- A **risk methodology** belongs to a provider organisation and is versioned like a
  questionnaire template: DRAFT → PUBLISHED (frozen, SHA-256, DB trigger) → RETIRED.
- **Content, RO/EN:**
  - a likelihood scale and an impact scale (3–5 levels each, with a label and a
    description per level);
  - the matrix: a risk level (low / medium / high / critical) for every
    likelihood × impact cell;
  - impact categories (for example operational, financial, legal / regulatory,
    reputational, personal data);
  - an acceptance threshold: the highest level a risk owner may accept without the
    four-eyes approval.
- **Starter methodology:** one synthetic 5 × 5 methodology written for this project,
  labelled as an example to adapt. It cites no standard's text (ISO/IEC 27005 and
  31000 are referenced by name only).

### 2.2 Risk register in an audit

- A register belongs to an audit and is created from one published methodology
  version; the version is frozen in the register.
- **A risk** (`RSK-nnn`) has:
  - title and description (threat, vulnerability, consequence);
  - affected assets (from the approved scope) and impact categories;
  - **inherent** likelihood and impact, with the level read from the matrix;
  - existing controls (free text, plus links to compliance controls);
  - **residual** likelihood and impact after the treatment;
  - owner (a client contact), treatment (mitigate / transfer / avoid / accept), due
    date, status (IDENTIFIED → ASSESSED → TREATMENT_PLANNED → IN_TREATMENT →
    MONITORED / ACCEPTED / CLOSED).
- **Sources** (links only, never automatic): a risk may cite confirmed
  vulnerabilities, compliance assessments (NON_COMPLIANT / PARTIAL), reviewed
  questionnaire answers and remediations. A source only shows the auditor evidence;
  it never sets likelihood, impact or status.
- **Suggestions:** the auditor may open "Possible risks" — a list of confirmed critical
  or high vulnerabilities and non-compliant controls without a linked risk. Nothing is
  created until the auditor creates the risk.
- **Acceptance:** accepting a residual level above the methodology threshold needs the
  four-eyes approval (an independent reviewer of the team, as for exceptions in
  Sprint 05). The client owner records the acceptance; the auditor cannot accept on the
  client's behalf.
- Every change is recorded in an append-only history (who, when, before → after,
  reason). Assessments are versioned; a re-assessment never overwrites.

### 2.3 Client side

- The client sees the register once the auditor shares it (draft risks stay internal).
- The owner may comment, propose a treatment plan and record progress; a proposal is
  reviewed by the auditor before it changes the risk.
- The client never sees internal notes, suggestions or unconfirmed sources.

### 2.4 Report and dashboards

- New report template ("risk register", RO/EN, HTML and PDF/A) and a risk section in
  the existing compliance report (template v3; v1 and v2 unchanged).
- The heat map (inherent and residual) and the list by level, owner and due date.
- Dashboards: open risks by level, treatments overdue, acceptances waiting for approval.
- Reminders for treatment due dates in `operations-maintenance`.

### 2.5 Security (re-verified)

- `load_audit_access` (404 outside the tenant); new permissions `risk:manage` (provider,
  team-gated), `risk:approve` (independent reviewer), `risk:respond` (client).
- Four-eyes: the person who proposed an acceptance cannot approve it.
- Frozen methodology versions (service and trigger); append-only history and source
  links; optimistic versions on every write; `Idempotency-Key` on creation.
- Text stored verbatim and rendered as text; no automatic scoring from sources, proven
  by tests.

### 2.6 UI (RO/EN)

- `/app/risk-methodologies`: library and editor (scales, matrix, categories, threshold,
  preview of the heat map).
- Audit tab "Risks": register, risk form, sources picker, "Possible risks", heat map,
  history; client view with owner actions.
- Dashboards and notification labels.

### 2.7 Database and API

- Migration `0014`, tables only; reversible.
- Endpoints documented in `docs/API.md`.

### 2.8 Tests (synthetic data only)

- **Backend:** matrix validation and lookup; methodology freeze and trigger; full cycle
  (identify, assess, plan, treat, accept with four-eyes, close); sources never change a
  risk; isolation and permissions; idempotency; concurrency (in CI); report snapshot
  and escaping; reminders.
- **Vitest:** matrix lookup (same cases as the server), heat map and form components.
- **E2E:** methodology from the starter → publish; register in an audit; risk from a
  confirmed vulnerability source; client owner proposes a treatment; acceptance above
  the threshold refused without the reviewer, then approved; report with the heat map;
  outsider 404.

### 2.9 Documentation

- New: `docs/sprints/SPRINT_09.md`.
- Updated: ARCHITECTURE, API, OPERATIONS, SECURITY, user guides RO/EN, risk register,
  roadmap and changelog.

## 3. Out of scope

- Quantitative risk analysis (monetary loss, Monte Carlo).
- Automatic risk creation or scoring from vulnerabilities, compliance or answers.
- A risk register that spans audits (one per audit in this sprint).
- AI assistance (Phase 7), OIDC, SIEM export.
- Vault, the pilot, the custody ceremony, QTSP, SMTP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who may author and publish methodologies | provider organisation administrator and lead auditor (as for questionnaires) |
| Q2 | Starter methodology | one synthetic 5 × 5 methodology written for the project |
| Q3 | Who may accept a residual risk | the client owner, with four-eyes reviewer approval above the threshold |
| Q4 | One register per audit, or a register per client across audits | one per audit (cross-audit later) |
| Q5 | R50, R51, R55 | unchanged |

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated in the existing audit.
- Isolation, server-side RBAC and four-eyes acceptance are proven by tests.
- No automatic risk creation, scoring or closure, demonstrated by tests.
- Complete append-only history; the migration is reversible.
- All existing tests pass, unchanged; Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.
