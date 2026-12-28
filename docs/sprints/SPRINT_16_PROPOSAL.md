# Sprint 16 — proposal: following findings and vulnerabilities after an audit

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `000c760` (Sprint 15 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Since Sprint 14 a client's risks are followed from one audit to the next. The technical
problems behind them are not. Checked for this proposal, in the code and with a throw-away
test on a completed audit:

| Fact | Where |
|---|---|
| **Defect.** After an audit is completed, its team can still change a technical finding. In the test a confirmed finding was rejected and its severity lowered (200), and it disappeared from the client's page. The approved report keeps the truth, but the audit's record no longer matches it. The same change to a vulnerability is refused (409) | `review_finding` in `api/routes/technical.py` never looks at the audit's status |
| An audit can be completed with confirmed problems still open, and nobody is told. The list shown before completion has only risks | `before_completion` in `services/risks/following.py` |
| A technical finding has no owner, no due date and no way for the client to say it was fixed. Only vulnerabilities (CVE) have them | `technical_findings`; `remediations` belongs to vulnerabilities |
| A vulnerability can still be worked on after completion, but only in the old audit and only its own team can verify the fix. A new audit, by the same firm or another, starts from zero | `workflow.py`; matches and findings are unique per audit |
| When a CVE enters the list of exploited vulnerabilities (KEV), matches in completed audits are marked "needs review". There no decision can be taken any more, and the client is not told | `_flag_matches` in `services/vuln/feeds.py`; `vuln.audit_closed` |
| A client with several audits has no single list of what it still has to fix | no such endpoint |

It needs no external service and can be built and tested entirely in the repository.

### The main risks, and how the design answers them

- **A client could make a problem disappear by saying it is fixed.** It only declares.
  "Verified" is written by an audit team, with evidence.
- **One audit firm could see another's work.** As in Sprint 14, nothing reaches another firm
  without the client's explicit decision.
- **"Not found again" could be read as "fixed".** A scan that does not see a problem closes
  nothing.

## 2. Scope

### 2.1 A completed audit does not change

- The finding defect is repaired: after completion or cancellation a finding cannot be
  reviewed, and the page no longer offers it.
- Every write endpoint inside an audit is checked. A test fails if one works on a completed
  audit and is not on a short, justified list (for example remediation, which is meant to
  continue).

### 2.2 The client's list "To fix"

- One list per client organisation, numbered `REM-nnn`, owned by the client, for technical
  findings and vulnerabilities together.
- When an audit is completed, its **confirmed problems that are not verified as fixed** enter
  the list, in the same transaction, with severity or priority, asset, recommendation, owner
  and due date where they exist. Unconfirmed and rejected ones stay out.
- Problems of audits completed before this sprint are brought in by a client administrator,
  audit by audit.
- **The same problem is one entry.** It is recognised only when it is identical: the same
  asset and rule, or the same asset, product and CVE. Similar ones are never merged by the
  platform. Only the client sees that another audit had found it.

### 2.3 Work between audits

- Every entry can have an owner, a plan and a due date, findings included. The owner records
  progress, proposes another date and declares the fix, with a note and scanned files.
- "Fixed" is shown as **declared by the client, not verified**. The severity cannot be
  changed.
- For vulnerabilities, today's page in the completed audit keeps working. It writes to the
  same record, so there are not two truths.
- Every change is kept in an append-only history.

### 2.4 Verification

- **By the team of the original audit**, after completion, with evidence: possible today for
  vulnerabilities, extended to findings. The audit, its findings and its reports do not
  change; the result is kept on the entry.
- **By the team of a new audit**: a client administrator shares chosen entries with it. The
  team records "fixed", "not fixed" or "could not be verified", with evidence from that
  audit.
- "Fixed" closes the entry. If a later audit confirms the same problem, the entry is
  reopened with its whole history.
- An audit that did not find the problem again changes nothing; the entry says only "not
  seen in audit X, not verified".

### 2.5 New information about a known CVE

- When a CVE of an open entry enters KEV, the client is told once, with a link to the entry.
  A change of the CVSS score is shown on the entry.
- The priority does not change by itself.
- Matches in completed audits are no longer marked for a review nobody can do.

### 2.6 Accepted vulnerabilities

- An exception that expires after the audit reopens the entry, and the reminder leads to the
  page where something can be done.
- New acceptances follow today's rules (four eyes, limited in time).

### 2.7 Before completion

- The lead and the reviewer see what stays open: findings, vulnerabilities, and shared
  entries nobody verified. Completion stays allowed.

### 2.8 Reports

- The "Technical" report (new template version) has a section on earlier problems shared with
  the audit: verified, not fixed, not verified.
- The client downloads its list as an HTML record (RO/EN). Existing reports do not change.

### 2.9 Notifications, dashboards, interface (RO/EN)

- Reminders: due soon, overdue, owner no longer active, KEV, shared with an audit, verified.
- Client counters: open, critical and high, overdue, declared and not verified.
- Client page "To fix", with filters and one entry with its history; for the team, "From
  earlier audits" in the technical part of the audit.
- An entry can be linked to a `CRK` risk, as information only.

### 2.10 Security

- Clients see only their own list; an audit team sees only its own audit's problems and what
  was shared with it. Everybody else gets 404.
- Raw evidence stays in its audit and is never shared through the list.
- New permissions, checked on the server; the database checks that entries, audits and
  assets belong to the same client. SSO sessions stay limited to their organisation.

### 2.11 Database and API

Migration `0021`, reversible: entries, occurrences per audit, updates, files, verifications,
shares, events. Existing tables keep their rules.

### 2.12 Tests (synthetic data only)

- **Backend:** the repaired defect; what enters the list; identity across audits; no
  verification by the client; two firms isolated; the cycle audit → fix → new audit →
  verified → found again; KEV; exceptions; report; retention with an entry still open.
- **Concurrency:** completion against sharing; two verifications; two updates.
- **Vitest and E2E:** the whole cycle in the browser in both roles, with an outsider refused.
  The rules of Sprint 15 apply to the new pages: CSP, accessibility, rate limits, and a
  number of dashboard queries that does not grow with the data.

### 2.13 Documentation

`SPRINT_16.md`, ARCHITECTURE, API, OPERATIONS (new §36), SECURITY, DATABASE, user guides
RO/EN, risk register (R86 closed, new risks from R87), roadmap, changelog.

## 3. Out of scope

- Scans outside an audit, or started by the client; automatic verification or closing;
  automatic merging of similar problems.
- Problems written by the client without an audit; tickets in other systems (Jira and others).
- **Any change to the pilot or to Vault.** SIEM export, AI analysis, R50, R55, R57, R69, R75,
  SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | How problems enter the list | automatically when an audit is completed, so that none is forgotten |
| Q2 | Who may say "verified" | only an audit team, with evidence; the client only declares |
| Q3 | May the original team still verify after its audit | yes, as today for vulnerabilities; it sees the progress only on the problems of its own audit |
| Q4 | The same problem found by another firm | one entry for the client; neither firm is told about the other |
| Q5 | Completing an audit with problems still open | allowed, with the list shown first |
| Q6 | Files uploaded by the client as proof | allowed, scanned for viruses, visible to a team only for entries it can see |

## 5. Acceptance criteria (proposed)

- No endpoint changes the conclusions of a completed audit; shown by a test over all of them.
- No client action verifies or closes a problem or changes its severity, and nothing from one
  firm reaches another without the client's decision. Shown by tests.
- The full cycle over two audits passes end to end.
- Histories are append-only; the migration is reversible.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repair in 2.1 | small, and possible at once if the rest has to wait |
| Data export and erasing a person's data | needs a legal decision about the append-only audit log |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |
| SAML, SCIM | useful once a customer asks; OIDC first needs a check with real tenants (R75) |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
