# Sprint 24 — proposal: problems and risks the client writes itself

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** Sprint 23, branch `claude/awesome-feynman-8tq4ej`. It must be accepted first.

## 1. Why this sprint

A client organisation has two lists that last from one audit to the next: problems to fix
(`REM-nnn`) and risks (`CRK-nnn`). Today an entry can come only from a completed audit. What the
organisation finds itself (an incident, a leaver's account still open, a supplier that stops) stays in
a spreadsheet outside the platform. The next audit team does not see it, and nobody is reminded of it.

This was left out of Sprints 14 and 16 and is the last large gap for client organisations in the
user guides' "Known limitations".

What was found in the code, by reading it:

| Fact | Where |
|---|---|
| Pages and services assume that each problem has at least one audit behind it. An entry without one would make the whole list fail, not only its own page | `_outs` in `client_fixes.py`; `_tell_teams`, `upload_audit`, `_seen`, `verify` in `fixes/following.py`; `fixes/record.py` |
| "The same risk" compares the last assessments; an entry without one cannot be compared | `merge` in `risks/following.py` |
| The database lets only an audit close a risk or a problem. An own entry could never be closed | `client_risk_guard`, `client_fix_guard` |
| A proof file must belong to an audit, and its term comes from the audit firm's policy | `operation_files.audit_id`, retention |

No defect was found in what exists now: today no such entry can be made. This was a reading of the
code; no script was run for it.

### The main risks, and how the design answers them

- **The client's own opinion is read as an auditor's conclusion.** Own entries are marked everywhere:
  list, page, dashboard, file, report. The client's estimate never appears as a level or a severity
  given by an audit, and is counted apart.
- **An audit's conclusion is changed through this door.** The client can close only what no audit has
  assessed. From the first assessment or verification on, the rules of today apply. The database
  checks it, not only the application.
- **The team sees what it was not shown.** An own entry reaches a team only when the client shares it,
  as today.

## 2. Scope

### 2.1 Own problems (`REM-nnn`)

- "Add a problem": title, description, asset (optional), the client's estimate (critical, high,
  medium, low or not estimated), plan, owner, due date.
- Progress, a new date, "declared fixed", reminders and history work as today.
- An administrator may close it with a reason: **"Closed by the organisation, not verified"**. This is
  a status of its own, never "verified". It can be opened again, with a reason.

### 2.2 Own risks (`CRK-nnn`)

- "Add a risk": title, description, threat, vulnerability, consequence, existing controls, the client's
  estimate, treatment, plan, owner, due date.
- Closed and opened again by an administrator, with a reason, under the same rule.
- No acceptance until a date: that stays a decision made in an audit, under its rules.

### 2.3 With an audit

- An own entry can be shared with a running audit. The team sees "written by the client", with the
  client's estimate. While it is shared, its texts cannot be changed and it cannot be closed.
- A risk: the team assesses it as it does now. When the audit is completed, the entry has a level from
  that audit and only an audit can close it.
- A problem: the team records fixed, not fixed or not verified, with evidence, as now.
- The report shows it in the existing section of earlier problems or risks, marked as the client's.

### 2.4 The same thing twice

If an audit finds what the client already wrote, an administrator can mark the own entry as the same as
the audit's one. The audit's entry stays and leads; the mark can be undone. Nothing is matched by itself.

### 2.5 Proof without an audit

A version from the client's document library can be linked to an own problem. No new kind of upload is
made. The version's term and access rules do not change. A team sees the names of linked documents;
to open one, it needs the document shared, as today.

### 2.6 Everywhere else

Dashboard (own entries counted apart), filters, the downloadable list, the copy of the organisation's
data, a person's data and hand-over when somebody leaves, the security log (without texts), both languages.

### 2.7 Database

Migration `0030`: where an entry comes from, the client's estimate, the new status, the links to
documents, and the two guards. Existing entries stay as they are. Reversible while no own entry
exists; otherwise the way back stops with a message, so that nothing is lost.

### 2.8 Tests (synthetic data only)

- **Backend:** each rule above; no request can give an own entry a level, a severity or "verified";
  the database refuses it too; two audit firms and another client see nothing that was not shared.
- **Concurrency:** closing while the entry is shared; two people adding at once; marking as the same
  while an audit is completed.
- **Volume:** a list of 2 000 entries, with the time measured.
- **Vitest and E2E:** the whole way, from "add" to a second audit that verifies, with accessibility.

### 2.9 Documentation

`SPRINT_24.md`, ARCHITECTURE, SECURITY, API, DATABASE, SECURITY_LOG, risk register, roadmap, changelog,
both user guides.

## 3. Out of scope

- Import of a list from Excel or CSV; tickets in other systems.
- Scans started by the client; matching of similar entries by itself.
- Risk analysis in money. A methodology chosen by the client: its estimate is one of four words.
- Any change to the pilot or to Vault.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who may add an entry | client administrators and client users; administrators are told. Only administrators set the owner and the date |
| Q2 | Who may close an own entry | only client administrators, with a reason |
| Q3 | The client's own estimate | yes, four levels or none, always marked as the client's |
| Q4 | Acceptance of an own risk until a date | no, only in an audit |
| Q5 | Proof for an own problem | documents from the library, no separate upload |

## 5. Acceptance criteria (proposed)

- A client organisation without any audit can add, follow, close and open again both kinds of entry.
- An own entry is never shown or counted as concluded by an audit, on any page, file or report.
- After an audit assessed or verified it, only an audit closes it; tried on the database too.
- A team sees an own entry only after the client shared it.
- Existing entries and their history are unchanged by the migration.
- All existing tests pass, never weakened. CI is green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only own problems, without own risks | about half of the work, possible as a first step. Recommended as the minimum |
| Import from a spreadsheet | useful after this: it needs own entries to exist |
| Sending the log to a SIEM by itself | needs the customer's system to test against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
