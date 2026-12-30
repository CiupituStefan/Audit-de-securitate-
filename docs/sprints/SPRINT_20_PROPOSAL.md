# Sprint 20 — proposal: an organisation can see who did what with its data

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `49276fe` (Sprint 19 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The platform records every important action in a log nobody can change. The people it should serve
can hardly read it, and it shows them some things it should not. Checked in the code and, where
marked, with a throw-away test that was not kept:

| Fact | Where |
|---|---|
| **Defect (tested), R114.** An organisation still sees the sign-ins, with IP address, of a person whose access it ended. The code says "current members" and does not check it. The client's data export (Sprint 18) reads the same list | `tenant_events_filter` in `api/routes/organizations.py` |
| **Defect of Sprint 19 (tested), R115.** A person asks to be removed from the platform. The administrators of every organisation they belong to see "identity confirmed for: person.removal". Sprint 19 meant an organisation to learn only of its own requests. A request for a data export made for another organisation is written the same way (read in the code) | `services/stepup.py` writes the purpose without an organisation; the same filter shows it |
| **Gap (seen in the data of the E2E suite), R116.** When the audit firm downloads a client's document, the event is recorded only for the firm. The client's administrator does not see it. Of the events about an audit in that data, 395 belong to the firm and 98 to the client | `acting_organization_id` in the audit's routes |
| **Defect (tested), R117.** The chained export of the log can lose an event: one that is saved a moment after a later one is never exported, and the check still answers "OK" | `services/audit_export.py` continues from the highest number seen |
| **Gap.** An organisation sees the **latest 10 events**, without a filter, a next page or a file. They are shown as codes (`auth.login`). The E2E suite alone records 173 different ones | `lib/workspace-data.ts`, `components/dashboard/events-table.tsx` |
| **Gap.** The platform administrator's history shows the latest 100 and leaves out the removals of people | `ADMIN_ACTION_PREFIXES` in `api/routes/admin.py` |
| **Error in the documentation.** `docs/OPERATIONS.md` calls the table itself "hash-chained". Only the exported file is | §12 of that page |

It needs no external service and can be built and tested entirely in the repository. The pilot was
not checked and not started for this proposal.

### The main risks, and how the design answers them

- **Showing more could disclose more.** Every kind of event is classified: who may see it and which
  details. A new kind nobody classified is shown to no organisation and makes a test fail.
- **The log is proof.** No event is changed or deleted, and the trigger that protects it stays as it is.
- **A log can be read as proof of everything.** The page says what is recorded and what is not:
  opening a page, for instance, is not.

## 2. Scope

### 2.1 The defects (first, in a commit of its own)

- Sign-ins of a person are shown to an organisation only for the time they had access to it.
- What a person does about their own account, or for another organisation, is not shown.
- The chained export gives every event exactly once, also when several are saved at the same time.
- The data export of the client follows the same rules.

### 2.2 A page "Security log" for the organisation

- For the administrators who may read the log today. All events, in pages, with filters: period,
  person, kind, result, audit.
- Each event in plain words, in Romanian and English: who, what, on which record, when, with what
  result, with a link where the reader may open it.
- The ten latest stay on the dashboard, in the same words, with a link to the page.

### 2.3 What others did with the client's data

- The client sees what the audit firm and the platform administrators did with its data: files
  opened or downloaded, tests started or stopped, authorisations, links, access given or taken.
- Internal work of the audit team stays with the team: drafts, unconfirmed findings, internal notes.
- Earlier events about an audit appear too, found through the audit they name. Those that name none
  are not guessed, and the page says from when the list is complete.

### 2.4 Events that deserve a look

- A notice to the organisation's administrators for a short fixed list: a new administrator, an
  authenticator reset by an administrator, a sign-in connection changed, an account locked, many
  files downloaded by one person in a short time (a setting).
- In the application, and by e-mail according to each person's preferences. It says what happened and
  never calls it an attack.

### 2.5 A file for their own archive

- The filtered log as CSV, and as JSON lines a monitoring system can read, with the sum of the file.
- Identity is confirmed again; the export itself is recorded.
- The JSON lines are chained, with a described check, so that a removed or changed line is noticed.

### 2.6 Platform administrator

- The same page for administrative events, with all kinds, including the removals of people. The
  audits of clients are not opened to them.

### 2.7 Security

- Rules are checked on the server for each event and each detail. Tests look for another
  organisation's data in every answer and file.
- IP addresses and browsers only for the organisation's own people.
- Rate limits, page policy and accessibility rules apply. PostgreSQL roles do not change.

### 2.8 Database

Migration `0025`, reversible: whom an event is about, next to who recorded it, and the indexes for
reading. Existing events are not rewritten. Reading is measured with one million events; on the
development machine, today's query for ten rows went through all of them for a quiet organisation
(0.16 s).

### 2.9 Tests (synthetic data only)

- **Backend:** the four defects; every kind of event classified and named in both languages; each
  role and each organisation; earlier events; files compared with the page; a changed file noticed.
- **Concurrency:** events saved during an export; volume with one million events.
- **Vitest and E2E:** filter, open, download; the client sees the firm's download; other roles refused;
  accessibility in both languages.

### 2.10 Documentation

`SPRINT_20.md`, `SECURITY_LOG.md` (kinds of events, who sees them, format of the file), ARCHITECTURE,
API, OPERATIONS (new §40 and the corrected statement), SECURITY, DATABASE, user guides RO/EN, risk
register, roadmap, changelog.

## 3. Out of scope

- Sending the log by itself to a SIEM (needs a target system to validate against).
- A term for the log, or changing or deleting events.
- Recording every page somebody opens; automatic blocking; detection by statistics or AI.
- **Any change to the pilot or to Vault.** R50, R55, R57, R69, R75, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | What the client sees of the audit firm's actions | what touches its data: files, tests, authorisations, access. Internal work is not shown |
| Q2 | Does the client see which auditor it was | yes, name and firm, without IP address or browser |
| Q3 | Actions of platform administrators | shown as "platform administrator", without the name |
| Q4 | Who reads the page | the administrators who may read the log today |
| Q5 | The notices of 2.4 | on in the application for all administrators; e-mail by preference |
| Q6 | The largest file | one year at a time, a setting |

## 5. Acceptance criteria (proposed)

- An organisation sees nothing about a former member after their access ended, nor what a person does
  elsewhere. Shown by tests for every kind of event.
- The client finds in its log every download of its files by the audit firm made after the upgrade.
- Every kind of event has a name in both languages and a rule on who sees it; a new one without
  them fails the tests.
- The chained export contains every event exactly once, shown by a concurrency test.
- No existing event is changed; the migration is reversible.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repairs in 2.1 | small and possible at once, if the rest has to wait |
| Changing one's e-mail address, and naming platform administrators from the application | useful, smaller; possible as the next sprint |
| Problems and risks written by the client without an audit | useful; the defects above come first |
| New key for stored documents | needed before production; invisible to users |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
