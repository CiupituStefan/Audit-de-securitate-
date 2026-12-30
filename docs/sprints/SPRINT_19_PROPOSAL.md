# Sprint 19 — proposal: a person leaves, and their data is not kept without a reason

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `e87947a` (Sprint 18 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Sprint 18 covered an organisation that leaves. This one covers a **person** who leaves. Checked
in the code and, where marked, with a throw-away test that was not kept:

| Fact | Where |
|---|---|
| **Defect (tested), R105.** A person removed from an organisation still receives reminders from its audits, with titles of tasks and document requests, and still reads the old notifications. The audit itself answers 404. The same function also queues the e-mail (read in the code, not tested with a mail server) | `notify()` in `services/notifications.py` checks the account, never the membership; reminders in `services/operations/maintenance.py` go to whoever is recorded as assignee |
| **Same cause (tested).** The work stays assigned to the person who left, and nobody is told | `update_member` in `api/routes/organizations.py` |
| **Defect (tested), R106.** A platform administrator can deactivate the only administrator of a client. The answer is 200, without a warning, and the client is left with none. Nobody can then ask for the data export of Sprint 18 | `_set_user_active` in `api/routes/admin.py`; the organisation's own page protects only the last administrator of an audit firm |
| **Gap, R107.** An account cannot be removed, not even one created by an invitation to a mistyped address. After deactivation the password hash and the authenticator secret stay (tested) | no such route |
| **Gap, R107.** Sessions (IP address, browser) and used or expired account links are never deleted | no code deletes from `user_sessions` and `user_tokens` |
| 112 of the 136 tables refer to a person, 34 of them can only grow. Almost all keep only the identifier and read the name from the account, so one change there reaches them | metadata of `app.models` |
| Name or address is **copied** in a few places: the audit log, snapshots of reports, linked company accounts, signatories of authorisations, owners of assets, free text | `audit_event.py`, `reports/snapshot.py`, `sso.py`, `audit.py`, `asset.py` |

It needs no external service and can be built and tested entirely in the repository.

**Until this is repaired:** before removing a person, give their open tasks, requests and
questionnaires to somebody else, and check that the organisation has another administrator. The
pilot was not checked and not started for this proposal.

### What this sprint is not

It is not legal advice and does not claim compliance with any law. How long a name must stay in
an audit's records is a decision for the organisations and a qualified person. The platform gives
the means, says exactly what stays, and never presents the result as complete erasure.

### The main risks, and how the design answers them

- **Removing a person could damage the proof of an audit.** Published reports, signatures and
  histories that can only grow are not touched. Who approved what stays provable, by identifier.
- **It cannot be undone.** Two people, a waiting period, a preview of everything affected.
- **Something could be left behind in silence.** Every place that can hold a person's data is
  classified: removed, replaced, or kept with the reason. A new column nobody classified makes a
  test fail.

## 2. Scope

### 2.1 The defects (first, in a commit of its own)

- A notification about an audit or an organisation goes only to people who still have access to it,
  checked in one place for every kind, in the application and by e-mail. Earlier notifications
  of an organisation the person left are no longer shown.
- The last active administrator of a client or of a firm cannot be deactivated or lose the role by
  accident. In an emergency a platform administrator can go on, with a reason, and sees that
  the organisation is left without one.

### 2.2 When somebody leaves an organisation

- Before removal, the page lists what is open in their name: tasks, requests, questionnaires,
  risks, problems to fix, documents, meetings, places in audit teams.
- One successor for all, or one for each kind. What stays without an owner is allowed, but the
  people responsible are told. Rules on who may own what do not change.
- The histories keep who did what. The hand-over is recorded.

### 2.3 Technical data with a term

- Ended sessions, used or expired account links and old sign-in attempts are deleted after a term
  (a setting).
- An account created by an invitation nobody accepted can be deleted completely, if nothing refers
  to it.

### 2.4 Where a person appears

- For an administrator handling a request, and for the person about themselves: a list with the
  category, the number of places, the reason and whether it is removed, replaced or kept.
- The person can download what the platform holds about their account, as JSON and CSV: profile,
  memberships, sessions, own actions. Texts of audits are not included, because they belong to the
  organisations.

### 2.5 Removing a person

- Asked by the person or an administrator of their organisation, recorded with a reason, prepared by
  one platform administrator and approved by another.
- Refused while they have an active membership or open work, are part of an audit under legal hold,
  or are the last administrator. Each reason is shown.
- After a waiting period in which it can be cancelled, a job, restarted after a failure:
  - **deletes** the password, authenticator, recovery codes, sessions, links, linked company
    accounts' addresses, notifications and preferences;
  - **replaces** the name and address with "Former user" and a short code, everywhere the name is
    read from the account;
  - **keeps, and names:** published reports and their snapshots, signatures, signed
    authorisations, the append-only log and histories, uploaded files, texts written by people,
    backups until they expire.
- A record of what was done, without the name or the address. The address can be used for a new,
  empty account.

### 2.6 People who have no account

- Search by name or address in the fields made for people: owners of assets and remediations,
  signatories, responsible persons. Where the record can still be changed, it is changed on its own
  page, with history. Signed documents stay.

### 2.7 Security

- New permissions, checked on the server. The organisation's administrators see only what concerns
  their organisation; that the person also belongs elsewhere is never disclosed.
- Identity confirmed again for asking, approving and downloading. Rate limits, page policy and
  accessibility rules apply.
- The trigger that protects the audit log is **not** weakened, and PostgreSQL roles do not change.

### 2.8 Database

Migration `0024`, reversible: requests for removal, decisions, append-only history, terms. No
existing row is rewritten by the migration. **A removal that was carried out cannot be undone by a
downgrade.**

### 2.9 Tests (synthetic data only)

- **Backend:** the defects for every kind of notification and each way of losing access; every
  column that can hold personal data classified; after a removal the marked name and address are
  searched in the whole database and found only where the list says; reports and their sums
  unchanged; isolation between organisations; refusals; two-person rule.
- **Concurrency:** removal against sign-in, against a new assignment and against its cancellation;
  two administrators deactivating each other.
- **Vitest and E2E:** leave with hand-over, request, approve, cancel, view as the person; other roles
  refused; accessibility in both languages.

### 2.10 Documentation

`SPRINT_19.md`, `PERSONAL_DATA.md` (what is held, why, what happens to it), ARCHITECTURE, API,
OPERATIONS (new §39), SECURITY, DATABASE, user guides RO/EN, risk register, roadmap, changelog.

## 3. Out of scope

- Changing or deleting entries of the audit log, snapshots of reports or uploaded files; searching
  free text and documents automatically.
- Terms for the audit log and for the central archive of logs (their retention is protected).
- Legal texts, privacy notice, consent, register of processing activities.
- Changing one's e-mail address. **Any change to the pilot or to Vault.** SIEM export, R50, R55,
  R57, R69, R75, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Name and address in the audit log | they stay, and the page says so. The log is the security evidence and is protected against change. A term for it needs a legal decision first |
| Q2 | Name in published reports | it stays: a published report does not change |
| Q3 | Who removes a person | two platform administrators, one prepares and one approves. With a single administrator removal is not possible, and the page says why |
| Q4 | Waiting period | 14 days, a setting; it can be cancelled until then |
| Q5 | Ended sessions and used links | deleted after 90 days, a setting |
| Q6 | Removing someone with open work from an organisation | allowed at once, because it may be urgent; the work is listed and the people responsible are told |

## 5. Acceptance criteria (proposed)

- Nobody receives or reads a notification of an organisation or audit they no longer have access to.
  Shown by tests for every kind.
- An organisation is not left without an administrator without a warning and a reason.
- After a removal, the name and address are found only in the places the list names. An unclassified
  column fails the tests.
- Reports, signatures, histories and their sums are unchanged.
- The migration is reversible; existing data are unchanged until somebody approves a removal.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repairs in 2.1 | small and possible at once, if the rest has to wait |
| 2.1–2.3 without the removal of a person | possible, if the legal decision on Q1 and Q2 is wanted first |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
