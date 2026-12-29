# Sprint 18 — proposal: a client leaves with its data, and testing really stops

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `f77fbbf` (Sprint 17 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The product covers an audit from the scope to the follow-up. It does not cover the end of the
relationship with a client. Checked for this proposal in the code and, where marked, with a
throw-away test that was not kept:

| Fact | Where |
|---|---|
| **Defect (tested), R98.** After a platform administrator deactivates a client organisation, testing of that client goes on: a task already in the queue is handed out and gets permission to run, and new tasks are accepted (201). The client's own agent still connects (200) | `services/testing_gate.py` never checks that the organisations are active; `update_organization` in `api/routes/admin.py` changes only the flag |
| **Same defect (tested).** The deactivated client can no longer use the emergency stop of its audit (404), nor see the audit (404), while the firm still can | `active_role_in`, `get_tenant` |
| Revoking the link between firm and client does stop testing (tested: queued task not handed out, new task 403), but the page does not say that it has to come before deactivation | `revoke_link` in `api/routes/admin.py` |
| Deactivating the **audit firm** stops tasks requested by its members (tested), only because the requester loses the role | `_requester_checks` |
| **Gap, R99.** A client cannot take its data in one step. Files are downloaded one at a time; only the risk list, the "To fix" list, disposal records and control lists have a download of their own. Assets, answers, messages, requests, contestations and the history have none | `api/routes/*.py`; stated as a limitation in both user guides |
| 93 of the 132 tables carry an organisation or an audit, so a part added later is easily forgotten | metadata of `app.models` |

It needs no external service and can be built and tested entirely in the repository.

**Until this is repaired:** revoke the client's links *before* deactivating the organisation, or
use the platform's emergency stop. The pilot was not checked and not started for this proposal.

### The main risks, and how the design answers them

- **One file with everything is a valuable target.** Only a client administrator can ask for it,
  after confirming their identity again; the others are told; it expires and is really deleted.
- **The export could show what the client must not see** (unconfirmed findings, internal notes,
  another client's data). It uses the same visibility rules as the pages, and tests compare the two.
- **An incomplete export could look complete.** A list inside says what is included, what is
  missing and why. A new table that nobody classified makes a test fail.

## 2. Scope

### 2.1 The defect (first, in a commit of its own)

- Every task needs both organisations active, when it is requested, handed out, started and while
  it runs. A running task is told to stop at its next report.
- Deactivating an organisation also stops its queued and running tasks and refuses its agents,
  in the same transaction. Reactivating starts nothing by itself: tasks are requested again.
- Before deactivation the administrator sees what is affected: open audits, valid authorisations,
  active agents, running tasks, date of the last export.

### 2.2 Asking for the export

- A page "Our data" for client administrators: ask, follow the progress, download, delete early,
  history of past exports.
- Asking needs the password (when the person has one) and the authenticator code again. The other
  client administrators are notified, and every request and download is in the audit log.
- One export at a time for an organisation. The platform administrator and the audit firm can
  neither ask for it nor open it.

### 2.3 What it contains

- **Everything the client can see today:** organisation and members, assets and proofs of control,
  audits with scope and authorisations, requests, answers, conversations, library, confirmed
  findings and vulnerabilities, contestations, risks, problems to fix, published reports with
  signatures, compliance conclusions and own control lists, retention notices, its audit log.
- **Files** in their original form, with names made safe.
- **Never:** passwords, authenticator and recovery codes, tokens, keys, SSO secrets, anything the
  client cannot see on its pages, files in quarantine.
- **Named, not silently skipped:** files disposed of, in quarantine, or failing the integrity check.

### 2.4 The form

- ZIP with a page that opens in any browser, without internet or scripts (RO or EN), CSV for people
  (cells safe in a spreadsheet), JSON for programs with a documented and versioned structure.
- A manifest with the size and SHA-256 of every file, and instructions to check them.
- Large exports are split into parts, because the file store works with whole files in memory. Limits
  for size and parts are settings, and reaching one is stated, never cut silently.

### 2.5 How it is produced

- A background job on one consistent picture of the database, with progress, restart after a
  failure and no duplicate, as the PDF reports have since Sprint 06.1.
- Stored encrypted under the client's prefix. Deleted for good, all versions included, 7 days after
  it is ready or earlier on request.
- An export does not delay or change retention, legal hold or disposal.

### 2.6 Ending the relationship

- A checklist for the platform administrator: export offered, open audits, authorisations revoked,
  agents revoked, link closed, organisation deactivated. Each step shows its state. Nothing is
  deleted by it: files follow the retention policy of Sprint 12.
- The client administrators are told in advance, with the date and the link to "Our data".

### 2.7 Security

- New permission for client administrators only, checked on the server; others get 404 or 403.
- No permanent or public links; rate limits; the page policy and accessibility rules apply.
- Text written by users is data everywhere: escaped in the page, safe in CSV, no path that could
  leave the archive.

### 2.8 Database

Migration `0023`, reversible: exports, their parts and their append-only history; the planned end
date. No existing row is rewritten.

### 2.9 Tests (synthetic data only)

- **Backend:** the defect in each combination (client or firm, queued, running, new, agent);
  comparison of the export with what the pages show; a second client with marked data that must
  never appear; no secret in the archive; hostile names and texts; missing, changed and quarantined
  files; every table classified.
- **Concurrency:** two requests at once; deactivation against the start of a task; expiry against
  download.
- **Volume:** time and memory measured on the data set of Sprint 15; the figures are reported.
- **Vitest and E2E:** ask, download, check the sums, open the page; other roles refused;
  accessibility in both languages.

### 2.10 Documentation

`SPRINT_18.md`, ARCHITECTURE, API, OPERATIONS (new §38), SECURITY, DATABASE, structure of the
export, user guides RO/EN, risk register (R98 and R99 closed, new risks from R100), roadmap,
changelog.

## 3. Out of scope

- Erasing or anonymising a person's data on request: needs a legal decision about histories that
  can only grow. The export is not presented as a legal answer to a personal data request.
- Export for the audit firm; importing an export into another installation; automatic deletion
  when a client leaves.
- **Any change to the pilot or to Vault.** SIEM export, R50, R55, R57, R69, R75, SMTP and QTSP:
  unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Who can ask for the export | one client administrator, identity confirmed again, the others notified. A second approval would block organisations with a single administrator |
| Q2 | Content | exactly what the client can see on its pages today, no more |
| Q3 | How long it can be downloaded | 7 days, then deleted for good; a new one can be asked for |
| Q4 | Password on the ZIP | no: it is downloaded over an authenticated session. The page says that from then on the client protects it |
| Q5 | Deactivating a client with open audits | allowed at once, because it may be urgent; it stops all testing and shows first what is affected |
| Q6 | Export after deactivation | no access; an administrator can reactivate the organisation, which starts no test |

## 5. Acceptance criteria (proposed)

- No task is handed out, started or continued for an inactive organisation. Shown by tests.
- The export contains what the client can see and nothing else; no secret and no data of another
  client. Shown by tests.
- Whatever is missing is named in the archive; an unclassified table fails the tests.
- The sums in the manifest match; an expired export cannot be downloaded and no version remains.
- The migration is reversible; existing data and reports are unchanged.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repair in 2.1 | small and possible at once, if the rest has to wait |
| Erasing a person's data | needs a legal decision first |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
