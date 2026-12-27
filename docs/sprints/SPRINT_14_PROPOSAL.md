# Sprint 14 — proposal: following a client's risks across audits (R60)

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `77c502c` (Sprint 13 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Treating a risk usually takes longer than the audit that found it. Today the platform
stops following a risk on the day the audit is completed. Checked in the code for this
proposal:

| Fact | Where |
|---|---|
| Every change to a risk is refused once the audit is completed, the owner's progress notes included (409 `audit.closed`) | `_writable` in `api/routes/risks.py`; `ensure_not_terminal` |
| An audit can be completed with risks still in treatment, and nobody is told | `services/audits.py` (completion checks only contestations) |
| The treatment reminder does not look at the audit's status: after completion it still sends the owner to a page where nothing can be recorded | `due_reminders` in `services/risks/register.py` |
| An acceptance can carry a "Review by" date. It is saved and shown, but **nothing ever uses it**: an accepted risk stays accepted for ever | `risk_acceptances.review_until` |
| The next audit starts with an empty register. Nothing links it to the earlier one, so nobody sees whether a risk came down | `risk_registers`, one per audit |
| A client with several audits has no single list of its risks (R60) | no such endpoint |

It needs no external service and can be built and tested entirely in the repository.

### The main risks, and how the design answers them

- **A client could make its risks look better than they are.** After an audit the client
  records what it did; it never changes a level. Only an audit team rates a risk again.
- **One audit firm could see another's work.** A client may work with several. Nothing from
  one firm's audit reaches another without the client's explicit decision.

## 2. Scope

### 2.1 The client's risk list

- One list per client organisation, numbered `CRK-nnn`, owned by the client.
- When an audit is completed, its **shared risks that are not closed** enter the list, with
  the level, treatment, owner and due date they had. Internal risks and registers never
  shared stay out.
- Risks of audits completed before this sprint are brought in by a client administrator,
  audit by audit.
- The audit's own register stays frozen, as today. The list refers to it and does not
  change it.

### 2.2 Work between audits

- The owner records progress, proposes a new due date and declares the treatment done, with
  a note. A client administrator changes the owner, the plan and the due date.
- "Done" is shown as **declared by the client, not verified**.
- No level can be changed, and no new acceptance can be given, outside an audit.
- Every change is kept in an append-only history.

### 2.3 Accepted risks

- The "Review by" date starts to count: reminders 30 and 7 days before, then the risk is
  shown as "acceptance expired". Nothing is reopened automatically.
- This also applies to audits still running, where the lead auditor is told too.

### 2.4 Into the next audit

- A client administrator shares chosen risks of the list with a running audit, and can
  withdraw them until the team uses them.
- The lead auditor sees only what was shared, and picks the risks to assess again. Each
  becomes a normal risk of that audit, **without a rating**, linked to its origin.
- The team rates it with its own methodology. When that audit is completed, the same
  `CRK` entry receives the new assessment; the earlier ones stay in its history.
- Risks shared and not picked are listed for the lead before completion, as a warning.

### 2.5 Seeing the change

- For each entry: the level in each audit, with date and methodology.
- Methodologies can use different scales, so only the four levels (low, medium, high,
  critical) are compared, never the numbers, and a change of methodology is marked.
- The platform proposes no merge of similar risks; a client administrator can mark two
  entries as the same risk, and undo it.

### 2.6 Reports

- The "Risk register" report (new template version) says, for a risk that came from an
  earlier audit, its earlier level and what the client declared since.
- The client downloads its list as an HTML record (RO/EN).
- Reports already generated do not change.

### 2.7 Notifications and dashboards

- Reminders go to the owner and link to the page where they can act; the misdirected
  reminder of completed audits is fixed.
- New: risks entered the list, treatment due or overdue, acceptance expiring or expired,
  risks shared with an audit, owner no longer active.
- Client counters: open, high and critical, overdue, accepted and expired.

### 2.8 Security

- Clients see only their own list; provider members see only risks shared with an audit
  they can open. Everybody else gets 404.
- New permissions for client roles, checked on the server. The database checks that a
  shared risk and the audit belong to the same client.
- An SSO session sees only its own organisation (Sprint 13), covered by the existing test.

### 2.9 Interface (RO/EN)

- Client: page "Risks" with filters, one entry with its history across audits, sharing with
  an audit.
- Audit team: "From earlier audits" in the audit's "Risks" tab.

### 2.10 Database and API

Migration `0019`, reversible: list entries, assessments per audit, updates, shares with
audits, events; a nullable origin on audit risks. Existing tables keep their rules.

### 2.11 Tests (synthetic data only)

- **Backend:** what enters the list and what does not; levels never changed by the client;
  dates and reminders; two audit firms with the same client, isolated from each other; the
  cycle audit → follow-up → next audit → new level; different methodologies; report.
- **Concurrency:** completion against sharing; two leads picking the same risk; two updates.
- **Vitest and E2E:** the whole cycle in the browser, in both roles, with an outsider
  refused.

### 2.12 Documentation

`SPRINT_14.md`, ARCHITECTURE, API, OPERATIONS (new §34), SECURITY, DATABASE, user guides
RO/EN, risk register (R60 closed), roadmap, changelog.

## 3. Out of scope

- Risks written by the client itself, without an audit; quantitative analysis (money);
  automatic rating, merging, closing or acceptance.
- Following findings and vulnerabilities after an audit (only risks in this sprint).
- **Any change to the pilot or to Vault.** SIEM export, AI analysis, R50, R55, R57, R69,
  R75, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | How risks enter the list | automatically when an audit is completed, so that none is forgotten; nothing is rated or closed by it |
| Q2 | Who may change a level | only an audit team, in an audit; the client only declares what it did |
| Q3 | Does the audit firm see the client's progress after its audit | no, only what the client shares with a running audit |
| Q4 | Accepted risk past its review date | marked as expired, with reminders; a new acceptance only in an audit |
| Q5 | Completing an audit with risks still open | allowed, with a list of them shown first |
| Q6 | Risks written by the client without an audit | not in this sprint |

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated; the existing audit register behaves as before.
- No client action changes a level, and nothing from one audit firm reaches another without
  the client's decision. Shown by tests.
- The full cycle over two audits passes end to end.
- Isolation and server-side RBAC are proven by tests; histories are append-only; the
  migration is reversible.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Page security headers (nonce-based CSP) | small and useful; a repair sprint, or added to this one on request |
| Data export and erasing a person's data | needs a legal decision about the append-only audit log |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |
| SAML, SCIM | useful once a customer asks; OIDC first needs a check with real tenants (R75) |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
