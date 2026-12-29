# Sprint 17 — proposal: compliance that can be proven and followed

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `b8031b1` (Sprint 16 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Risks (Sprint 14) and technical problems (Sprint 16) are followed after an audit. The third
result of an audit, compliance, is not, and it is the oldest part of the product (Sprint 06).
Checked for this proposal, in the code and, where marked, with a throw-away test:

| Fact | Where |
|---|---|
| **Defect.** An audit can be approved for DORA, PCI DSS or SOC 2, but the platform has no list of controls for them. Nothing can be assessed, and the compliance part of the report and its limitations do not say so | `Framework` in `core/audit_domain.py` has 11 frameworks, `compliance_catalog.json` has 8; `snapshot.py` and `templates.py` go through the 8 |
| **Gap (tested).** An organisation can import its own list of controls (201), but no assessment can use it (422 "unknown framework"), and the audit's lead does not see the client's list. There is no page for importing either | `assess_control` in `api/routes/reports.py` reads only the built-in list |
| **Gap (tested).** A control can be recorded as "compliant" with no evidence, and as "non-compliant" with no recommendation (201 both) | `assess_control`; only a justification of 10 characters is required |
| Only technical evidence, findings and vulnerabilities can be cited. Client documents and questionnaire answers are linked to controls elsewhere, but an assessment cannot rely on them. On the page, findings are cited by pasting their IDs, and evidence cannot be cited at all | `_check_refs`; `AssessmentForm` in `report-actions.tsx` |
| Before completion nobody is told which controls in scope were not assessed | `before_completion` covers risks and technical problems |
| A non-compliance has no owner, no due date and no follow-up. The client sees it only inside a published report, and the next audit starts from zero | `FixKind` in `core/client_fixes.py` has findings and vulnerabilities only |

It needs no external service and can be built and tested entirely in the repository. Most of
the follow-up reuses what Sprint 16 built.

### The main risks, and how the design answers them

- **"Compliant" could be read as a certificate.** No score, percentage or certification is
  shown. The conclusion stays the auditor's, with its evidence, and the disclaimers stay.
- **Licensed text could be copied.** The platform ships no text of ISO, CIS, PCI DSS or
  SOC 2. A licensed list is uploaded by whoever holds the licence, who states so.
- **A client could close a non-compliance by itself.** As in Sprint 16 it only declares; an
  audit team verifies.

## 2. Scope

### 2.1 Framework without controls: the defect

- When a scope contains a framework without a usable list of controls, the lead sees it before
  submitting the scope, and the client before approving it.
- The report states clearly which frameworks of the scope were not assessed, and why.

### 2.2 The organisation's own lists of controls

- A page for organisation administrators, of the firm and of the client: import from a CSV or
  JSON file with a preview, versions, source, licence statement, review status.
- An audit can use the built-in lists, the audit firm's lists, and a client's list that a client
  administrator offered to that audit. Another client's list is never visible.
- The list used by an audit is fixed at its first assessment. A newer version does not change a
  running audit by itself.

### 2.3 Assessments with evidence

- "Compliant" and "partially compliant" need at least one source: technical evidence, a client
  document version accepted in review, a reviewed questionnaire answer, or a **written
  observation** by the auditor (interview or inspection: who, when, what was seen).
- "Non-compliant" and "partially compliant" need a recommendation.
- Sources are chosen from lists, not by pasting IDs. A source that is later withdrawn, rejected
  or disposed of is marked on the assessment; nothing changes by itself.
- Earlier assessments stay as they are, marked "no source recorded" where that is the case.

### 2.4 The team's page

- One page per framework: every control with its status, filters, progress ("assessed 41 of
  93"), and one page per control with its sources, linked documents and answers, and history.
- Recording "not applicable" for several controls at once, each with the same written reason.

### 2.5 Before completion

- The lead and the reviewer see the controls in scope that were not assessed, the ones with no
  source and the non-compliances that will go to the client. Completion stays allowed.

### 2.6 Following non-compliances

- They enter the client's existing list "To fix" (`REM-nnn`) as a third kind, with the
  framework, the control and the recommendation. Owner, plan, date, files, "declared, not
  verified", sharing, verification and reminders work as in Sprint 16.
- **When:** the audit is completed **and** the compliance report that contains them is
  published, whichever comes last. Until then the client does not see them, as today.
- The same control of the same framework is one entry. A mapping between two frameworks is
  shown as information; it never merges or closes anything.
- In the next audit the team sees shared entries next to the control. Assessing the control as
  compliant, with sources, offers to record the verification; it is not recorded by itself.

### 2.7 The client's view

- A page "Compliance": per framework, the published conclusion for each control in each audit,
  side by side with date and audit. No total score. Different versions of a framework are marked
  and not compared.

### 2.8 Reports

- "Compliance" report, new template version: the sources of each conclusion, frameworks not
  assessed, and earlier non-compliances shown to the audit with their result. Existing reports
  do not change.

### 2.9 Security

- Clients read published conclusions only; a team only its own audit and what was shared with
  it; others get 404. New permissions, checked on the server.
- Imported files are data: limits on size and rows, no formulas or markup interpreted, texts
  escaped everywhere, CSV cells safe to open in a spreadsheet.
- The rules of the last sprints apply: nothing changes in an ended audit, page policy, rate
  limits, accessibility, histories that can only grow.

### 2.10 Database and API

Migration `0022`, reversible: the list chosen by an audit, offers of a client's list, sources
of an assessment, the third kind of problem to fix. Existing assessments are not rewritten.

### 2.11 Tests (synthetic data only)

- **Backend:** the repaired defect; import with hostile files; isolation of lists between
  clients and firms; every rule on sources; what enters the client's list and when; the cycle
  audit → report → correction → new audit → verified → non-compliant again; report.
- **Concurrency:** publishing against completion; two assessments of one control.
- **Vitest and E2E:** the whole cycle in both roles, an outsider refused, accessibility of the
  new pages in both languages.

### 2.12 Documentation

`SPRINT_17.md`, ARCHITECTURE, API, OPERATIONS (new §37), SECURITY, DATABASE, REPORT_TEMPLATES,
user guides RO/EN, risk register (R91 and R92 closed, new risks from R93), roadmap, changelog.

## 3. Out of scope

- Texts or lists of DORA, PCI DSS, SOC 2, ISO or CIS written by us: they need a licence or a
  qualified person. The sprint builds the way to bring them in.
- Any score, certification or automatic conclusion; AI assistance.
- Formal contestation of a compliance conclusion (today only for findings and vulnerabilities);
  statement of applicability as a signed document.
- **Any change to the pilot or to Vault.** SIEM export, R50, R55, R57, R69, R75, SMTP and QTSP:
  unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | When non-compliances reach the client's list | when the audit is completed and the report with them is published, so that a second person approved them first |
| Q2 | "Compliant" without a source | refused; a written observation counts as a source |
| Q3 | Scope with a framework that has no list of controls | allowed with a visible warning, because a list can still be imported; the report says what was not assessed |
| Q4 | Who may use a client's own list | only an audit to which a client administrator offered it |
| Q5 | Where they are followed | in the existing "To fix" list, not in a third list |
| Q6 | Completing with controls not assessed | allowed, with the list shown first |

## 5. Acceptance criteria (proposed)

- No framework of the approved scope is missing from the compliance report without a statement.
- An imported list can be used from import to published report, and nobody outside the
  organisations concerned can see it. Shown by tests.
- No new "compliant" conclusion exists without a source; no client action closes a
  non-compliance. Shown by tests.
- The full cycle over two audits passes end to end.
- Histories are append-only; the migration is reversible; earlier reports are unchanged.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repair in 2.1 | small, and possible at once if the rest has to wait |
| Exporting all of a client's data in one file | useful before the first real customer; a good candidate for Sprint 18 |
| Erasing a person's data | needs a legal decision about the append-only audit log |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
