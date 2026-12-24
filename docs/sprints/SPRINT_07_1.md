# Sprint 07.1 — Repairs after Sprint 07

**Starting point:** commit `4d25d24`, after Sprint 07 was accepted. Branch
`claude/awesome-feynman-8tq4ej`.

**Scope:** close the gaps declared in Sprint 07 that can be fixed in the repository.
- No new module.
- Vault and the pilot were not touched.
- The product is **not production-ready**.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. What was repaired

| # | Gap declared in Sprint 07 | Repair | Status |
|---|---|---|---|
| 1 | Global calendar: the per-auditor and per-client filters took an identifier typed by hand | `GET /calendar/filters` returns the auditors and client organisations the caller may filter by, with the same scope as `GET /calendar`; the page shows two lists | **PASS** |
| 2 | Request assignee: client members were not offered | `GET /audits/{id}/client-contacts`, for provider users who manage requests or the calendar; the request form and the meeting form (engagement visibility only) list the client contacts | **PASS** |
| 3 | Conversation subject: the id was typed by hand | `GET /audits/{id}/conversations/subjects?subject_type=…` returns the subjects of the audit that the caller may see; the form shows a list (now also "vulnerability") | **PASS** |
| 4 | No single continuous E2E flow | `tests/e2e/full-flow.spec.ts`, 8 steps in one audit: create audit, assign team, task + meeting with the client, document request to a named contact with the client's answer, confirmed finding, remediation with client declaration, evidence-based retest (VERIFIED), reviewer approval of the report | **PASS** |
| 5 | Web coverage NOT EXECUTED | `@vitest/coverage-v8` added (same version as vitest); `npm run test:coverage`; CI runs it | **PASS** (figures in §3) |
| 6 | Roadmap out of date (reports, signatures, operations shown as not started) | `DEVELOPMENT_ROADMAP.md` rewritten from the sprint records, with a list of what remains | **PASS** |

## 2. Security fix found during the repair

**Problem.** A client user could open a conversation on a CVE match, or on its
remediation, that the auditor had not confirmed yet. That needed only the
identifier; the conversation then revealed that the match exists.

**Cause.** `client_may_see_subject` returned true for every subject other than reports
and tasks.

**Fix.** For vulnerabilities and remediations, the client may see the subject only when
the match status is client-visible (`CLIENT_VISIBLE`, confirmed by an auditor). The same
rule applies to:
- opening a conversation;
- listing conversations;
- the new subject list.

**Test.** `test_conversation_subjects_follow_client_visibility`:
- before confirmation: the subject is not offered and the request is refused (422);
- after confirmation: it is offered and allowed.

## 3. Tests

| Check | Result |
|---|---|
| Backend operations suite | **PASS**: 26 tests (3 new: calendar filters scope, client contacts, conversation subjects + visibility) |
| Web: tsc, lint, Vitest | **PASS**: 54/54 |
| Web coverage (Vitest, `src/lib` + `src/components`) | measured: statements 13.2%, lines 13.5%. Most components are covered by the E2E suites, not by unit tests |
| E2E continuous engagement (`full-flow.spec.ts`) | **PASS**: 8/8 |
| Full suites and CI | see the final report of the sprint |

No existing test was deleted, skipped or weakened.

## 4. Still open, and why

| Item | Status | Reason |
|---|---|---|
| R50: read access after a team suspension | **NOT IMPLEMENTED** | product decision needed; team-gated rights already stop |
| R51: formal finding contestation workflow | **NOT IMPLEMENTED** | product decision needed (states, who decides, effect on the report) |
| R24 QTSP, R32 SMTP, R36 domain, R8/R39 second host, R38 archive account | **INCOMPLETE** | external resources |
| Vault custody stages C–H | **NOT EXECUTED** | physical ceremony; C-01 to C-17 not met |
| Archive stack on the release digest (Sprint 06.7 FAIL) | **NOT EXECUTED** | needs a pilot redeploy, which is not allowed |
| Greenbone | **INCOMPLETE** (since Sprint 04) | needs a Greenbone server |
| Roadmap phases not started: OIDC, questionnaires, organisational risk register, AI document analysis, SIEM export, legal pages | **NOT IMPLEMENTED** | each needs its own sprint specification |
