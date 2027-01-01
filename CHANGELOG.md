# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased] — Launch preparation

### Added
- Two invented presentation audits for the free demonstration, loaded with one command
  (`.devcontainer/showcase.sh`, docs/DEMO.md).
- Reports signed with the auditor's own qualified certificate (`own_certificate`): registered by an
  administrator, signed on the auditor's computer, validated as strictly as a provider's signature.
- Page "Signing of reports" for administrators of audit firms: who signs, with which certificate.
- Download of the report with its signature inside.
- Public pages Contact, Privacy, Terms, Cookies in Romanian and English, marked as a draft until approved.
- `infra/production/`: one real server, with secrets, public certificate, backups to a locked archive and
  restoration; started, lost and restored in CI. Guide: `docs/LAUNCH.md`.
- Command `launch-check`: asks every service the platform needs before the first users.
- A free demonstration in GitHub Codespaces, for invented data only: `docs/DEMO.md`; started in CI.

### Changed
- The archive and journal tools accept the region of the storage.
- The first page no longer says that the platform is in development.

### Fixed
- A page changed before signing was accepted as the approved report (R154).
- A published report could be downloaded only without its signature (R155).
- About 24 error messages of reports, signing and compliance were shown as codes.
- The agent gateway passed on an address written by the executor (R156).

## [0.23.0] — 2026-12-31 — Sprint 23: stored files that stay readable, and a new key for them

### Added
- Migration `0029`: the last check of each stored file, and the names of the keys they need. Reversible; no
  existing row is changed.
- Commands `storage-status` and `storage-reencrypt`: which key each stored file needs, and moving all of
  them to the current one while people work.
- A nightly check compares stored files with their SHA-256; each within `CA_STORED_FILE_CHECK_DAYS` (30).
- Platform administration, "Stored files", in Romanian and English.
- In staging and production the application does not start without a key that stored files need.
- Tests: `test_stored_file_repairs.py`, `test_stored_files.py`, `test_stored_files_s3.py`,
  `test_stored_files_concurrency.py` (in CI), `test_stored_files_volume.py`, Vitest, E2E
  `stored-files.spec.ts`.

### Changed
- `backup-verify` covers every kind of stored file, the validations of signatures included, and tells
  a missing file from a changed one.
- The end of a letter's term waits for whoever is working on the file.

### Fixed
- The steps for a new storage key did not work with our Compose files (R141).
- Wrong settings for earlier keys were not noticed at start (R142), nor a new key under the name of the
  old one (R143).
- A missing or refused file gave a server error and left no trace (R144).
- `CA_SSO_PROXY_URL` and `CA_SSO_CA_BUNDLE` from `.env` never reached the application under Compose (R145).

## [0.22.0] — 2026-12-31 — Sprint 22: passkeys and security keys

### Added
- Migrations `0027` and `0028`: how a session was completed and its wrong answers; keys, open
  questions to them, codes turned off. Reversible; no existing row or event is changed.
- Passkeys and security keys: added, renamed and removed in Settings; used after the password, without
  a password, and in place of the code wherever the identity is confirmed again.
- With at least two keys, a person can turn off the codes of the authenticator app.
- `CA_PLATFORM_ADMIN_KEY_REQUIRED` (off): the administration opens only after signing in with a key.
- Library `webauthn` 3.1.0.
- Tests: `test_wrong_answers.py`, `test_user_keys.py`, `test_user_keys_concurrency.py` (in CI), Vitest,
  E2E `keys.spec.ts` with the browser's virtual device.

### Changed
- Replacing the authenticator asks for a code of the current one, or a key.
- The list of sessions says what each sign-in was completed with.
- A reset by an administrator also removes the keys.

### Fixed
- An open session and the password were enough to replace the authenticator (R132).
- Wrong passwords inside a session were never stopped (R133): five end it.
- An account without a password could not replace its authenticator (R134).
- A new authenticator did not end a change of address that waits (R135).

## [0.21.0] — 2026-12-30 — Sprint 21: a person's own account

### Added
- Migration `0026`: changes of address, and who has the right of platform administrator by whose
  decision. Reversible; no existing event or account is changed.
- A person changes the e-mail address of the account: identity confirmed again, a link to the new
  address, a link that stops it to the old one (R126).
- Platform administrators from the application: proposed, approved by another, accepted; taken back or
  given up, never the last one (R127). All are told, also when the command line is used.
- Recovery codes: how many are left, new ones, a message when one is used, a warning at two.
- "Account security" in Settings, with the latest security events of the own account.
- Settings `CA_EMAIL_CHANGE_HOURS`, `CA_PLATFORM_ADMIN_OFFER_DAYS`.
- Tests: `test_account_changes.py`, `test_own_account.py`, `test_platform_admins.py`,
  `test_own_account_concurrency.py` (in CI), Vitest, E2E `account.spec.ts` with a test mailbox.

### Changed
- An organisation cannot give access to a platform administrator.
- A change of name is an event of its own, `user.name_change`, with both names, and the
  administrators of the person's organisations are told.

### Fixed
- An unused reset or invitation link still set a password after the password was changed (R123).
- Nobody was told about a changed or reset password (R124).
- The log showed earlier events under the new name of a person (R125).
- Two sign-ins at the same moment could use the same recovery code.

## [0.20.0] — 2026-12-30 — Sprint 20: the security log

### Added
- Migration `0025`: which organisations an event is about, whether a platform administrator did it,
  two indexes. Reversible; no existing event is changed.
- "Security log" for an organisation's administrators: every event in plain words (RO/EN), search by
  period, person, kind, audit and result. A client sees what the audit firm and the platform
  administrators did with its data, and from when that is complete (R116).
- The log as a file, CSV or chained JSON lines, after confirming the identity again
  (`docs/SECURITY_LOG.md`).
- Notices to administrators: new administrator, authenticator reset, account locked, many downloads.
- The same page for platform administrators, for administrative events, removals included.
- A catalogue of every kind of event; one without a rule or a name fails a test.
- Settings `CA_SECURITY_LOG_FILE_MAX_DAYS`, `CA_SECURITY_LOG_FILE_MAX_EVENTS`,
  `CA_MANY_DOWNLOADS_FILES`, `CA_MANY_DOWNLOADS_MINUTES`.
- Tests: `test_security_log.py`, `test_security_log_kinds.py`, `test_security_log_files.py`,
  `test_security_log_concurrency.py` (in CI), `test_security_log_volume.py`, Vitest, E2E
  `security-log.spec.ts`.

### Changed
- The dashboard's latest events and an audit's history use the same words as the log.

### Fixed
- An organisation still saw the sign-ins, with IP address, of people whose access it had ended (R114).
- An organisation learned that a member had asked to be removed from the platform (R115).
- `audit-export` could leave out an event saved while it ran (R117).
- The history of an audit showed the client the audit team's internal work (R118).
- `docs/OPERATIONS.md` said that the table of the log is hash-chained. Only an exported file is.

## [0.19.0] — 2026-12-30 — Sprint 19: people who leave, and their data

### Added
- Migration `0024`: requests for removal with an append-only history, departures, the date an
  account was removed. Reversible; a removal that was carried out is not undone.
- "End access…" under "Members": what is open in somebody's name, and who takes it, for eleven
  kinds of work. Invitations nobody accepted can be taken back.
- "My data" in the settings: where the person appears, a copy (JSON and CSV), a request for
  removal.
- "People's data" for platform administrators: requests prepared by one and approved by another,
  a waiting period of 14 days in which they can be stopped, what stands in the way, the result.
- A search for people without an account, in the fields made for a person.
- `docs/PERSONAL_DATA.md` and a map of every text and JSON column; a new column without a class
  fails a test.
- Ended sessions and used links are deleted after 90 days (`CA_TECHNICAL_DATA_DAYS`). The task
  `people_maintenance`, five notification kinds, `CA_PERSON_REMOVAL_WAIT_DAYS`.
- Tests: `test_access_after_leaving.py`, `test_personal_data_map.py`, `test_people_leaving.py`,
  `test_person_removal.py`, `test_people_concurrency.py` (in CI), Vitest, E2E `people.spec.ts`.

### Changed
- Work without a responsible person reminds the people who can choose one.
- "Deactivate" under "Members" is now "End access…", after a look at what is open.

### Fixed
- A person without access to an audit still received its reminders and read earlier
  notifications (R105).
- The only administrator of a client could be deactivated without a warning (R106).

## [0.18.0] — 2026-12-29 — Sprint 18: the client's data and the end of a relationship

### Added
- Migration `0023`: exports, their parts, an append-only history, the planned end of a client's
  access. Reversible (`python -m app.cli exports-erase` first).
- "Our data" for client administrators: everything the client's pages show and the files in
  their original form, as a ZIP with pages to read offline, CSV, JSON, a manifest and SHA-256
  sums (`docs/DATA_EXPORT.md`). Asking needs the password and a new authenticator code; the
  other administrators are told; the copy is deleted for good after 7 days.
- Files that were disposed of, are in quarantine, are missing or were altered are named with the
  reason.
- "Ending the relationship" for the platform administrator: announced date, checklist. Nothing
  is deleted and nothing happens by itself.
- Deactivating an organisation shows first what it affects.
- Five notification kinds, the task `data_export_maintenance`, the command `exports-erase`.
- Tests: `test_inactive_organizations.py`, `test_export_coverage.py`, `test_data_export.py`,
  `test_relationship_ending.py`, `test_client_data_concurrency.py` (in CI), a volume
  measurement, Vitest, E2E `data-export.spec.ts`.

### Changed
- A problem to fix reads only its own risk, not all the client's risks, when it is exported.

### Fixed
- Technical tests of a deactivated client or audit firm could still be created, handed out and
  started, and its agent still connected (R98).

## [0.17.0] — 2026-12-29 — Sprint 17: compliance that can be proven and followed

### Added
- Migration `0022`: the list an audit uses for a framework, lists a client offers to an
  audit, the sources of a conclusion; the kind `compliance` in the client's list `REM-nnn`.
- Own lists of controls for an audit firm or a client: import from CSV or JSON with a
  preview, versions, source, licence statement, review, export.
- Sources of a conclusion: technical evidence, accepted document, reviewed answer, or an
  observation the auditor writes down (interview or inspection).
- Web (RO/EN): a page per framework and per control for the team; "Compliance" for the client
  (published conclusions, audits side by side); "Lists of controls" for administrators.
- Several controls marked "not applicable" with one reason.
- Non-compliances enter the client's list once the audit is completed and the compliance
  report published; a later audit can record its own new assessment as the verification.
- Compliance report, template version 5: sources of each conclusion, frameworks not assessed,
  earlier non-compliances.
- Tests: `test_compliance_following.py`, `test_compliance_concurrency.py` (in CI),
  `test_import_order.py`, Vitest, E2E `compliance.spec.ts`.

### Changed
- **"Compliant" and "partially compliant" without a source, and "partially compliant" and
  "not compliant" without a recommendation, are refused** (422, and in the database).
- The list of an audit is fixed by its first assessment.

### Fixed
- A scope with DORA, PCI DSS or SOC 2 was approved and reported without saying that these
  frameworks could not be assessed (R91).
- A control could be recorded as compliant without any source (R92).

## [0.16.0] — 2026-12-29 — Sprint 16: following findings and vulnerabilities after an audit

### Added
- Migration `0021`: the client's list of problems to fix (`REM-nnn`), occurrences per audit,
  updates, verifications, shares, append-only events; the trigger `client_fix_guard`.
- When an audit is completed, its confirmed problems that are not verified as fixed enter the
  client's list. A client administrator brings in the audits completed before. The same
  problem (same asset and rule, or same asset, product and CVE) is one entry.
- Owner, plan, due date, progress, proposed dates and scanned files for findings and
  vulnerabilities. The client declares a fix ("not verified"); it cannot verify, close or
  change a severity.
- Verification with evidence by the original team after its audit, and by the team of a
  running audit the client shared the entry with. A later audit that confirms the problem
  reopens the entry.
- A client is told once when a CVE it still has to fix enters KEV; the entry shows the CVSS
  score then and now.
- Web (RO/EN): the page "To fix" for client members, "From earlier audits" in the technical
  part of an audit, the problems that stay unfixed shown before an audit is completed.
- Technical report, template version 3: problems from earlier audits. The client's list as an
  HTML record.
- Nine notification kinds, four client dashboard counters, daily reminders
  (`client-fixes-daily`).
- Tests: `test_frozen_audits.py`, `test_client_fixes.py`, `test_client_fix_concurrency.py` (in
  CI), Vitest, E2E `client-fixes.spec.ts`.

### Changed
- **Every write inside a completed or cancelled audit is refused** (409), except a short,
  justified list: remediation, retests and exceptions of vulnerabilities, reports, safety
  stops, read receipts.
- In a completed audit a retest with the result "fixed" needs evidence newer than the audit.
- Reminders about an expired exception or a late remediation of a completed audit go to the
  client, with a link to the page where something can be done.

### Fixed
- After completion a technical finding could still be rejected or its severity lowered (R86).
- Matches of completed audits were marked "needs review", although no decision was possible
  there any more.

## [0.15.0] — 2026-12-27 — Sprint 15: declared security gaps of the web application

### Added
- Content-Security-Policy with a nonce per request, enforced on every page; no
  `unsafe-inline` or `unsafe-eval` for scripts. `CSP_REPORT_ONLY` switches to reporting; the
  platform administrator sees when it is on.
- `POST /security/csp-reports`: violation reports, limited in number and size, logged without
  query strings, identifiers or page content.
- Replacing `CA_ENCRYPTION_KEY`: `CA_ENCRYPTION_PREVIOUS_KEYS` (decrypt only) and the commands
  `crypto-status` and `crypto-reencrypt`. Migration `0020` (one trigger function).
- Accessibility check (axe, WCAG 2.2 A and AA) over every kind of page each role can reach, in
  Romanian and English, and a keyboard check of the main flows, in the E2E suite. No
  conformity is claimed.
- Tests that fail for a write endpoint without a rate limit, a page or file answer without a
  policy, a report section without a name in the interface, and a dashboard whose number of
  queries grows with the number of audits.
- A translated "page not found" page.

### Changed
- All pages are generated per request (a nonce must not repeat) and are not cached.
- Dashboards: queries that ran once per audit or loaded whole lists are now grouped counts.
- Darker warning, success and error colours; links inside texts are underlined; progress bars
  have a name; the raw evidence of a vulnerability can be scrolled by keyboard.

### Fixed
- `DELETE /auth/sso/link` had no rate limit.
- The report form showed raw keys instead of the names of the sections added since Sprint 08.

## [0.14.0] — 2026-12-27 — Sprint 14: following a client's risks across audits

### Added
- Migration `0019`: the client's risk list (`CRK-nnn`), one assessment per audit, updates,
  shares with audits, append-only events; a nullable origin on audit risks; the trigger
  `client_risk_guard`.
- When an audit is completed, the open risks of its shared register enter the client's
  list. A client administrator brings in the audits completed before.
- Between audits the owner records progress, proposes a date and declares the treatment
  done ("not verified"). A client administrator decides dates, and changes the owner, the
  plan and the due date. No client action changes a level.
- "Review by" dates of accepted risks count: reminders 30 and 7 days before, then
  "acceptance expired". Nothing reopens by itself.
- A client administrator shares chosen risks with a running audit. Its team takes them over
  as unrated risks; the new assessment goes to the same `CRK` entry.
- Change over time per risk (only the four levels are compared), a mark for a different
  methodology, "same risk" marks that can be undone, the list as an HTML record (RO/EN).
- Web (RO/EN): the page "Risks" for client members, "From earlier audits" in the audit's
  "Risks" tab, the risks that stay open shown before an audit is completed.
- Report "Risk register", template version 3: the earlier level and what the client declared.
- Eight notification kinds, four client dashboard counters, daily reminders
  (`client-risks-daily`).
- Tests: `test_client_risks.py`, `test_client_risk_concurrency.py` (in CI), Vitest, E2E
  `client-risks.spec.ts`.

### Fixed
- Treatment reminders were still sent for completed audits, to a page where nothing could
  be recorded. They now come from the client's list.
- Closing a risk that was never rated failed with an internal error (since 0.9.0). The API
  now answers 422 `risk.rating_required`, and the page does not offer it.
- A change to an audit risk now checks again, under lock, that the audit is still open.

## [0.13.0] — 2026-12-27 — Sprint 13: single sign-on (OIDC) per organisation

### Added
- Migration `0018`: SSO connections in versions, their domains, linked identities, sign-in
  attempts and append-only events; triggers `sso_guard` and `sso_domain_guard`.
- Single sign-on with OpenID Connect (authorization code with PKCE), one connection per
  organisation. One administrator writes and tests it, another puts it into use; one can
  disable it at once.
- The company account replaces the password only: the platform's authenticator is always
  asked, and the session opens only the organisation whose provider signed the person in.
- Existing accounts are linked once, with password and authenticator. A pending invitation
  is completed with the company account. No accounts or roles are created.
- "SSO required" per organisation, off by default; administrators keep the password as a
  fallback, and its use is reported.
- "My sessions" and linked company accounts in the account settings, for everybody.
- Provider organisations can prove domains by DNS too.
- Web (RO/EN): the page "Single sign-on (SSO)", company account on the sign-in page, page
  that confirms a link.
- Seven notification kinds, two dashboard counters, daily reminders (`sso-daily`).
- Tests: `test_sso.py`, `test_sso_protocol.py`, `test_sso_concurrency.py`,
  `test_sso_keycloak.py` (own CI job, Keycloak pinned by digest), Vitest, E2E `sso.spec.ts`.

### Changed
- Every access rule reads the memberships the **session** opens (`auth.memberships`), not
  all those of the person. A test refuses any other use.
- Notifications carry their organisation, so that an SSO session lists only its own.
- The web proxy forwards a redirect only when it stays on the same site.
- New dependencies: `pyjwt[crypto]`, and `httpcore` declared directly.

### Removed
- `users.idp_issuer` and `users.idp_subject`, never used.

## [0.12.0] — 2026-12-26 — Sprint 12: data retention, legal hold and controlled disposal

### Added
- Migration `0017`: retention policies, legal holds (`HLD-nnn`), disposal lists
  (`DSP-nnn`) with their items, append-only events; the trigger `retention_guard`;
  `retain_until` and `purged_at` on technical evidence.
- Retention policy per provider organisation, in versions, approved by a second
  administrator. Periods are counted from the closing of the audit.
- Legal hold on an audit or a client; placed by one administrator, lifted by two. It
  blocks every deletion of files after the antivirus scan, including the automatic job.
- Disposal lists: built monthly or on demand, reviewed by one administrator, approved by
  another, then executed file by file with every condition checked again. A disposal
  record (HTML, RO/EN) for the provider and for the client.
- Read notifications are removed after their period (automatic).
- Web (RO/EN): the page "Data retention" for provider and client administrators, the
  disposal list page, the hold badge on audits and "content deleted on <date>" on files.
- Five notification kinds, one reminder per list, six dashboard counters.
- Tests: `tests/test_retention.py`, `tests/test_retention_concurrency.py` (in CI), S3
  tests on a versioned bucket, Vitest, E2E `retention.spec.ts`.

### Changed
- `backup_verify` also checks operation files, library versions and vulnerability
  documents, and ignores disposed evidence.
- The S3 identity needs three more permissions (`docs/OPERATIONS.md` §3 and §32).
- Downloading a file whose content was deleted answers 410 `document.disposed`.

### Fixed
- On a versioned S3 bucket a purge only hid the object: its content stayed readable by
  version id while the record said "purged". Every version is now removed, and a file is
  marked as disposed only when none remains.
- Tests that read today's date when loaded failed when a run crossed midnight UTC; they
  now read it at the time of use (assertions unchanged).

## [0.11.0] — 2026-12-26 — Sprint 11: formal contestation of findings

### Added
- Migration `0016`: contestations (`CTS-nnn`), their library documents and append-only
  events; the trigger `finding_contestation_guard`; one open contestation per item
  (partial unique index); four eyes as a check constraint.
- Contestation API: client administrators and remediation owners contest a confirmed
  finding or vulnerability with files or library versions as evidence, answer a request
  for evidence and withdraw; the team responds; an independent reviewer decides.
  Opening one changes nothing.
- An upheld decision applies exactly one change: rejected (not a real problem or out of
  scope), lower severity, lower remediation priority, or an exception request for a
  compensating control.
- Due dates (response 10 days, decision 5 days), one extension each by the lead,
  reminders, dashboard counters and eight notification kinds.
- Reports: snapshot key `contestations`; technical and executive templates v2.
- Web (RO/EN): the audit tab "Contestations", the contestation page, the "Contest" form
  and "contested" badges on findings, vulnerabilities and risk sources.
- Tests: `tests/test_contestations.py`, `tests/test_contestation_concurrency.py` (in CI),
  Vitest, E2E `contestations.spec.ts`.

### Changed
- A report is not approved while a contestation is open, or when one was opened or closed
  after the version was generated. An audit with an open contestation is not completed.
- Overdue remediations no longer count vulnerabilities rejected as false positives.
- The dashboard limitation `contested_means_needs_review` is gone.

### Fixed
- `test_progressive_lockout_and_security_mail` read events without an order and could
  fail at random; the query is now ordered (the assertion is unchanged).

## [0.10.0] — 2026-12-25 — Sprint 10: client document library

### Added
- Migration `0015`: library documents (`DOC-nnn`), versions, shares, reviews, evidence
  links and library events. Versions are immutable (trigger `library_version_guard`);
  reviews and events are append-only; a share's decider must differ from its requester
  (check constraint); one open share per audit and version (partial unique index).
- Library API for client administrators and client users: documents with type,
  classification, owner, tags, review and expiry dates; DRAFT / ACTIVE / ARCHIVED (never
  deleted); versions uploaded through quarantine and the antivirus scan; downloads
  audited; append-only history; `Idempotency-Key` on creation.
- Sharing a frozen version with an open audit of the same client; four eyes for
  restricted documents (a second client administrator); revocation while the audit is
  open, which withdraws the team's links and risk sources.
- Audit side: shared versions with reviews (accepted / outdated / insufficient, notes for
  the client and internal notes) and links to compliance controls, findings,
  vulnerability matches and risks (risk sources of kind `document`); restricted
  downloads only for the lead auditor and team reviewers, every attempt audited.
- "Choose from library" in request answers and FILE-question answers: the version is
  shared if needed and copied into a new audit file, rescanned, with its provenance.
- Reports: snapshot key `library_documents`; compliance template v4 and risk-register
  template v2 add "Client documents the audit relied on" (earlier versions unchanged).
- Dashboards and maintenance: documents to review (lead), documents expiring and
  approvals waiting (client); review and expiry reminders; six notification kinds.
- Web (RO/EN): `/app/documents` and `/app/documents/[id]`, the audit tab "Documents",
  the library picker in requests and questionnaires.
- Tests: `tests/test_library.py`, `tests/test_library_concurrency.py` (in CI), Vitest
  for the library helpers and components, E2E `documents.spec.ts`.

### Changed
- `GET /audits/{id}` permissions gain `manage_documents` and `review_documents`.
- Web `NOTIFICATION_KINDS` now also lists the questionnaire and risk kinds added in
  Sprints 08 and 09 (they were missing from the client list, so their preference
  toggles were not shown).

### Fixed
- During the sprint: the new trigger function now has a fixed `search_path` (caught by
  the existing `test_db_roles` check).

### Not changed
- A document never sets a compliance status, a risk level, a finding or the verdict.
- Vault and the pilot were not touched. The product is not production-ready.

## [0.9.0] — 2026-12-24 — Sprint 09: organisational risk register

### Added
- Migration `0014`: risk methodologies, versions (definition JSONB, SHA-256 when
  published), methodology events, risk registers (one per audit), risks (`RSK-nnn`),
  ratings, sources, acceptances, client updates and risk events. Published versions are
  frozen by the trigger `risk_methodology_version_guard`; ratings and events are
  append-only.
- A closed methodology grammar (3–5 level likelihood and impact scales in RO/EN, a
  monotonic matrix of low / medium / high / critical, impact categories, an acceptance
  threshold) and a synthetic 5×5 starter methodology.
- Methodology library API (create, edit draft, publish, retire, new version, archive,
  history) for provider organisation administrators and lead auditors.
- Risk register in an audit: create from a published version, share with the client,
  risks with threat / vulnerability / consequence / categories / assets / controls,
  inherent and residual ratings read from the matrix, status workflow, treatment with a
  client owner and due date, sources (confirmed vulnerabilities and findings,
  compliance gaps, reviewed answers) as links only, suggestions, history;
  `Idempotency-Key` on creation.
- Acceptance: requested by the client owner; recorded at once within the threshold;
  above it, approved or rejected only by an independent team reviewer (four eyes).
- Client updates: comments, treatment proposals and progress, applied or declined by
  the audit team.
- Reports: new report kind `risk_register` (template v1, heat maps as tables) and
  compliance template v3 with a risk summary (v1 and v2 unchanged).
- Dashboards and maintenance: open / high / overdue risk counters, pending acceptances
  for the reviewer, risks owned for the client; treatment due-date reminders; five
  notification kinds.
- Web (RO/EN): `/app/risk-methodologies` library and matrix editor, the audit tab
  "Risks" (register, heat maps, risk panel, ratings with a matrix preview, sources,
  acceptance, client updates).
- Tests: `tests/test_risks.py`, `tests/test_risk_concurrency.py` (in CI), Vitest for the
  matrix lookup and the components, E2E `risks.spec.ts`.

### Changed
- `GET /audits/{id}/client-contacts` also serves provider users who manage the audit's
  risks (to name a risk owner).

### Not changed
- No risk is ever created, rated, accepted or closed automatically.

## [0.8.0] — 2026-12-24 — Sprint 08: questionnaires and evidence feeding compliance

### Added
- Migration `0013`: questionnaire templates, versions (definition JSONB, SHA-256 when
  published), control links, template events, audit questionnaires, answers and
  questionnaire events. Published versions are frozen by the trigger
  `questionnaire_version_guard`; event and link tables are append-only.
- A closed definition grammar with eight question types, RO/EN texts, required
  questions, display conditions (`all` / `any` / `not` / comparisons on earlier
  questions only) and links to compliance controls; a synthetic starter questionnaire.
- Template library API (create, edit draft, publish, retire, new version, archive,
  history) for provider organisation administrators and lead auditors.
- Questionnaires in an audit: send, client answers (conditional questions, cleared
  answers that no longer apply, AV-scanned file answers), submit, per-answer review
  (accepted / clarification needed / not verifiable), clarification requests (Sprint 07
  requests), return and completion; `Idempotency-Key` on creation.
- Compliance: answers linked to a control shown to the auditor; compliance report
  template v2 with the section "Information provided by the client" (v1 unchanged).
- Dashboards and maintenance: questionnaire counters and deadline reminders; four
  notification kinds.
- Web (RO/EN): `/app/questionnaires` library and editor with preview, the audit tab
  "Questionnaires" (client form and auditor review), "Client answers by control" on the
  compliance page.
- Tests: `tests/test_questionnaires.py`, `tests/test_questionnaire_concurrency.py`
  (in CI), Vitest for the evaluator and the components, E2E `questionnaires.spec.ts`.

### Not changed
- No compliance status, risk score or verdict is ever set from an answer.

## [0.7.1] — 2026-12-24 — Sprint 07.1: repairs

### Added
- `GET /calendar/filters`, `GET /audits/{id}/client-contacts` and
  `GET /audits/{id}/conversations/subjects`, with pickers in the calendar, request,
  meeting and conversation forms.
- E2E `full-flow.spec.ts`: one continuous engagement from audit creation to report
  approval.
- Web unit-test coverage (`npm run test:coverage`, also in CI).

### Fixed
- A client could open a conversation on a CVE match or remediation not yet confirmed
  by an auditor; now refused, and hidden from the client's lists.
- `DEVELOPMENT_ROADMAP.md` brought up to date.

## [0.7.0] — 2026-12-23 — Sprint 07: audit operations, client delivery & platform workflow

### Added
- Migration `0012`: team assignment details and status with `audit_team_events`;
  calendar events with attendees and history; audit tasks and events; document
  requests and events; operation files; conversations, messages and receipts;
  remediation lifecycle and events; notification e-mail state. History tables are
  append-only (grants and trigger); workflow tables are never deleted.
- Services and API for team status and history, calendar (explicit time zone,
  overlap prevention, reschedule and cancel, general / per-auditor / per-client
  views), tasks, client requests (AV-scanned versioned files, review and decision,
  expiry), remediation lifecycle (plan, retest request; VERIFIED only by auditor
  retest), conversations, and role dashboards. `Idempotency-Key` on creates.
- Notifications: 13 new kinds, e-mail delivery state (unavailable without SMTP),
  per-user e-mail budget, the maintenance beat task (reminders, due and overdue
  notices, request expiry).
- Web (RO/EN): audit "Operations" tab (tasks, calendar, requests, conversations),
  team operations and history, remediation lifecycle card, global calendar,
  operations dashboard.
- Tests: `test_operations.py`, `test_operations_concurrency.py`, Vitest unit and
  component tests, E2E `operations.spec.ts`; `vuln.spec.ts` checks the lifecycle.

### Changed
- The web proxy forwards `Idempotency-Key`.
- `AuditPermissions` gains operations UI hints.
- The migration downgrade test re-applies grants after `upgrade head`.

## [0.6.0] — 2026-12-11 — Sprint 06: audit reporting, evidence consolidation & human approval

### Added
- Migration `0008`: `reports`, `report_versions`, `report_version_events`,
  `report_item_decisions`, `report_signatures`, `compliance_assessments`. Database
  triggers and CHECK constraints protect the report history:
  - state machine;
  - frozen snapshot and template;
  - one-time approval, artifacts and publication;
  - four-eyes;
  - snapshot hash recomputed by PostgreSQL;
  - append-only history;
  - no DELETE or TRUNCATE.
- Report engine (`app/services/reports/`):
  - deterministic data snapshot (canonical JSON, SHA-256);
  - templates `executive@1`, `technical@1`, `compliance@1`, `evidence_annex@1` in
    Romanian and English;
  - HTML (sandboxed, escaped) and PDF (reportlab, DejaVu fonts, table of contents,
    page X of Y, header and footer, DRAFT watermark or FINAL marking, reproducible
    bytes).
- Workflow:
  - DRAFT → AUDITOR_REVIEW → REVIEWER_APPROVAL → APPROVED → SIGNATURE_PENDING → SIGNED
    → PUBLISHED, plus SIGNATURE_FAILED, SUPERSEDED and INVALIDATED;
  - justified auditor decisions per item;
  - four-eyes approval;
  - final artifacts stored once, at approval;
  - verification endpoint (hash, storage, reproducibility, signature).
- `SignatureProvider` interface with a `disabled` default and a `sandbox` provider for
  tests (refused in staging and production).
- Compliance catalogue `control-catalog/1`: ISO/IEC 27001/27002, NIST CSF 2.0, CIS
  Controls v8.1, OWASP ASVS 4.0.3, OWASP Top 10 2021, GDPR, NIS2, each with its
  completeness. Append-only auditor assessments with six statuses.
- API: report, version, decision, transition, signature, verify, render, snapshot,
  compliance and dashboard endpoints (`docs/API.md`). New permissions `report:manage`
  and `compliance:assess`.
- Web (RO/EN):
  - reports list, report and version pages (preview in a sandboxed iframe, sections,
    texts, decisions, approval, history, verification, PDF download, signature
    status);
  - compliance assessment page;
  - reports dashboard (in work, in review, approved, signed, published).
- Tests: 44 API tests (`tests/test_reports.py`) and 10 e2e tests
  (`tests/e2e/reports.spec.ts`).
- Docs: `docs/sprints/SPRINT_06.md`, `docs/REPORTING_ARCHITECTURE.md`,
  `docs/REPORT_TEMPLATES.md`, `docs/EVIDENCE_MODEL.md`; risks R24–R29.

### Changed
- Module catalogue: "Compliance" and "Reports" move from planned to **limited**. "Electronic
  signature" stays **planned**.
- The web API proxy forwards `X-Content-SHA256`.
- `Framework` gains `owasp_top10`.

### Not changed
- No stored report, risk assessment or EPSS history is recalculated. No existing control
  was removed. No qualified signature, no certification and no legal compliance
  statement. Sprint 07 not started. The product is not production-ready.

## [0.5.2] — 2026-12-10 — Sprint 05.2: independent agent validation, FIRST verification & intelligence integrity

### Added
- Migration `0007`: database triggers make the EPSS score history
  (`vulnerability_epss_scores`) immutable (no UPDATE, DELETE or TRUNCATE by any SQL
  path); 10 integrity tests, with a negative control.
- CVSS v3.1 comparison with FIRST's official calculator (`apps/api/scripts/first_cvss31/`):
  pinned SHA-256, isolated Node context; 0 differences on 62 094 scores; runs in CI.
- `distro-cpe-map/2`: 38 entries / 84 names, each with provenance (NVD CPE dictionary,
  Debian/Fedora/Alpine package metadata, CVE cross-check), version rules and limits;
  generated by `scripts/verify_distro_cpe_map.py` + `scripts/build_distro_cpe_map.py`.
- Opt-in agent validation on a Linux VM (`apps/api/tests/test_vm_agent.py`).
- Risk validation scenarios in Romanian and English (values unchanged, tested).
- Docs: `docs/sprints/SPRINT_05_2.md`.

### Changed
- `GET /vulnerabilities/risk-model/validation`: scenario `title`, `justification` and
  `missing_information` are `{en, ro}` objects.
- CPE map: removed `nginx:nginx` (deprecated, in no CVE configuration), `libssl1.1` and
  `curl-minimal` (not found in current archives); added `f5:nginx_open_source`.

### Not changed
- Risk model `cyberaudit-risk/1` stays active, `/2` inactive; no stored assessment or
  signed report recalculated. No active ZAP/Greenbone scan, no remote shell, no package
  modification. Windows inventory NOT IMPLEMENTED. Not production-ready.

## [0.5.1] — 2026-12-10 — Sprint 05.1: risk model validation, software inventory & intelligence hardening

### Added
- Local-agent operation `inventory.packages` (dpkg / apk / rpm, read-only, local host
  only) and profile `SOFTWARE_INVENTORY_READONLY`; ingestion with platform provenance,
  batch validation, re-collection and retirement; `software_inventory_collections`.
- Matching rule `cpe-version-rule/2` for distribution packages (VERSION_AMBIGUOUS when a
  backport is possible) with the explicit map `distro-cpe-map/1`.
- EPSS offline import (admin API + CLI) with strict validation, limits, per-date score
  history (`vulnerability_epss_scores`) and provenance; API sync writes the same history.
- CVSS v3.1 temporal / environmental context per match (internal calculation, never
  labelled as NVD); v3.0 / v4.0 / v2 refused (INCOMPLETE).
- Methodological validation of the risk models (13 versioned scenarios, API, page, test);
  risk model `cyberaudit-risk/2` seeded inactive; auditor verification of compensating
  controls.
- Web: collected-inventory table and collections on the asset page, audit inventory page,
  EPSS import page, risk-validation page; module catalogue states AVAILABLE / LIMITED /
  PLANNED / DISABLED.
- Docs: `docs/sprints/SPRINT_05_1.md`; risks R22–R23.

### Changed
- Technical evidence may arrive in several parts (`part` column) for multi-part
  operations only; duplicate results of other operations are refused.
- Module catalogue: technical audit, vulnerabilities and risk shown as LIMITED.

### Security
- R4 mitigated: the ZAP API key is passed as a secret file and no longer appears in ZAP
  logs; CI fails if it does.

## [0.5.0] — 2026-12-10 — Sprint 05: vulnerability intelligence & risk assessment

### Added
- Collectors for NVD CVE API 2.0 (incremental by last-modified window, bounded paging,
  optional API key), CISA KEV catalogue and FIRST EPSS, with run provenance
  (`feed_sync_runs`), raw + normalised storage, SHA-256 and change history; scheduled
  Celery tasks (off unless `CA_VULN_FEEDS_ENABLED`), platform-admin manual sync, CLI
  `vuln-import` for NVD and KEV files.
- CVSS v3.1 and v4.0 vector validation and recomputation; UNKNOWN when missing.
- Conservative correlation rule `cpe-version-rule/1` with six match classes, evidence
  snapshot and confidence; never confirms automatically.
- Asset business context with history, software inventory with source and verification.
- Risk model `cyberaudit-risk/1` (internal, versioned, explainable), preview and
  append-only assessments; P1–P4 priorities.
- Auditor workflow (decisions, links to technical findings, queue), remediation with
  client progress, retests with evidence, closing, comments, evidence documents with
  antivirus, exceptions with four-eyes approval, expiry and review reminders.
- Web pages (RO/EN): CVE catalogue and detail, asset context, audit vulnerabilities,
  review queue, match detail, exceptions, organisation dashboard.
- Docs: `docs/VULNERABILITY_INTELLIGENCE.md`, `docs/RISK_SCORING_METHODOLOGY.md`,
  `docs/CVE_DATA_SOURCES.md`, `docs/sprints/SPRINT_05.md`; risks R16–R21.

### Fixed (during the sprint)
- Feed freshness counted targeted single-CVE fetches and file imports as dataset syncs.
- Evidence file inputs selected before hydration were lost on submit.

### Not implemented
- Agent software inventory, EPSS file import, report integration.

## [0.4.2] — 2026-12-10 — Sprint 04.2: operational hardening, cancellation safety, deployment validation

### Added
- Agent cancellation model: socket abort on stop (TLS socket registered before the
  handshake), nmap process-group kill, per-operation and task deadlines, watchdog,
  10 s grace then exit status 4 for an unresponsive worker; DNS bounded to 5 s.
- Platform `halt_state` on tasks and the executor `termination` report; task page shows
  whether the stop was confirmed by the executor.
- Audit actions `technical.task_claim`, `technical.task_start`, `technical.task_halt`,
  `agent.offline`, `agent.online`; richer `technical.task_result` details.
- `KeyProvider` interface (local only; `kms`/`hsm` refused), production key-material
  validation, `technical-keys-check`; agent refuses group/other-readable key files.
- Real ZAP 2.17.1 in CI (passive only) and opt-in `zap` Compose service (no published
  port, capabilities dropped, resource limits, `-silent`).
- `docs/RISK_REGISTER.md`, `docs/sprints/SPRINT_04_2.md`.

### Fixed
- Agent gateway re-resolves the API name (stale address → HTTP 502 after the API
  container was recreated).
- Database outage: controlled 503 `server.unavailable` instead of a dropped connection.
- Redis outage: rate limiter fails closed with 503 instead of a bare 500.
- systemd unit no longer restarts in a loop on configuration errors
  (`RestartPreventExitStatus=2 3`).
- Configuration validation errors no longer echo secret values.
- `CA_GREENBONE_ENABLED=true` is refused; UI text says "not implemented".
- SECURITY.md wrongly described the ZAP integration as using a spider.

## [0.4.1] — 2026-12-09 — Sprint 04.1: operational verification and security validation

### Fixed
- Agent: the gateway CA bundle given at enrolment is copied into the state directory;
  the documented Compose enrolment left the cloud scanner unable to start.
- Agent: `enroll`, `run` and `renew` refuse to run as a user other than the owner of the
  state directory (a `renew` as root made the service crash-loop).
- Agent: a certificate renewed by `cyberaudit-agent renew` while the service runs is
  reloaded instead of being treated as a revocation (exit 3).
- Agent: the nonce store is created with mode 0600 whatever the umask.

### Added
- Verification tests (API 6, agent 11, assertions in the mTLS end-to-end test) and the
  verification report `docs/sprints/SPRINT_04_1.md`.

### Documentation
- Compose restart procedure, agent commands as the agent user, offline behaviour, stop
  latency of blocking reads, key-management (no HSM/KMS) risks and recovery.

## [0.4.0] — 2026-12-09 — Sprint 04: hybrid technical audit engine

### Added
- **Technical audit engine** with a single authorization gate re-checked at creation,
  claim, start and every progress report; PostgreSQL task queue; seven fixed low-impact
  profiles (`PASSIVE_RECON`, `DNS_SECURITY`, `TLS_SECURITY`, `HTTP_SECURITY`,
  `LIMITED_TCP_CONNECTIVITY`, `WEB_PASSIVE_ANALYSIS` (off by default),
  `INTERNAL_ASSET_DISCOVERY`); client consent for profiles that require it.
- **Executors** (`apps/agent`): one runtime for the cloud scanner and the client-side
  local agent; outbound pull over mTLS through an nginx gateway, per-request ECDSA
  signatures with nonces, Ed25519-signed tasks bound to the executor, netguard
  (resolve once, validate, pin), fixed operations (DNS, TLS, HTTP headers/cookies, Nmap
  TCP connect on profile ports, passive ZAP, local discovery). No shell, no arbitrary
  commands. Systemd unit, install/uninstall scripts, non-root scanner image.
- **Agent management:** single-use hashed registration tokens, enrolment with CSR,
  automatic certificate renewal (new local key), immediate revocation, heartbeats with
  key distribution.
- **Evidence** with SHA-256 integrity verification, review and download logging;
  **findings** from 28 deterministic rules with seven statuses and mandatory human review.
- **Emergency stop** at task, audit, agent, organisation and platform level.
- Web: Technical audit dashboard, profiles, execution history, cloud scanner, local
  agents, per-audit tasks, task details, evidence and findings pages (ro/en).
- Migration `0004`; docs `docs/TECHNICAL_ENGINE.md`, `docs/AGENT.md`; Compose profile
  `technical` (gateway + cloud scanner); CI job for the agent and nginx for the API e2e.

### Changed
- `GET /audits/{id}` permissions include technical UI hints.
- Gate copy in the web app: technical checks now run through the authorized engine.

### Changed tests (justified)
- `test_security_primitives.py`: the production settings fixture includes the Sprint 04
  mandatory settings (agent CA, signing key, gateway secret); no case removed or relaxed.
- `tests/e2e/workflow.spec.ts`: one text assertion updated because the gate copy changed
  from "no scanners" to "checks run only through the authorized engine".
- `technical_helpers.ready_engagement` gained optional `network`/`asset_ip` parameters.

### Not complete
- Greenbone/OpenVAS integration: stub only (**INCOMPLETE**).

## [0.3.0] — 2026-12-09 — Sprint 03: security hardening, platform administration, audit teams

### Added
- **Antivirus:** every upload is stored encrypted in quarantine and scanned by ClamAV
  (clamd INSTREAM, async Celery task or inline). Only an `OK` verdict makes a document
  `clean`; infected files are deleted (signature, engine, date kept, uploader and managers
  notified); scan errors keep the file quarantined and are retried (beat, every 10 min) or
  rescanned on demand. Downloads and approvals require a clean scan.
- **Storage hardening:** AES-256-GCM envelope encryption per object with key ids
  (rotation), per-organisation key prefixes enforced by the store, SHA-256 verified on
  every read, per-document retention with optional S3 Object Lock and a daily purge,
  optional SSE-S3/KMS, Public Access Block for app-managed buckets, least-privilege IAM
  example. S3 tests run against SeaweedFS in CI.
- **Rate limiting** per user and per IP for write, upload, download, admin, sensitive
  and recovery operations (configurable; 429 + audit event).
- **Account lifecycle:** password reset and email invitations with single-use hashed
  tokens; member role change, deactivation/reactivation with self-change and last-admin
  protection.
- **Platform administration** API and UI: organisations, provider↔client links (revocation
  revokes authorizations and makes audits read-only), users (deactivation revokes
  sessions), administrative history.
- **Audit teams:** Lead Auditor, Auditor, Technical Specialist, Compliance Specialist,
  Reviewer, Observer with explicit permissions; only a reviewer who is not the lead can
  complete an audit; nobody edits their own membership.
- **Notifications:** in-app centre and email for audit assignment, scope submitted/
  approved/rejected, authorization submitted/approved/revoked/expiring, document rejected
  by the antivirus and audit status changes; per-kind preferences; de-duplicated.
- **Proof of asset control:** domain verification via a unique, expiring DNS TXT token
  with recorded evidence; IP range attestations with a clean signed document and a second
  client administrator's confirmation; new gate check `asset_control_verified`. No
  active scanning.
- Authorization submission step (`/submit`) with notification of client approvers.
- Web: Members, Administration, Team, Notifications (bell + page + preferences), Asset
  control, forgot/reset password and invitation pages, scan status badges and rescan.
- Migration `0003`; docs `docs/OPERATIONS.md`; 58 new API tests, 5 new Playwright tests.

### Changed
- Team-scoped organisation role: an `auditor` no longer manages scopes/authorizations of
  every audit of the firm — only through their team role.
- Moving an audit to COMPLETED now requires `audit:review` (independent reviewer).
- Staging/production refuse to start without `CA_STORAGE_ENCRYPTION_KEY`, with antivirus
  disabled, or with a non-https `CA_APP_BASE_URL`.
- Docker Compose: `clamav` and Celery `beat` services, storage key and AV settings.
- CI: real ClamAV and SeaweedFS services for API tests; ClamAV for e2e.

### Changed tests (justified)
- `test_audits.py::test_status_transitions_are_validated`: the lead auditor can no longer
  complete the audit (four-eyes rule); the test now asserts the 403 and completes the
  audit as a team reviewer.
- `test_audits.py::test_active_testing_gate`: the gate now also requires proof of asset
  control; the test asserts the new denial, then proves control (verified domain with a
  mocked DNS answer, confirmed IP ranges) before expecting the gate to open.
- `test_security_primitives.py`: the production settings fixture includes the two new
  mandatory settings; five negative cases added.
- `tests/e2e/workflow.spec.ts`: proof of control of the declared range is added before the
  audit starts (the gate opens only then); new steps for antivirus, submission, team,
  notifications and administration. `playwright.config.ts` raises the per-IP login limit
  for the e2e run only (all browsers share 127.0.0.1).

### Fixed
- Reset-password page stayed on "checking the link" forever when the link had no token
  (found by the new e2e test).
- CI never ran past checkout since Sprint 01: `actions/checkout@v4` cannot fetch commits of
  a SHA-256 repository. Replaced by a plain `git clone` + fetch of the pushed ref; all CI
  jobs (API with real ClamAV/SeaweedFS, web, Docker, e2e) now pass.

## [0.2.0] — 2026-12-09 — Sprint 02: audit management, scope authorization, asset inventory

### Added
- Provider ↔ client organisation links (platform admin only) and audits between them:
  create, edit, list with search/filters/pagination, details, history, progress.
- Server-validated status machine (DRAFT … COMPLETED / CANCELLED) with business
  preconditions (scope, valid authorization) and cancellation reason.
- Versioned audit scope (objectives, systems, infrastructure, locations, networks,
  domains, cloud services, exclusions, limitations, methodology, frameworks) with client
  approval/rejection and four-eyes rule.
- Authorization records (signatory, responsible auditor, validity window, authorized
  assets, restrictions) bound to an approved scope version; versioned document uploads
  (PDF/PNG/JPEG, content-checked, ≤ 10 MB) to local or S3 storage; approval, revocation,
  computed expiry.
- Client asset inventory with declared vs verified data and provider-only verification.
- Active-testing gate (`services/testing_gate.py`) and eligibility endpoint. No scanners.
- Web: "Auditurile mele", create/edit audit, audit details, scope, authorizations, audit
  assets, asset inventory; dashboards show real audits; ro/en.
- Migration `0002`; 24 API tests, 5 unit tests, 6 Playwright workflow tests.

### Changed
- Auditor dashboard engagement card and client portal audits card read real audits;
  the e2e assertion for the old "not yet available" text was updated accordingly.
- `docker-compose.yml`: API/worker use the S3 object storage; nginx body limit 12 MB.
- Module "Audit project management" marked operational.

## [0.1.2] — 2026-12-09 — Sprint 01 re-verification

### Fixed
- **Security:** staging/production settings accepted an empty or malformed
  `CA_ENCRYPTION_KEY` (a key was then silently derived from that string) and a
  wildcard `CA_ALLOWED_ORIGINS` (with credentialed CORS). Both now refuse to start;
  9 regression tests added. Development behaviour unchanged.

## [0.1.1] — 2026-12-09 — Sprint 01 verification

### Fixed
- **Security:** client IP could be spoofed with a forged `X-Forwarded-For` header,
  falsifying audit-log IPs and bypassing per-IP login rate limits. Added a trusted
  nginx edge proxy that overwrites the header, stopped publishing the web container,
  and made the Next.js proxy forward only the trusted right-most hop
  (`TRUSTED_PROXY_HOPS`, `src/lib/client-ip.ts`, 8 unit tests).
- Celery worker crashed in the production image (`No module named 'packaging'`, needed
  by kombu's Redis transport). Declared `celery[redis]` and `packaging`; CI now
  smoke-tests imports inside the built image.
- Worker container inherited the API's HTTP healthcheck; it now uses `celery inspect ping`.
- `minio/minio` is no longer published on Docker Hub, so the stack could not start.
  Replaced with SeaweedFS 4.57 (S3-compatible, pinned; anonymous access rejected).

### Changed
- Compose builds the API image once (`cyberaudit-api:local`) and reuses it for
  migrate/api/worker; web has a healthcheck.

## [0.1.0] — 2026-12-09 — Phase 1: foundation

### Added
- Monorepo with `apps/api` (FastAPI, SQLAlchemy 2, Alembic, Celery) and `apps/web`
  (Next.js 16, React 19, TypeScript, Tailwind CSS v4, shadcn/ui-style components, Lucide).
- PostgreSQL schema `0001`: organisations, users, memberships, server-side sessions, MFA
  recovery codes, append-only audit events (DB triggers block UPDATE/DELETE/TRUNCATE).
- Authentication: Argon2id passwords, login rate limiting and account lockout, TOTP MFA
  with replay protection and recovery codes, mandatory MFA for privileged roles,
  session rotation, logout, password change with revocation of other sessions.
- CSRF double-submit protection and Origin allow-list; security headers.
- RBAC permission matrix and tenant isolation dependencies; organisation and member APIs.
- Tenant security log and dashboard summary built only from stored data.
- Server-side i18n (ro/en) for errors, validation messages and email templates.
- Web: landing page, login, MFA verification/enrollment with QR code, auditor workspace,
  client portal, account settings (profile, language preference, MFA, password); Romanian
  default, language switcher persisted in cookie and account.
- Runtime same-origin `/api` proxy in Next.js.
- Docker images (non-root) and Docker Compose dev stack (PostgreSQL, Redis, object
  storage, Mailpit, migrate, API, worker, web).
- CLI: `create-platform-admin`, `seed-dev`.
- Tests: 46 pytest tests (real PostgreSQL), 9 vitest tests, 7 Playwright end-to-end tests;
  GitHub Actions CI.
- Documentation: README, ARCHITECTURE, SECURITY, API, DATABASE, roadmap.
