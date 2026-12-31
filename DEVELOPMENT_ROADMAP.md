# Development roadmap

Status legend: ✅ done and tested · 🟡 foundation in place · ⬜ not started.
A module is marked done only when it works against real data and has automated tests.

## Module status

| # | Module | Status | Phase |
|---|---|---|---|
| 1 | Public website | 🟡 landing page (ro/en); legal pages, contact, pricing pending | 1 / 9 |
| 2 | Authentication & user management | ✅ password + TOTP MFA, sessions, lockout, password change, invitations, password reset (Sprint 03), single sign-on with OpenID Connect and "My sessions" (Sprint 13) | 1 / 2 |
| 3 | Organization management | ✅ tenants, memberships, RBAC, member administration UI, deactivation/reactivation, provider↔client links with revocation (Sprint 03) | 1 / 2 |
| 4 | Client portal | 🟡 skeleton with real account/org data, honest empty states | 1 |
| 5 | Auditor dashboard | 🟡 skeleton with real KPIs and security log | 1 |
| 6 | Audit project management | ✅ audits, status machine, versioned scope with client approval, authorizations, asset inventory, active-testing gate (Sprint 02), teams with independent reviewer, proof of asset control (Sprint 03); team assignment details, status and history, calendar, tasks, client requests (Sprint 07, 07.1) | 2–3 |
| 7 | Intelligent questionnaires | ✅ versioned RO/EN templates with a closed condition grammar, frozen publication (SHA-256, DB trigger), client completion with conditional questions and AV-scanned file answers, auditor review with clarification requests, report section (Sprint 08) · ⬜ template import/export, AI assistance | 4 |
| 8 | Document management | 🟡 validated uploads, ClamAV scanning with quarantine, encrypted tenant-separated S3 storage, integrity checks, retention (Sprint 03); versioned request evidence and message attachments (Sprint 07) · client document library: `DOC-nnn`, immutable scanned versions, sharing a frozen version with an audit, four eyes for restricted documents, revocation, reuse in requests and questionnaires, auditor reviews and links, reminders (Sprint 10) · ⬜ library retention policy, full-text search | 4 |
| 9 | Technical audit engine | ✅ hybrid engine: gate, signed tasks, cloud scanner + local agent (mTLS), 7 low-impact profiles, evidence, emergency stop (Sprint 04) · ⬜ Greenbone (INCOMPLETE), agent auto-update | 6 |
| 10 | Compliance assessment engine | 🟡 compliance assessments per control with six statuses, applicability from the approved scope and append-only history; versioned catalogue (Sprint 06, 06.1) · questionnaire answers linked to controls as information for the auditor (Sprint 08) · own lists of controls imported by the firm or the client, sources for every conclusion, pages per framework and control, non-compliances followed across audits (Sprint 17) · ⬜ full content of licensed standards (identifiers only; no list for DORA, PCI DSS, SOC 2) | 5 |
| 11 | Vulnerability management | ✅ rule-based findings with human review (Sprint 04); NVD / KEV / EPSS, CVE–asset correlation with review, risk model, remediation, retest, four-eyes exceptions (Sprint 05); agent software inventory, EPSS import (Sprint 05.1); report integration (Sprint 06); remediation lifecycle (Sprint 07) · formal contestation of findings with an independent decision, evidence, due dates and a report gate (Sprint 11) · findings and vulnerabilities followed after an audit, in the client's list (Sprint 16) · ⬜ de-duplication across audits | 6 |
| 12 | Risk assessment engine | ✅ explainable versioned risk model for vulnerabilities (Sprint 05, 05.1) · organisational risk register: versioned frozen methodologies (likelihood × impact matrix), one register per audit, inherent and residual ratings by the auditor, sources as evidence only, four-eyes acceptance above the threshold, client owner updates, heat maps and report (Sprint 09) · the client's own list followed across audits, acceptance expiry (Sprint 14) · ⬜ quantitative analysis | 5 |
| 13 | AI document analysis | ⬜ | 7 |
| 14 | Report generation | ✅ frozen snapshots, templates A–D, RO/EN HTML and PDF/A, four-eyes approval, versions and corrections, async rendering (Sprint 06, 06.1) | 7 |
| 15 | Digital signature integration | 🟡 signature provider interface, independent DSS validation, EU trusted lists (Sprint 06.1–06.3) · ⬜ a real qualified provider (QTSP contract needed, R24) | 8 |
| 16 | Notifications | ✅ in-app + e-mail, preferences, de-duplication, expiry warnings (Sprint 03); operations kinds, e-mail delivery state, per-user budget (Sprint 07) · ⬜ real SMTP provider (R32) | 2 |
| 17 | Security monitoring | 🟡 append-only audit log, tenant security log, central logs with WORM archive, alert rules (Sprint 06.2–06.6) · ⬜ SIEM export | 2 |
| 18 | Administrative dashboard | ✅ platform administration console (Sprint 03); role dashboards for platform, lead, reviewer and client (Sprint 07) | 2 |

## Phases

### Phase 1 — Foundation ✅ (Sprint 01, verified — see docs/sprints/SPRINT_01.md)
Monorepo, FastAPI + PostgreSQL + Alembic, Next.js + Tailwind + shadcn-style UI, Docker
Compose, authentication with MFA, RBAC, tenant isolation, audit log, ro/en i18n, landing
page, client and auditor dashboard skeletons, CI with pytest / vitest / Playwright.

### Sprint 02 — Audit management, scope authorization, asset inventory ✅ (see docs/sprints/SPRINT_02.md)
Audits between linked provider/client organisations, validated status machine, versioned
scope with client approval, authorization records with versioned documents, asset
inventory (declared vs verified), active-testing gate (no scanners), ro/en UI, tests.

### Sprint 03 — Security hardening, platform administration, audit teams ✅ (see docs/sprints/SPRINT_03.md)
ClamAV scanning with quarantine, encrypted per-tenant storage with integrity and retention,
differentiated rate limits, platform/member administration, invitations and password
reset, audit teams (six roles, independent reviewer), notifications, DNS TXT domain
verification and IP range attestations feeding the active-testing gate. No scanners.

### Sprint 04 — Hybrid technical audit engine ✅ (see docs/sprints/SPRINT_04.md)
Central gate re-checked during execution, PostgreSQL task queue, Ed25519-signed tasks,
cloud scanner and client-side local agent over mTLS, fixed low-impact profiles (Nmap TCP
connect, passive ZAP off by default), SHA-256 evidence, rule-based findings with human
review, emergency stop at five levels. Greenbone remains INCOMPLETE.

### Sprint 04.1 / 04.2 — Operational verification and hardening ✅ (see docs/sprints/SPRINT_04_1.md, SPRINT_04_2.md)
Cancellation safety with documented bounds and `halt_state`, real ZAP passive tests (CI and
Compose), key-material validation and `KeyProvider` interface (no KMS/HSM yet), Compose
outage behaviour, Linux agent lifecycle in a systemd container (VM not yet). Not
production-ready: see docs/RISK_REGISTER.md.

### Sprint 05 — Vulnerability intelligence & risk assessment 🟡 accepted conditionally (see docs/sprints/SPRINT_05.md)
NVD / CISA KEV / FIRST EPSS collectors with provenance and history, CVSS v3.1 / v4.0
validation, conservative CPE/version correlation (six match classes, never auto-confirmed),
explainable versioned risk model `cyberaudit-risk/1`, auditor workflow, remediation and
retest with evidence, exceptions with four-eyes approval, RO/EN pages. Not implemented:
agent software inventory, EPSS file import, report integration.

### Sprints 05.1–06.9 — intelligence, reporting, pilot hardening (see docs/sprints/)
Agent software inventory, EPSS import and risk model v2 (05.1, 05.2); reporting with
four-eyes approval, PDF/A and signature interface (06, 06.1, 06.2); pilot with Vault,
central logs, backups and DR drills (06.3–06.7); Vault custody plan (06.8, 06.9; ceremony
stages C–H not executed).

### Sprint 07 / 07.1 — Audit operations ✅ accepted (see docs/sprints/SPRINT_07.md, SPRINT_07_1.md)
Team assignment details, status and history; calendar with explicit time zones and
overlap prevention; tasks; client requests with AV-scanned versioned files; remediation
lifecycle; conversations; role dashboards. Sprint 07.1 closed the declared UI gaps and
added one continuous end-to-end engagement test.

### Sprint 08 — Questionnaires and evidence feeding compliance ✅ accepted (see docs/sprints/SPRINT_08.md)
Versioned questionnaire templates, client completion with conditional questions and
file answers, auditor review with clarifications, answers shown next to the compliance
assessment (never setting a status) and in the compliance report.

### Sprint 09 — Organisational risk register ✅ accepted (see docs/sprints/SPRINT_09.md)
Versioned risk methodologies with a frozen likelihood × impact matrix, one register per
audit, risks rated by the auditor (inherent and residual, every rating kept), sources
linked as evidence only, client owner proposals and progress, four-eyes acceptance above
the threshold, heat maps, the "risk register" report and compliance template v3.

### Sprint 10 — Client document library ✅ accepted (see docs/sprints/SPRINT_10.md)
A library of client documents with immutable scanned versions, sharing a frozen version
with an audit (four eyes for restricted documents, revocation while the audit is open),
reuse in request and questionnaire answers, auditor reviews and links to compliance
controls, findings, vulnerabilities and risks (never deciding anything), reminders,
dashboards, compliance template v4 and risk-register template v2.

### Sprint 11 — Formal contestation of findings ✅ accepted (see docs/sprints/SPRINT_11.md)
A client administrator or a remediation owner contests a confirmed finding or
vulnerability with evidence; the team responds, an independent reviewer decides, and only
an upheld decision changes the item, through a closed list of changes. Due dates with one
extension each, reminders, dashboards, a gate on report approval, technical and executive
templates v2. Closes R51.

### Sprint 12 — Data retention, legal hold and controlled disposal ✅ accepted (see docs/sprints/SPRINT_12.md)
A retention policy per provider approved by a second administrator, legal holds on audits
and clients that take two people to lift, and disposal lists that delete content only
after a second administrator's approval, with a record for both sides. Deletion on S3 now
removes every version of the object. Closes R64.

### Sprint 13 — Single sign-on (OIDC) per organisation ✅ accepted (see docs/sprints/SPRINT_13.md)
Members sign in with the company account and the platform's authenticator, and reach only
the organisation whose provider signed them in. Connections are tested, then approved by a
second administrator. "SSO required" per organisation; "My sessions" for everybody.
Verified with Keycloak; other providers need a real tenant (R75).

### Sprint 14 — Following a client's risks across audits ✅ accepted (see docs/sprints/SPRINT_14.md)
Open risks enter the client's own list when an audit is completed. The client records what
it did and shares chosen risks with the next audit, whose team rates them again; the list
shows the level in every audit. Accepted risks expire at their review date. Closes R60.

### Sprint 15 — Declared security gaps of the web application ✅ accepted (see docs/sprints/SPRINT_15.md)
A nonce-based Content-Security-Policy on every page, replacement of the encryption key by
command, automated accessibility checks for every role in both languages, dashboards
measured and repaired at a declared volume, and tests that refuse a write endpoint without a
rate limit or a page without a policy.

### Sprint 16 — Following findings and vulnerabilities after an audit ✅ accepted (see docs/sprints/SPRINT_16.md)
Confirmed problems left unfixed enter the client's list "To fix" when an audit is completed.
The client plans, records progress and declares; an audit team verifies, with evidence, the
original one or that of a later audit. An ended audit no longer changes. Closes R86.

### Sprint 17 — Compliance that can be proven and followed ✅ accepted (see docs/sprints/SPRINT_17.md)
Organisations import their own lists of controls. A conclusion needs a source, a
non-compliance a recommendation. Published non-compliances enter the client's list "To fix"
and are verified by a later audit; the client sees its published conclusions side by side.
Closes R91 and R92.

### Sprint 18 — The client's data and the end of a relationship ✅ accepted (see docs/sprints/SPRINT_18.md)
A client administrator takes a full copy of what the client sees, with the files, in one step.
The platform administrator announces the end of a relationship and follows a checklist. Nothing
is tested any more for an inactive organisation. Closes R98 and R99.

### Sprint 19 — People who leave, and their data ✅ accepted (see docs/sprints/SPRINT_19.md)
Nobody is told about an audit they can no longer open, and an organisation is not left without an
administrator by accident. Leaving an organisation hands the open work over. Technical data has a
term. A person sees where they appear, takes a copy and can be removed by two administrators
after a waiting period; what stays is named. Closes R105, R106 and R107.

### Sprint 20 — The security log says who did what ✅ accepted (see docs/sprints/SPRINT_20.md)
The administrators of an organisation search the whole log in plain words; a client sees what the
audit firm and the platform did with its data. The log can be taken as a file that can be checked,
and administrators are told about four kinds of events. Closes R114–R118.

### Sprint 21 — A person's own account, and platform administrators ✅ accepted (see docs/sprints/SPRINT_21.md)
Old links end with the password, the person is told, and the log keeps the name of the moment. A
person changes their e-mail address, with a link to the new one and a way to stop it from the old
one, and renews the recovery codes. Two platform administrators decide about a third. Closes
R123–R127.

### Sprint 22 — Passkeys and security keys ✅ accepted (see docs/sprints/SPRINT_22.md)
An open session is not enough any more to take an account over, and five wrong answers end it. A
person signs in and confirms with a passkey or a security key, and with two can turn codes off.
Platform administrators can be made to use one. Closes R132–R135.

### Sprint 23 — Stored files that stay readable, and a new key for them (see docs/sprints/SPRINT_23.md)
The key of the stored files can be replaced while people work, every file moved, and the old key taken
out. Every file is compared with its SHA-256 at least once in 30 days, and administrators are told of a
missing or damaged one. The application does not start without a key that files need. Closes R141–R144.

### Launch preparation (see docs/LAUNCH.md)
Auditors sign reports with their own qualified certificate, without a provider contract. Public pages
Contact, Privacy, Terms and Cookies (a draft until a lawyer approves them). The installation of one real
server, with a command that checks it before the first users. Not yet done on a real server.

### Remaining work (not started unless stated)
- **Needs an external resource** (cannot be completed in the repository): a real qualified certificate, or a contract with
  a QTSP (R24), real Entra ID, Google Workspace and Okta tenants for SSO (R75), an SMTP provider and domain (R32, R36, and R137 with it), real phones and security keys (R139), a second host (R8, R39), the Vault
  custody ceremony (stages C–H), independent archive account (R38).
- **Needs a product decision:** read access after a team suspension (R50); review of
  the starter questionnaire by a qualified person (R55); review of the starter risk methodology (R57) and of the example retention periods (R69).
- **Not started:** AI document analysis (Phase 7); sending the log to a SIEM by itself (a checked file can be downloaded since Sprint 20); Greenbone
  integration (INCOMPLETE since Sprint 04); agent auto-update.

### Phase 2 — Identity, administration, notifications (remaining)
- SAML, SCIM and automatic accounts (OIDC per organisation: done in Sprint 13).
- Invitations by email, password reset, session management UI (list/revoke devices).
- Organisation & member administration UI; platform admin dashboard.
- Notification centre (in-app + email), user preferences.
- Security monitoring: alert rules (lockouts, denied spikes), log export (SIEM).
- ~~Nonce-based CSP for Next.js; rate limiting extended to all write endpoints~~ (done, kept
  by tests since Sprint 15).

### Phase 3 — Audit project management
Engagements between provider and client organisations; cross-tenant access only via an
explicit engagement grant; scope, timeline, team assignment; **authorisation records**
(signed approval documents) and approved asset scopes as first-class entities.

### Phase 4 — Questionnaires and documents
Versioned questionnaire templates (ro/en), conditional logic, evidence requests; S3
encrypted storage with upload validation (type/size), malware scanning, checksums,
retention.

### Phase 5 — Compliance and risk
Framework catalogues (e.g. NIS2 / Romanian national requirements, ISO/IEC 27001 controls,
CIS Controls) mapped to questionnaire answers and evidence; risk register with likelihood
× impact methodology.

### Phase 6 — Technical audit engine and vulnerabilities
Isolated scan workers, safe execution profiles, integration with established open-source
scanners, evidence storage, de-duplication into vulnerabilities with lifecycle and
verification status. Hard gate: no scan without authorisation + approved scope.

### Phase 7 — AI document analysis and reporting
AI-assisted document review (clearly labelled, auditor-reviewed), report builder from
stored data separating client-provided information, technical evidence, document
analysis, auditor-confirmed and preliminary findings; ro/en PDF output.

### Phase 8 — Digital signature
Auditor approval workflow, qualified electronic signature provider integration, signed
report archive with integrity verification.

### Phase 9 — Production readiness
Staging/production infrastructure as code, backups with tested restore, monitoring,
penetration test, accessibility audit by a specialist (automated checks run since Sprint 15),
performance testing on the production host, legal pages.
