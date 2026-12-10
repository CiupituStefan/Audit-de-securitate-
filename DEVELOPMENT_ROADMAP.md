# Development roadmap

Status legend: ✅ done and tested · 🟡 foundation in place · ⬜ not started.
A module is marked done only when it works against real data and has automated tests.

## Module status

| # | Module | Status | Phase |
|---|---|---|---|
| 1 | Public website | 🟡 landing page (ro/en); legal pages, contact, pricing pending | 1 / 9 |
| 2 | Authentication & user management | ✅ password + TOTP MFA, sessions, lockout, password change, invitations, password reset (Sprint 03) · ⬜ OIDC | 1 / 2 |
| 3 | Organization management | ✅ tenants, memberships, RBAC, member administration UI, deactivation/reactivation, provider↔client links with revocation (Sprint 03) | 1 / 2 |
| 4 | Client portal | 🟡 skeleton with real account/org data, honest empty states | 1 |
| 5 | Auditor dashboard | 🟡 skeleton with real KPIs and security log | 1 |
| 6 | Audit project management | ✅ audits, status machine, versioned scope with client approval, authorizations with documents, asset inventory, active-testing gate (Sprint 02), audit teams with explicit roles and independent reviewer, proof of asset control (Sprint 03) · ⬜ timeline/milestones | 2–3 |
| 7 | Intelligent questionnaires | ⬜ | 4 |
| 8 | Document management | 🟡 validated uploads, ClamAV scanning with quarantine, encrypted tenant-separated S3 storage, integrity checks, retention (Sprint 03) · ⬜ general documents | 4 |
| 9 | Technical audit engine | ✅ hybrid engine: gate, signed tasks, cloud scanner + local agent (mTLS), 7 low-impact profiles, evidence, emergency stop (Sprint 04) · ⬜ Greenbone (INCOMPLETE), agent auto-update | 6 |
| 10 | Compliance assessment engine | ⬜ | 5 |
| 11 | Vulnerability management | 🟡 rule-based findings with 7 statuses and human review (Sprint 04); CVE intelligence (NVD, KEV, EPSS), CVE–asset correlation with review, risk model v1, remediation, retest, exceptions (Sprint 05) · ⬜ agent software inventory, report integration, de-duplication across audits | 6 |
| 12 | Risk assessment engine | ⬜ | 5 |
| 13 | AI document analysis | ⬜ | 7 |
| 14 | Report generation | ⬜ | 7 |
| 15 | Digital signature integration | ⬜ | 8 |
| 16 | Notifications | ✅ in-app + email notifications for audit events, preferences, de-duplication, expiry warnings (Sprint 03) | 2 |
| 17 | Security monitoring | 🟡 append-only audit log, tenant security log, failed-login KPIs, rate-limit events · ⬜ alerting, SIEM export | 2 |
| 18 | Administrative dashboard | 🟡 platform administration console: organisations, links, users, history (Sprint 03) · ⬜ metrics | 2 |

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

### Phase 2 — Identity, administration, notifications (remaining)
- OIDC login (authorization code + PKCE) per organisation, JIT provisioning, account linking.
- Invitations by email, password reset, session management UI (list/revoke devices).
- Organisation & member administration UI; platform admin dashboard.
- Notification centre (in-app + email), user preferences.
- Security monitoring: alert rules (lockouts, denied spikes), log export (SIEM).
- Nonce-based CSP for Next.js; rate limiting extended to all write endpoints.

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
penetration test, accessibility audit, performance testing, legal pages.
