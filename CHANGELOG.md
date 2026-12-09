# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
