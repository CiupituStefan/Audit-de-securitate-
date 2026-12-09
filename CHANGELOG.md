# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
- Docker images (non-root) and Docker Compose dev stack (PostgreSQL, Redis, MinIO,
  Mailpit, migrate, API, worker, web).
- CLI: `create-platform-admin`, `seed-dev`.
- Tests: 46 pytest tests (real PostgreSQL), 9 vitest tests, 7 Playwright end-to-end tests;
  GitHub Actions CI.
- Documentation: README, ARCHITECTURE, SECURITY, API, DATABASE, roadmap.
