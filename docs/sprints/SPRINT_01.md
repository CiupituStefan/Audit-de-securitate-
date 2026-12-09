# Sprint 01 — Foundational architecture: implementation report

**Status: complete and verified (2026-12-09).** Sprint 02 has not started.

## 1. Starting state

At the start of the sprint, branch `claude/awesome-feynman-8tq4ej` held one commit
(*Phase 1: CYBERAUDIT PRO foundation*) covering all ten sprint priorities, verified by
unit, integration and Playwright tests. One gap remained: **the full Docker Compose stack
had never run as a whole.** The images had only been built and started one at a time.
This sprint closed that gap, and doing so exposed four defects (section 4).

## 2. Scope and outcome

| # | Priority | Delivered | Evidence |
|---|---|---|---|
| 1 | Monorepo structure | `apps/api`, `apps/web`, `infra/edge`, `docs`, CI | repository tree |
| 2 | Next.js frontend | Next.js 16.5, React 19, TS strict, Tailwind v4, shadcn-style UI, Lucide | lint, typecheck, build, e2e |
| 3 | FastAPI backend | FastAPI, Pydantic v2, SQLAlchemy 2, Celery worker, CLI | 46 pytest, ruff, mypy --strict |
| 4 | PostgreSQL | Alembic migration `0001`, constraints, append-only audit trigger | `alembic check`; DELETE blocked on the Docker DB |
| 5 | Docker Compose | postgres, redis, object storage, mailpit, migrate, api, worker, web, edge | every service healthy (section 3) |
| 6 | Authentication foundation | Argon2id, server-side sessions, TOTP MFA + recovery codes, lockout, rate limits, CSRF, RBAC, tenant isolation | pytest + e2e + Docker smoke test |
| 7 | Romanian/English i18n | next-intl UI (ro default), translated API errors and validation messages, email templates, saved language preference | vitest key parity, e2e language tests, Romanian email received |
| 8 | Professional landing page | `/ro`, `/en`: hero, methodology, security, audiences, development-status notice | e2e, screenshots |
| 9 | Client dashboard skeleton | `/app/client`: real organization and account data, MFA status, empty states | e2e + Docker smoke test |
| 10 | Auditor dashboard skeleton | `/app/auditor`: KPIs from the database, tenant security log, module status | e2e + Docker smoke test |

No audit engine (scanning, compliance, risk, vulnerability management, AI analysis,
reporting, signing) is implemented, and none is presented as working.

## 3. Running-application verification (Docker Compose)

```
SERVICE          STATUS
postgres         healthy
redis            healthy
object-storage   up (signed S3 requests only; anonymous → 403)
mailpit          healthy
migrate          exited 0 (alembic upgrade head)
api              healthy
worker           healthy (celery inspect ping)
web              healthy (internal only)
edge             healthy (public entry, 127.0.0.1:3000)
```

Browser smoke test against the Docker stack, run through the edge proxy:

1. `GET /` → `/ro`, `<html lang="ro">`.
2. Client user signs in → `/ro/app/client` ("Portal client").
3. Lead auditor signs in → forced MFA enrollment → recovery codes → `/ro/app/auditor`,
   members KPI = 1 (from the database).
4. The worker delivered *"Autentificarea multi-factor a fost activată"* to Mailpit, in the
   user's language.
5. Audit rows record the real client IP. `DELETE FROM audit_events` is rejected by the
   trigger.

## 4. Defects found and fixed

| Defect | Severity | Fix |
|---|---|---|
| Client IP spoofable via `X-Forwarded-For` (falsified audit IPs, bypassed per-IP login rate limit). Root cause: Next.js keeps a client-supplied header, and the proxy took the left-most entry | **High (security)** | nginx edge overwrites the header; web not published; proxy uses the trusted right-most hop (`TRUSTED_PROXY_HOPS`); 8 unit tests; re-verified on the stack (`6.6.6.6` → real IP) |
| Celery worker crashed in the production image: `No module named 'packaging'` (it was present in dev only through pytest) | High (notifications down) | Declared `celery[redis]`, `packaging`; CI smoke-tests imports inside the built image |
| `minio/minio` removed from Docker Hub, so `docker compose up` failed | High (stack would not start) | SeaweedFS 4.57, pinned, credentials required |
| Worker inherited the API's HTTP healthcheck, so it would report unhealthy | Low | Celery ping healthcheck |

## 5. Test results (final run)

| Suite | Result |
|---|---|
| pytest (real PostgreSQL), coverage | **46 passed**, 88% coverage |
| ruff lint + format, mypy --strict | clean |
| `alembic check` | no drift between migrations and models |
| ESLint, `tsc --noEmit` | clean |
| vitest | **17 passed** (i18n parity, role routing, module status, client-IP derivation) |
| `next build` | success |
| Playwright e2e (full stack) | **7 passed** |
| Docker images | build, run as uid 10001, healthy in Compose |

## 6. How to run

```bash
cp .env.example .env
```

Set `CA_ENCRYPTION_KEY`, `POSTGRES_PASSWORD` and `S3_SECRET_KEY` in `.env`, then:

```bash
docker compose up --build
```

```bash
docker compose run --rm api python -m app.cli create-platform-admin --email admin@example.com
```

Open http://localhost:3000.

## 7. Known limitations carried to Sprint 02

- OIDC SSO, invitations, password reset, session-management UI, admin UI.
- Nonce-based CSP for Next.js pages; rate limiting beyond auth endpoints.
- Encryption-key rotation; backups/PITR; staging/production infrastructure.
- In the dev stack the API port is published on loopback with `FORWARDED_ALLOW_IPS=*`
  (documented; must be restricted outside dev).
- The CI workflow has not yet run on GitHub.
- Note for this sandbox only: image builds needed the proxy CA injected into temporary
  build contexts, and Docker Hub rate limits (HTTP 429) required retries. The committed
  Dockerfiles are unmodified.
