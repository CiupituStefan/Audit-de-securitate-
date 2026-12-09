# Architecture

## Overview

```
Browser ──HTTPS──▶ Edge proxy ──▶ Next.js (apps/web) ──/api/* proxy──▶ FastAPI (apps/api) ──▶ PostgreSQL
                 (nginx / LB)       │  SSR pages, i18n                     │  auth, RBAC, tenants    (system of record)
                    │  same-origin BFF proxy               ├──▶ Redis (rate limits, Celery broker)
                    │                                      └──▶ Celery workers ──▶ SMTP
                    │                                            (future: isolated scan workers)
                    └── S3-compatible storage (SeaweedFS in dev) — reserved for documents (phase 4)
```

### Monorepo

| Path | Responsibility |
|---|---|
| `apps/api` | Business logic, persistence, authentication, authorization, audit logging, background jobs |
| `apps/web` | Public website, client portal, auditor workspace, settings; no business rules |

The backend is the only authority for authentication, authorization and tenant isolation.
The frontend never decides access; it renders what the API returns.

## Backend (FastAPI)

```
app/
  main.py               app factory: middleware, error handlers, routers
  core/                 config, security primitives, crypto, MFA, RBAC, i18n, rate limiting, middleware
  db/                   SQLAlchemy base, engine/session
  models/               ORM models (organizations, users, sessions, MFA recovery codes, audit events)
  schemas/              Pydantic request/response models (extra fields forbidden)
  api/deps.py           auth / MFA gate / CSRF / tenant resolution / permission dependencies
  api/routes/           health, auth, users, organizations
  services/             audit log, sessions, users, notifications
  emails/               localised email templates (ro/en)
  worker.py             Celery app and tasks
  cli.py                operational commands (bootstrap admin, dev seed)
alembic/                migrations (database is never created with create_all)
```

Key decisions:

- **Synchronous SQLAlchemy 2.0 + psycopg 3.** FastAPI runs sync endpoints in a thread
  pool; this keeps transactions simple and explicit. Can be revisited per-endpoint.
- **Server-side sessions** instead of JWTs: an opaque random token in an `HttpOnly`,
  `SameSite=Lax` cookie; only its SHA-256 is stored. Sessions can be revoked instantly
  (logout, password change), have idle and absolute timeouts, and are rotated on MFA.
- **MFA as a session state.** A password login creates a session with
  `mfa_verified=false`; such a session is accepted only by `/auth/*` endpoints. All other
  endpoints depend on `get_auth`, which rejects it with `auth.mfa_required` /
  `auth.mfa_enrollment_required`.
- **Tenant isolation in one place.** Every organisation-scoped route takes `org_id` and
  depends on `get_tenant` (membership or platform admin) and `require_permission(...)`.
  Requests for other tenants return **404**, not 403, to avoid confirming existence.
  Every query on tenant data filters on the resolved organisation id.
- **Append-only audit log** enforced by PostgreSQL triggers, not only by application code.
- **Localised errors.** Every error is `{"error": {"code", "message", "fields?"}}`; `code`
  is a stable i18n key, `message` is rendered in the request language (`Accept-Language`).
- **Settings fail closed.** In staging/production the app refuses to start with the
  development encryption key, insecure cookies or plain-HTTP origins.

## Frontend (Next.js)

```
src/
  proxy.ts                 locale routing (/ → /ro or the saved NEXT_LOCALE)
  i18n/                    next-intl routing, request config, typed navigation
  messages/{ro,en}.json    all UI strings (key parity enforced by unit tests)
  app/api/[...path]/       runtime BFF proxy to FastAPI (allow-listed headers)
  app/[locale]/(public)/   landing page
  app/[locale]/(auth)/     login, MFA verification / enrollment
  app/[locale]/app/        authenticated shell: auditor workspace, client portal, settings
  components/ui/           shadcn/ui-style primitives (Button, Card, Input, Badge, Alert, Field)
  lib/                     API clients (browser + server), types, role routing, module registry
```

Key decisions:

- **Same-origin API via a runtime proxy** (`/api/*` route handler). Cookies remain
  first-party and `HttpOnly`; no CORS in production; the upstream URL
  (`API_INTERNAL_URL`) is read at runtime so one image serves every environment.
- **Authoritative auth check server-side**: `app/[locale]/app/layout.tsx` calls
  `GET /auth/session` on every request and redirects to login/MFA. `proxy.ts` does not
  make access decisions.
- **i18n**: `next-intl` with locale-prefixed URLs (`/ro/...`, `/en/...`). Romanian is the
  default; browser language is not auto-detected. The choice is stored in the
  `NEXT_LOCALE` cookie and, for signed-in users, in `users.locale`, which also drives
  email (and future report) language. After sign-in users are taken to their saved
  language.
- **Visual identity**: navy "ink" surfaces, a single audit-blue accent, semantic status
  colours, Inter typeface, shield-and-check mark. Tokens live in `src/app/globals.css`.

## Client IP trust chain

Client IPs feed the audit log and per-IP rate limits, so they must not be forgeable.

1. **Edge** (nginx in dev: `infra/edge/nginx.conf`; the TLS load balancer in
   staging/production) is the only public entry point and **overwrites**
   `X-Forwarded-For` with the socket address.
2. **Next.js** is not published directly. Its `/api` proxy takes the address
   `TRUSTED_PROXY_HOPS` positions from the right of the chain (`src/lib/client-ip.ts`)
   and forwards only that single value. (Next.js itself keeps a client-supplied
   `X-Forwarded-For` as-is, which is why the edge is required.)
3. **FastAPI** trusts `X-Forwarded-For` only from the web tier
   (`uvicorn --forwarded-allow-ips`, env `FORWARDED_ALLOW_IPS`).

## Background processing

Celery with Redis as broker. Today it sends localised security notification emails.
A dedicated `scans` queue is already routed (`app.worker.scan.*`) for the future technical
audit engine, which must run on **isolated workers** with no access to the main database
credentials, only to authorised scope definitions (see SECURITY.md).

## Environments

| | development | staging | production |
|---|---|---|---|
| `CA_ENVIRONMENT` | development | staging | production |
| Secure cookies / HTTPS origins | optional | enforced | enforced |
| OpenAPI docs | on | on | off |
| HSTS | off | on | on |
| Demo seed command | allowed | refused | refused |

Configuration is environment-variable only (`CA_*`), following twelve-factor principles.
Secrets come from the platform's secret manager in staging/production (never from files in
the repository).
