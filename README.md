# CYBERAUDIT PRO

Enterprise cybersecurity audit SaaS for private companies, public institutions and
organisations that need cybersecurity assessments. Interface in **Romanian (default)** and
**English**.

> **Status: Sprint 03.** Authentication with MFA, role-based access control, tenant
> isolation, the append-only security audit log, bilingual UI, **audit management
> (status machine, versioned scope with client approval, authorizations with signed
> documents, asset inventory and the active-testing authorization gate)** and, since
> Sprint 03, **antivirus scanning of uploads (ClamAV), encrypted tenant-separated
> document storage with retention, differentiated rate limiting, platform and member
> administration, invitations and password reset, audit teams with an independent
> reviewer, notifications, and proof of control of domains (DNS TXT) and IP ranges**
> work and are tested. **None of the audit engines (technical scanning, compliance, risk,
> vulnerability management, AI analysis, reporting, digital signature) exist yet** — no
> scanner can run. The UI says so explicitly and shows no simulated results. See
> [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md).

## Repository layout

```
apps/
  api/        FastAPI + SQLAlchemy + Alembic + Celery (Python 3.13, uv)
  web/        Next.js 16 (App Router) + React 19 + TypeScript + Tailwind v4 + next-intl
docs/         API and database documentation
.github/      CI (lint, types, unit/integration tests, e2e, Docker builds)
infra/edge/   Edge reverse proxy config (nginx) — the only public entry point in dev
docker-compose.yml   Local development stack
```

## Quick start (Docker)

```bash
cp .env.example .env
```

Generate an encryption key and put it in `CA_ENCRYPTION_KEY` in `.env`:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

```bash
docker compose up --build
```

Create the first platform administrator (prompted for a password; MFA enrollment is
required at first sign-in):

```bash
docker compose run --rm api python -m app.cli create-platform-admin --email admin@example.com
```

Optional demo organisations and users (development/test only):

```bash
docker compose run --rm -e CA_BOOTSTRAP_PASSWORD='Choose-A-Strong-Passw0rd!' api python -m app.cli seed-dev
```

| Service | URL |
|---|---|
| Web app (through the edge proxy) | http://localhost:3000 |
| API docs (OpenAPI) | http://localhost:8000/api/v1/docs |
| Mail catcher | http://localhost:8025 |
| S3 API, SeaweedFS (reserved for documents module; signed requests only) | http://localhost:8333 |

## Local development without Docker

Requirements: Python 3.13 + [uv](https://docs.astral.sh/uv/), Node.js 22, PostgreSQL 16, Redis 7.

```bash
cd apps/api
uv sync
export CA_DATABASE_URL=postgresql+psycopg://cyberaudit:<password>@localhost:5432/cyberaudit
export CA_COOKIE_SECURE=false
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --port 8000
```

```bash
cd apps/web
npm install
API_INTERNAL_URL=http://localhost:8000 npm run dev
```

Celery worker (email notifications):

```bash
cd apps/api && uv run celery -A app.worker.celery_app worker --loglevel=INFO
```

## Tests

| Suite | Command | Needs |
|---|---|---|
| API unit + integration (pytest, real PostgreSQL) | `cd apps/api && uv run pytest` | a `*_test` database (`CA_TEST_DATABASE_URL`) |
| API lint / format / types | `uv run ruff check . && uv run ruff format --check . && uv run mypy app` | — |
| Migrations match models | `uv run alembic upgrade head && uv run alembic check` | database |
| Web lint / types | `cd apps/web && npm run lint && npm run typecheck` | — |
| Web unit (vitest) | `npm test` | — |
| Agent (pytest, lint, mypy) | `cd apps/agent && uv run pytest && uv run ruff check . && uv run mypy cyberaudit_agent` | `nmap`; optional `CA_TEST_ZAP_URL` |
| API ↔ agent through nginx mTLS | part of the API suite (`tests/test_agent_e2e.py`) | `nginx`, alias `10.99.0.10` on `lo` (skipped otherwise) |
| End-to-end (Playwright, full stack) | `npm run build && npm run test:e2e` | PostgreSQL with a `cyberaudit_e2e` database, `uv` |

The test runner refuses to run against a database whose name does not end in `_test`,
because it drops and re-creates the schema.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — system design and key decisions
- [SECURITY.md](SECURITY.md) — security controls, threat model, reporting vulnerabilities
- [docs/API.md](docs/API.md) — HTTP API reference
- [docs/DATABASE.md](docs/DATABASE.md) — schema and migration policy
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — administration procedures, antivirus, storage, retention, configuration per environment
- [docs/TECHNICAL_ENGINE.md](docs/TECHNICAL_ENGINE.md) — technical audit engine: gate, signing, profiles, evidence, findings
- [docs/AGENT.md](docs/AGENT.md) — local agent and cloud scanner installation, registration, revocation
- [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md) — phases and module status
- [CHANGELOG.md](CHANGELOG.md)
- [docs/sprints/SPRINT_01.md](docs/sprints/SPRINT_01.md) — Sprint 01 implementation report
- [docs/sprints/SPRINT_02.md](docs/sprints/SPRINT_02.md) — Sprint 02 implementation report
- [docs/sprints/SPRINT_03.md](docs/sprints/SPRINT_03.md) — Sprint 03 implementation report
- [docs/sprints/SPRINT_04.md](docs/sprints/SPRINT_04.md) — Sprint 04 implementation report
- [docs/sprints/SPRINT_04_1.md](docs/sprints/SPRINT_04_1.md) — Sprint 04.1 operational verification report
- [docs/sprints/SPRINT_04_2.md](docs/sprints/SPRINT_04_2.md) — Sprint 04.2 operational hardening report
- [docs/RISK_REGISTER.md](docs/RISK_REGISTER.md) — platform risk register
