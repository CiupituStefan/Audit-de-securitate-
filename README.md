# CYBERAUDIT PRO

Enterprise cybersecurity audit SaaS for private companies, public institutions and
organisations that need cybersecurity assessments. Interface in **Romanian (default)** and
**English**.

> **Status: Sprint 05 (not production-ready).** Authentication with MFA, RBAC, tenant
> isolation, the append-only audit log, bilingual UI (RO default, EN), audit management
> with scope approval and the active-testing gate, antivirus-scanned encrypted document
> storage, administration, audit teams, notifications, proof of control (Sprints 01–03),
> the hybrid technical audit engine with signed tasks and low-impact profiles
> (Sprint 04, 04.1, 04.2) and, since Sprint 05, **vulnerability intelligence (NVD,
> CISA KEV, FIRST EPSS with provenance), CVE–asset correlation with auditor review, an
> explainable versioned risk model, remediation, retest and exceptions with four-eyes
> approval**. Compliance, AI analysis, reporting and digital signature are not
> implemented yet; Greenbone is INCOMPLETE. Open risks: [docs/RISK_REGISTER.md](docs/RISK_REGISTER.md).
> See [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md).

## Repository layout

```
apps/
  api/        FastAPI + SQLAlchemy + Alembic + Celery (Python 3.13, uv)
  web/        Next.js 16 (App Router) + React 19 + TypeScript + Tailwind v4 + next-intl
docs/         API and database documentation
.github/      CI (lint, types, unit/integration tests, e2e, Docker builds)
infra/production/   One real server: install, check, restore (docs/LAUNCH.md)
infra/edge/   Edge reverse proxy config (nginx) — the only public entry point in dev
docker-compose.yml   Local development stack
```

## Free demonstration (no server)

GitHub Codespaces starts the whole platform with invented data: [docs/DEMO.md](docs/DEMO.md).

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
- [docs/sprints/SPRINT_05.md](docs/sprints/SPRINT_05.md) — Sprint 05 vulnerability intelligence report
- [docs/VULNERABILITY_INTELLIGENCE.md](docs/VULNERABILITY_INTELLIGENCE.md) — vulnerability intelligence module
- [docs/RISK_SCORING_METHODOLOGY.md](docs/RISK_SCORING_METHODOLOGY.md) — risk scoring methodology (model `cyberaudit-risk/1`)
- [docs/CVE_DATA_SOURCES.md](docs/CVE_DATA_SOURCES.md) — CVE data sources, synchronisation, terms of use
- [docs/RISK_REGISTER.md](docs/RISK_REGISTER.md) — platform risk register
