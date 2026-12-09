# CYBERAUDIT PRO — API

FastAPI backend. See the repository root `README.md` and `ARCHITECTURE.md`.

```bash
uv sync
uv run alembic upgrade head
uv run python -m app.cli create-platform-admin --email admin@example.com
uv run uvicorn app.main:app --reload
```
