"""Sprint 04.2: behaviour while PostgreSQL or Redis is unreachable.

Observed in the S04.2 Compose run: with the database container stopped, an
authenticated request made the API drop the connection without any HTTP response
(the driver error escaped the request middleware). The API must instead answer with
a controlled 503 in the uniform error format, without driver details (host names,
addresses, SQL) in the body.

Likewise with Redis stopped, login answered with a bare 500. The rate limiter now
fails closed with an explicit 503: a request is never let through unlimited.

The failures here are real, not mocked: clients are pointed at a closed local port,
so psycopg / redis-py raise their genuine connection errors.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import AppError
from app.core.rate_limit import RedisRateLimiter
from app.db.session import get_db
from app.main import create_app


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()  # nothing listens here any more
    return port


def _client() -> TestClient:
    engine = create_engine(
        f"postgresql+psycopg://nobody:unused@127.0.0.1:{_closed_port()}/none",
        connect_args={"connect_timeout": 2},
        pool_pre_ping=False,
    )
    maker = sessionmaker(bind=engine)

    def broken_db() -> Iterator[Session]:
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = broken_db
    return TestClient(app, raise_server_exceptions=False)


def test_ready_reports_database_unavailable() -> None:
    r = _client().get("/api/v1/health/ready")
    assert r.status_code == 503
    assert r.json() == {"status": "degraded", "checks": {"database": "unavailable"}}


def test_request_needing_the_database_gets_a_controlled_503() -> None:
    c = _client()
    r = c.post(
        "/api/v1/auth/login",
        json={"email": "someone@example.com", "password": "not-a-real-password"},
    )
    assert r.status_code == 503, r.text
    body = r.json()
    assert body["error"]["code"] == "server.unavailable"
    assert r.headers.get("retry-after") == "5"
    assert r.headers.get("x-request-id")
    text = r.text.lower()
    for leaked in ("127.0.0.1", "psycopg", "operationalerror", "nobody", "select", "unused"):
        assert leaked not in text


def test_rate_limiter_fails_closed_when_redis_is_unreachable() -> None:
    limiter = RedisRateLimiter(f"redis://127.0.0.1:{_closed_port()}/0")
    try:
        limiter.hit("login:203.0.113.7", 5, 60)
    except AppError as exc:
        assert exc.code == "server.unavailable"
        assert exc.status_code == 503
        assert exc.headers == {"Retry-After": "5"}
    else:  # pragma: no cover - would mean an unlimited request was allowed
        raise AssertionError("request allowed without a working rate limiter")
