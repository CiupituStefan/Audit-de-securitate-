from fastapi.testclient import TestClient

from tests.conftest import API


def test_liveness(client: TestClient) -> None:
    r = client.get(f"{API}/health/live")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_readiness_checks_database(client: TestClient) -> None:
    r = client.get(f"{API}/health/ready")
    assert r.status_code == 200
    assert r.json()["checks"]["database"] == "ok"


def test_security_headers_present(client: TestClient) -> None:
    r = client.get(f"{API}/health/live")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Request-ID"]


def test_request_id_is_propagated_when_valid(client: TestClient) -> None:
    r = client.get(f"{API}/health/live", headers={"X-Request-ID": "abcd1234-req"})
    assert r.headers["X-Request-ID"] == "abcd1234-req"
    r = client.get(f"{API}/health/live", headers={"X-Request-ID": "<script>"})
    assert r.headers["X-Request-ID"] != "<script>"
