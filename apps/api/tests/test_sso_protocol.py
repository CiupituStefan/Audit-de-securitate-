"""Sprint 13 — attacks on the OpenID Connect flow and on the server's own requests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import socket
import ssl
import time
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_token
from app.core.sso import GOOGLE_ISSUER, SsoError
from app.db.base import utcnow
from app.models import AuditEvent, SsoAttempt, UserSession
from app.services.sso import oidc, outbound
from app.services.sso.outbound import SsoFailure
from tests.conftest import API
from tests.fake_idp import CLIENT_ID, CLIENT_SECRET, FakeIdp, jwk, rsa_key
from tests.sso_helpers import DOMAIN, begin, company, follow, idp, link, sso  # noqa: F401

FAILED = "/en/login?sso=failed"
NONCE = "n" * 43
NONCE_HASH = hash_token(NONCE)


# ---------------------------------------------------------------------------
# ID token
# ---------------------------------------------------------------------------


def check(idp: FakeIdp, **claims: Any) -> oidc.Claims:  # noqa: F811
    token = idp.id_token({"sub": "s1", "nonce": NONCE, "email": f"a@{DOMAIN}", **claims})
    return oidc.verify(idp.issuer, CLIENT_ID, token, NONCE_HASH)


def refused(idp: FakeIdp, **claims: Any) -> str:  # noqa: F811
    with pytest.raises(SsoFailure) as e:
        check(idp, **claims)
    assert e.value.reason == SsoError.TOKEN_INVALID
    return e.value.detail or ""


def test_a_correct_token_is_accepted(idp: FakeIdp) -> None:  # noqa: F811
    claims = check(idp, email="Person@Example.COM", email_verified=True)
    assert claims == oidc.Claims("s1", "person@example.com", True, None)
    assert check(idp, aud=[CLIENT_ID]).subject == "s1"
    assert check(idp, aud=[CLIENT_ID, "other"], azp=CLIENT_ID).subject == "s1"


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://another.example"},
        {"iss": ...},
        {"aud": "another-client"},
        {"aud": ["another-client"]},
        {"aud": [CLIENT_ID, "another-client"]},  # no azp
        {"azp": "another-client"},
        {"aud": ...},
        {"exp": int(time.time()) - 3600},
        {"exp": ...},
        {"iat": ...},
        {"iat": int(time.time()) + 3600},
        {"nbf": int(time.time()) + 3600},
        {"nonce": "another"},
        {"nonce": ...},
        {"nonce": 7},
        {"sub": ...},
        {"sub": ""},
        {"sub": "x" * 256},
        {"sub": "a\x00b"},
    ],
    ids=str,
)
def test_wrong_claims_are_refused(idp: FakeIdp, claims: dict[str, Any]) -> None:  # noqa: F811
    refused(idp, **claims)


def _hs256(claims: dict[str, Any], header: dict[str, Any], key: bytes) -> str:
    def part(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    head = part(json.dumps({"alg": "HS256", **header}).encode())
    body = f"{head}.{part(json.dumps(claims).encode())}"
    return f"{body}.{part(hmac.new(key, body.encode(), hashlib.sha256).digest())}"


def test_wrong_signatures_are_refused(idp: FakeIdp) -> None:  # noqa: F811
    other = rsa_key("other")
    idp.sign = lambda c, h: jwt.encode(c, other, algorithm="RS256", headers=h)
    assert refused(idp) == "InvalidSignatureError"
    # No signature, or the public key used as a shared secret.
    idp.sign = lambda c, h: jwt.encode(c, None, algorithm="none", headers=h)  # type: ignore[arg-type]
    assert refused(idp) == "algorithm refused"
    public = rsa_key().public_key()
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    idp.sign = lambda c, h: _hs256(c, h, der)  # PyJWT itself refuses to sign this
    assert refused(idp) == "algorithm refused"
    # The key the token carries or points to is never used.
    own = {"jwk": jwk(other, "key-1"), "jku": "https://evil.example/keys"}
    idp.sign = lambda c, h: jwt.encode(c, other, algorithm="RS256", headers={**h, **own})
    assert refused(idp) == "InvalidSignatureError"
    # Changed after signing.
    good = jwt.encode({"sub": "s1"}, rsa_key(), algorithm="RS256", headers={"kid": "key-1"})
    head, _, sig = good.split(".")
    forged = jwt.encode({"sub": "admin"}, rsa_key(), algorithm="RS256").split(".")[1]
    idp.sign = lambda c, h: f"{head}.{forged}.{sig}"
    refused(idp)
    idp.sign = lambda c, h: "not-a-token"
    assert refused(idp) == "unreadable"


def test_weak_or_mismatched_keys_are_refused(idp: FakeIdp) -> None:  # noqa: F811
    weak = rsa_key("weak", bits=1024)
    idp.keys = [jwk(weak, "key-1")]
    idp.sign = lambda c, h: jwt.encode(c, weak, algorithm="RS256", headers=h)
    assert refused(idp) == "key too short"
    oidc.clear_cache()
    idp.keys = [jwk(rsa_key(), "key-1", alg="RS512")]
    idp.sign = None
    assert refused(idp) == "algorithm does not match the key"
    oidc.clear_cache()
    # An encryption key does not sign.
    idp.keys = [{**jwk(rsa_key(), "key-1"), "use": "enc"}]
    assert refused(idp) == "unknown key"


def test_elliptic_curve_keys_are_accepted(idp: FakeIdp) -> None:  # noqa: F811
    key = ec.generate_private_key(ec.SECP256R1())
    data = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    idp.keys = [{**data, "kid": "ec-1", "use": "sig"}]
    idp.sign = lambda c, h: jwt.encode(c, key, algorithm="ES256", headers={"kid": "ec-1"})
    assert check(idp).subject == "s1"


def test_new_keys_are_fetched_at_most_once_per_interval(
    idp: FakeIdp,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s = get_settings()
    check(idp)
    assert idp.requests.count("/keys") == 1
    check(idp)
    assert idp.requests.count("/keys") == 1  # cached
    for _ in range(5):
        idp.sign = lambda c, h: jwt.encode(c, rsa_key(), algorithm="RS256", headers={"kid": "?"})
        assert refused(idp) == "unknown key"
    assert idp.requests.count("/keys") == 1  # invented ids do not reach the provider
    clock = time.monotonic()
    monkeypatch.setattr(oidc.time, "monotonic", lambda: clock + s.sso_key_refresh_seconds + 1)
    # The provider changed its key: one refresh finds it.
    idp.keys = [jwk(rsa_key("other"), "key-2")]
    idp.sign = lambda c, h: jwt.encode(
        c, rsa_key("other"), algorithm="RS256", headers={"kid": "key-2"}
    )
    assert check(idp).subject == "s1"
    assert idp.requests.count("/keys") == 2
    monkeypatch.setattr(oidc.time, "monotonic", lambda: clock + s.sso_key_cache_seconds + 1)
    before = len(idp.requests)
    check(idp)
    assert len(idp.requests) == before + 2  # everything is read again after the cache time


def test_addresses_of_the_first_sign_in() -> None:
    ok = oidc.Claims("s", f"a@{DOMAIN}", True, None)
    assert oidc.usable_email(ok, {DOMAIN}) == f"a@{DOMAIN}"
    # Entra ID sends no ``email_verified``: accepted, the domain is proven.
    assert oidc.usable_email(oidc.Claims("s", f"a@{DOMAIN}", None, None), {DOMAIN})
    for claims, reason in (
        (oidc.Claims("s", None, None, None), SsoError.EMAIL_MISSING),
        (oidc.Claims("s", f"a@{DOMAIN}", False, None), SsoError.EMAIL_UNVERIFIED),
        (oidc.Claims("s", "a@other.example", True, None), SsoError.EMAIL_DOMAIN),
        (oidc.Claims("s", f"a@{DOMAIN}@other.example", True, None), SsoError.EMAIL_DOMAIN),
        (oidc.Claims("s", f"a@sub.{DOMAIN}", True, None), SsoError.EMAIL_DOMAIN),
    ):
        with pytest.raises(SsoFailure) as e:
            oidc.usable_email(claims, {DOMAIN})
        assert e.value.reason == reason


def test_a_consumer_google_account_is_not_the_company() -> None:
    """Anybody can open a Google account with an address they once received mail at."""
    consumer = oidc.Claims("s", f"a@{DOMAIN}", True, None)
    with pytest.raises(SsoFailure):
        oidc.check_company_account(GOOGLE_ISSUER, consumer, {DOMAIN})
    oidc.check_company_account(GOOGLE_ISSUER, oidc.Claims("s", None, None, DOMAIN), {DOMAIN})
    oidc.check_company_account("https://login.example", consumer, {DOMAIN})


# ---------------------------------------------------------------------------
# The flow, through the browser
# ---------------------------------------------------------------------------


@pytest.fixture
def ready(db, app, idp, make_org, make_user, session_for):  # type: ignore[no-untyped-def] # noqa: F811
    c = company(db, app, idp, make_org, make_user, session_for)
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, idp, user)
    return c, user


def last(db: Any) -> tuple[str, str | None]:
    e = db.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == "auth.sso_login")
        .order_by(AuditEvent.id.desc())
        .limit(1)
    )
    return e.details["reason"], e.details["detail"]


def browser(c: Any) -> TestClient:
    return TestClient(c.app, base_url="http://testserver")


def test_the_request_to_the_provider(ready: Any, db: Any) -> None:
    c, user = ready
    client = browser(c)
    q = {k: v[0] for k, v in parse_qs(urlsplit(begin(client, user.email)).query).items()}
    assert q["redirect_uri"] == f"{get_settings().app_base_url}{API}/auth/sso/callback"
    assert q["scope"] == "openid email profile" and q["login_hint"] == user.email
    row = db.scalar(select(SsoAttempt).order_by(SsoAttempt.created_at.desc()).limit(1))
    stored = str({k: v for k, v in vars(row).items() if not k.startswith("_")})
    cookie = client.cookies["ca_sso"].split(".")[0]
    for value in (q["state"], q["nonce"], cookie):
        assert len(value) >= 40 and value not in stored
    set_cookie = client.post(
        f"{API}/auth/sso/start", json={"email": user.email, "locale": "ro"}
    ).headers["set-cookie"]
    assert "HttpOnly" in set_cookie and "SameSite=lax" in set_cookie
    assert f"Path={API}/auth/sso" in set_cookie


def test_a_callback_works_once_and_in_its_own_browser(ready: Any, db: Any) -> None:
    c, user = ready
    client = browser(c)
    back = c.idp.authorize(begin(client, user.email), user.email)
    cookie = client.cookies["ca_sso"]
    # Someone else's browser (a stolen or a planted link): refused, and spent.
    assert follow(browser(c), back).endswith("/login?sso=failed")
    assert last(db) == ("attempt_invalid", "another browser")
    assert follow(client, back) == FAILED
    assert last(db) == ("attempt_invalid", "already used")

    client = browser(c)
    back = c.idp.authorize(begin(client, user.email), user.email)
    cookie = client.cookies["ca_sso"]
    assert follow(client, back) == "/en/mfa"
    client.cookies.set("ca_sso", cookie, path=f"{API}/auth/sso", domain="testserver.local")
    assert follow(client, back) == FAILED
    assert last(db) == ("attempt_invalid", "already used")


def test_unknown_expired_and_mixed_attempts(ready: Any, db: Any) -> None:
    c, user = ready
    client = browser(c)
    assert follow(client, f"{API}/auth/sso/callback") == "/ro/login?sso=failed"
    assert last(db) == ("attempt_invalid", "unknown state")
    back = c.idp.authorize(begin(client, user.email), user.email)
    db.execute(
        update(SsoAttempt)
        .where(SsoAttempt.used_at.is_(None))
        .values(expires_at=utcnow() - timedelta(seconds=1))
    )
    assert follow(client, back) == FAILED
    assert last(db) == ("attempt_invalid", "expired")
    # The code of one sign-in in the callback of another: PKCE and the nonce differ.
    victim = c.idp.authorize(begin(browser(c), user.email), user.email)
    stolen = parse_qs(urlsplit(victim).query)["code"][0]
    mine = c.idp.authorize(begin(client, user.email), user.email)
    state = parse_qs(urlsplit(mine).query)["state"][0]
    assert follow(client, f"{API}/auth/sso/callback?state={state}&code={stolen}") == FAILED
    assert last(db) == ("code_refused", "invalid_grant")


def test_answers_of_the_provider(ready: Any, db: Any) -> None:
    c, user = ready

    def attempt(suffix: str = "", *, with_code: bool = True) -> tuple[str, str | None]:
        client = browser(c)
        back = c.idp.authorize(begin(client, user.email), user.email)
        if not with_code:
            back = back.split("?")[0] + "?state=" + parse_qs(urlsplit(back).query)["state"][0]
        assert follow(client, back + suffix) == FAILED
        assert client.get(f"{API}/auth/session").status_code == 401
        return last(db)

    assert attempt("&error=access_denied", with_code=False)[0] == "cancelled"
    assert attempt(with_code=False)[0] == "cancelled"
    assert attempt("&iss=https://another.example")[0] == "token_invalid"  # mix-up
    c.idp.tamper = {"nonce": "replayed"}
    assert attempt() == ("token_invalid", "nonce does not match")
    c.idp.tamper = {}
    c.idp.answers["/token"] = (302, {"Location": "http://127.0.0.1:1/"}, b"")
    assert attempt() == ("address_refused", "redirect refused")
    c.idp.answers["/token"] = (200, {}, b"<html>")
    assert attempt()[0] == "provider_invalid"
    c.idp.answers["/token"] = (200, {}, b"{}")
    assert attempt() == ("provider_invalid", "id_token missing")
    c.idp.answers["/token"] = (503, {}, b"")
    assert attempt()[0] == "provider_unavailable"
    c.idp.answers.clear()
    c.idp.client_secret = "rotated-at-the-provider"  # noqa: S105
    assert attempt() == ("code_refused", "invalid_client")


def test_nothing_secret_reaches_the_audit_log_or_the_logs(
    ready: Any, db: Any, caplog: pytest.LogCaptureFixture
) -> None:
    c, user = ready
    client = browser(c)
    back = c.idp.authorize(begin(client, user.email), user.email)
    code = parse_qs(urlsplit(back).query)["code"][0]
    state = parse_qs(urlsplit(back).query)["state"][0]
    c.idp.tamper = {"aud": "another-client"}
    assert follow(client, back) == FAILED
    text = caplog.text + "".join(str(e.details) for e in db.scalars(select(AuditEvent)))
    for value in (code, state, CLIENT_SECRET, "eyJ"):
        assert value not in text


def test_the_provider_may_be_unavailable(ready: Any, db: Any, app: Any) -> None:
    c, user = ready
    oidc.clear_cache()
    c.idp.answers["/.well-known/openid-configuration"] = (500, {}, b"")
    r = browser(c).post(f"{API}/auth/sso/start", json={"email": user.email, "locale": "en"})
    assert (r.status_code, r.json()["error"]["code"]) == (503, "sso.failed")
    assert last(db)[0] == "provider_unavailable"
    c.idp.answers.clear()
    assert sso(app, c.idp, user.email)[1] == "/en/mfa"


def test_no_session_is_left_by_a_refused_sign_in(ready: Any, db: Any) -> None:
    c, user = ready
    before = len(db.scalars(select(UserSession)).all())
    c.idp.tamper = {"exp": 1}
    client = browser(c)
    assert follow(client, c.idp.authorize(begin(client, user.email), user.email)) == FAILED
    assert len(db.scalars(select(UserSession)).all()) == before


# ---------------------------------------------------------------------------
# Requests made by the server
# ---------------------------------------------------------------------------


def _fails(url: str) -> SsoFailure:
    with pytest.raises(SsoFailure) as e:
        outbound.get_json(url)
    return e.value


def test_discovery_must_describe_the_same_issuer(idp: FakeIdp) -> None:  # noqa: F811
    for change, reason in (
        ({"issuer": idp.issuer + "/"}, SsoError.PROVIDER_INVALID),
        (
            {"issuer": "https://login.example/{tenantid}/v2.0"},
            SsoError.PROVIDER_INVALID,
        ),
        ({"token_endpoint": None}, SsoError.PROVIDER_INVALID),
        ({"token_endpoint": "http://169.254.169.254/latest"}, SsoError.ADDRESS_REFUSED),
        ({"jwks_uri": "https://10.0.0.5/keys"}, SsoError.ADDRESS_REFUSED),
        ({"jwks_uri": "file:///etc/passwd"}, SsoError.ADDRESS_REFUSED),
        ({"authorization_endpoint": "javascript:alert(1)"}, SsoError.ADDRESS_REFUSED),
        ({"authorization_endpoint": "https://public.example/a"}, SsoError.ADDRESS_REFUSED),
        ({"token_endpoint_auth_methods_supported": ["private_key_jwt"]}, SsoError.PROVIDER_INVALID),
    ):
        idp.discovery = change
        with pytest.raises(SsoFailure) as e:
            oidc.discover(idp.issuer)
        assert e.value.reason == reason, change


def test_both_client_authentication_methods(idp: FakeIdp) -> None:  # noqa: F811
    assert oidc.discover(idp.issuer).basic_auth is True
    idp.discovery = {"token_endpoint_auth_methods_supported": ["client_secret_post"]}
    assert oidc.discover(idp.issuer).basic_auth is False
    idp.discovery = {"token_endpoint_auth_methods_supported": ...}
    idp.client_secret = "s p:c%ial+&"  # noqa: S105
    for basic in (True, False):
        provider = oidc.Provider(
            idp.issuer, idp.issuer + "/authorize", idp.issuer + "/token", "", basic
        )
        url = oidc.authorization_url(
            provider,
            client_id=CLIENT_ID,
            state="s",
            nonce=NONCE,
            verifier="v" * 43,
            login_hint=None,
            fresh_login=False,
        )
        code = parse_qs(urlsplit(idp.authorize(url, "a@b.example")).query)["code"][0]
        token = oidc.exchange(
            provider,
            client_id=CLIENT_ID,
            client_secret=idp.client_secret,
            code=code,
            verifier="v" * 43,
        )
        assert oidc.verify(idp.issuer, CLIENT_ID, token, NONCE_HASH).email == "a@b.example"


def test_size_and_time_limits(idp: FakeIdp, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    s = get_settings()
    monkeypatch.setattr(s, "sso_max_response_bytes", 2000)
    idp.answers["/big"] = (200, {}, b'{"a": "' + b"x" * 5000 + b'"}')
    assert _fails(idp.issuer + "/big").detail == "answer too large"
    monkeypatch.setattr(s, "sso_timeout_seconds", 0.3)
    idp.delay = 1.0
    assert _fails(idp.issuer + "/slow").reason == SsoError.PROVIDER_UNAVAILABLE


def _resolve_to(monkeypatch: pytest.MonkeyPatch, *answers: list[str]) -> list[str]:
    """Each lookup gets the next answer; the last one repeats."""
    asked: list[str] = []

    def lookup(host: str, port: int, *a: Any, **k: Any) -> list[Any]:
        found = answers[min(len(asked), len(answers) - 1)]
        asked.append(host)
        return [
            (
                socket.AF_INET6 if ":" in x else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (x, port),
            )
            for x in found
        ]

    monkeypatch.setattr(outbound.socket, "getaddrinfo", lookup)
    return asked


@pytest.mark.parametrize(
    "answers",
    [
        ["127.0.0.1"],
        ["10.1.2.3"],
        ["192.168.1.1"],
        ["172.16.0.1"],
        ["169.254.169.254"],
        ["100.64.0.1"],
        ["0.0.0.0"],  # noqa: S104
        ["224.0.0.1"],
        ["::1"],
        ["fd00::1"],
        ["fe80::1"],
        ["::ffff:10.0.0.1"],
        ["93.184.215.14", "10.0.0.1"],  # one internal answer is enough
    ],
    ids=str,
)
def test_names_that_point_inside_are_refused(
    monkeypatch: pytest.MonkeyPatch, answers: list[str]
) -> None:
    connected: list[Any] = []
    monkeypatch.setattr(
        outbound.httpcore.SyncBackend, "connect_tcp", lambda *a, **k: connected.append(a)
    )
    _resolve_to(monkeypatch, answers)
    assert _fails("https://login.company.example/x").reason == SsoError.ADDRESS_REFUSED
    assert connected == []


def test_the_connection_goes_to_the_address_that_was_checked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DNS that answers differently the second time gains nothing: there is no second
    lookup, and the address, not the name, is what gets connected."""
    connected: list[str] = []

    def connect(self: Any, host: str, port: int, *a: Any, **k: Any) -> Any:
        connected.append(host)
        raise outbound.httpcore.ConnectError("stop here")

    monkeypatch.setattr(outbound.httpcore.SyncBackend, "connect_tcp", connect)
    asked = _resolve_to(monkeypatch, ["93.184.215.14"], ["127.0.0.1"])
    assert _fails("https://login.company.example/x").reason == SsoError.PROVIDER_UNAVAILABLE
    assert asked == ["login.company.example"] and connected == ["93.184.215.14"]


@pytest.fixture
def tls_idp(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeIdp]:
    """The same provider over TLS, as a public address would be: the real path, without
    the development exception."""
    from datetime import UTC, datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    key = rsa_key("tls")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "login.company.example")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("login.company.example")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "ca.pem").write_bytes(pem)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (tmp_path / "server.pem").write_bytes(private + pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.pem")
    provider = FakeIdp(tls=context, host="login.company.example").start()
    s = get_settings()
    monkeypatch.setattr(s, "sso_ca_bundle", str(tmp_path / "ca.pem"))
    monkeypatch.setattr(s, "technical_test_public_cidrs", ["127.0.0.1/32"])
    _resolve_to(monkeypatch, [str(ipaddress.ip_address("127.0.0.1"))])
    oidc.clear_cache()
    yield provider
    provider.stop()
    oidc.clear_cache()


def test_the_real_path_over_tls(tls_idp: FakeIdp, monkeypatch: pytest.MonkeyPatch) -> None:
    assert not outbound.is_test_origin(tls_idp.issuer)
    assert check(tls_idp).subject == "s1"
    # The certificate has to be for that name, from a trusted authority.
    port = tls_idp.server.server_port
    assert _fails(f"https://other.company.example:{port}/keys").reason == (
        SsoError.PROVIDER_UNAVAILABLE
    )
    monkeypatch.setattr(get_settings(), "sso_ca_bundle", "")
    assert _fails(tls_idp.issuer + "/keys").reason == SsoError.PROVIDER_UNAVAILABLE


def test_an_egress_proxy_is_used_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the configured one; the process-wide proxy variables are ignored."""
    monkeypatch.setenv("HTTPS_PROXY", "http://ambient.example:1")
    connected: list[tuple[str, int]] = []

    def connect(self: Any, host: str, port: int, *a: Any, **k: Any) -> Any:
        connected.append((host, port))
        raise outbound.httpcore.ConnectError("stop here")

    monkeypatch.setattr(outbound.httpcore.SyncBackend, "connect_tcp", connect)
    monkeypatch.setattr(get_settings(), "sso_proxy_url", "http://user:pa%40ss@egress.internal:3128")
    _fails("https://login.company.example/x")
    assert connected == [("egress.internal", 3128)]
    assert _fails("https://10.0.0.1/x").reason == SsoError.ADDRESS_REFUSED
    monkeypatch.setattr(get_settings(), "sso_proxy_url", "")
    _resolve_to(monkeypatch, ["93.184.215.14"])
    _fails("https://login.company.example/x")
    assert connected[-1] == ("93.184.215.14", 443)
