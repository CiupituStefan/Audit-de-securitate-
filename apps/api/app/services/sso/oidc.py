"""OpenID Connect: discovery, keys, code exchange and ID token checks.

Signature verification is PyJWT's; what is accepted is decided here. Provider documents
are cached for a limited time and a key that is not in the cache refreshes it at most once
per interval, so invented key ids cannot flood the provider.
"""

from __future__ import annotations

import base64
import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.core.config import get_settings
from app.core.security import constant_time_equals, hash_token
from app.core.sso import (
    ALGORITHMS,
    CLOCK_LEEWAY_SECONDS,
    GOOGLE_ISSUER,
    RSA_MIN_BITS,
    SCOPE,
    SsoError,
    email_domain,
)
from app.services.sso import outbound
from app.services.sso.outbound import SsoFailure

KEYS_MAX = 100
CACHE_MAX = 500


@dataclass(frozen=True)
class Provider:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    basic_auth: bool


@dataclass(frozen=True)
class Claims:
    subject: str
    email: str | None
    email_verified: bool | None
    hosted_domain: str | None


@dataclass
class _Cached:
    provider: Provider
    keys: dict[str, dict[str, Any]]
    fetched: float
    refreshed: float


_cache: dict[str, _Cached] = {}
_lock = threading.Lock()


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def redirect_uri() -> str:
    """The one address to register at the identity provider."""
    return f"{get_settings().app_base_url.rstrip('/')}/api/v1/auth/sso/callback"


def _text(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise SsoFailure(SsoError.PROVIDER_INVALID, f"{key} missing")
    return value


def discover(issuer: str) -> Provider:
    outbound.check_url(issuer)
    data = outbound.get_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if data.get("issuer") != issuer:
        # Also refuses the shared "common" endpoints, which publish a template.
        raise SsoFailure(SsoError.PROVIDER_INVALID, "issuer does not match")
    urls = {k: _text(data, k) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")}
    for url in urls.values():
        outbound.check_url(url, query=True)
        if outbound.is_test_origin(url) != outbound.is_test_origin(issuer):
            raise SsoFailure(SsoError.ADDRESS_REFUSED, "address outside the test issuer")
    methods = data.get("token_endpoint_auth_methods_supported")
    if isinstance(methods, list) and not {"client_secret_basic", "client_secret_post"} & {
        m for m in methods if isinstance(m, str)
    }:
        raise SsoFailure(SsoError.PROVIDER_INVALID, "no supported client authentication")
    basic = not isinstance(methods, list) or "client_secret_basic" in methods
    return Provider(issuer=issuer, basic_auth=basic, **urls)


def _keys(provider: Provider) -> dict[str, dict[str, Any]]:
    data = outbound.get_json(provider.jwks_uri)
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys or len(keys) > KEYS_MAX:
        raise SsoFailure(SsoError.PROVIDER_INVALID, "key list unusable")
    return {
        k["kid"]: k
        for k in keys
        if isinstance(k, dict)
        and isinstance(k.get("kid"), str)
        and k.get("kty") in ("RSA", "EC")
        and k.get("use", "sig") == "sig"
    }


def provider_for(issuer: str, *, fresh: bool = False) -> Provider:
    return _entry(issuer, fresh=fresh).provider


def _entry(issuer: str, *, fresh: bool = False) -> _Cached:
    s = get_settings()
    now = time.monotonic()
    with _lock:
        entry = _cache.get(issuer)
    if entry is not None and not fresh and now - entry.fetched < s.sso_key_cache_seconds:
        return entry
    provider = discover(issuer)
    entry = _Cached(provider, _keys(provider), now, now)
    with _lock:
        if len(_cache) >= CACHE_MAX:
            _cache.clear()
        _cache[issuer] = entry
    return entry


def _key(issuer: str, kid: str) -> dict[str, Any]:
    entry = _entry(issuer)
    key = entry.keys.get(kid)
    if key is not None:
        return key
    now = time.monotonic()
    with _lock:
        due = now - entry.refreshed >= get_settings().sso_key_refresh_seconds
        if due:
            entry.refreshed = now
    if due:
        entry.keys = _keys(entry.provider)
        key = entry.keys.get(kid)
    if key is None:
        raise SsoFailure(SsoError.TOKEN_INVALID, "unknown key")
    return key


def challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def authorization_url(
    provider: Provider,
    *,
    client_id: str,
    state: str,
    nonce: str,
    verifier: str,
    login_hint: str | None,
    fresh_login: bool,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri(),
        "scope": SCOPE,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge(verifier),
        "code_challenge_method": "S256",
    }
    if login_hint:
        params["login_hint"] = login_hint
    if fresh_login:
        params["prompt"] = "login"
    p = urlsplit(provider.authorization_endpoint)
    query = f"{p.query}&{urlencode(params)}" if p.query else urlencode(params)
    return urlunsplit((p.scheme, p.netloc, p.path, query, ""))


def exchange(
    provider: Provider, *, client_id: str, client_secret: str, code: str, verifier: str
) -> str:
    """The ID token for an authorization code."""
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri(),
        "code_verifier": verifier,
    }
    basic = None
    if provider.basic_auth:
        basic = (client_id, client_secret)
    else:
        form |= {"client_id": client_id, "client_secret": client_secret}
    answer = outbound.post_form(provider.token_endpoint, form, basic)
    if answer.status != 200:
        error = answer.data.get("error")
        known = error if error in ("invalid_client", "invalid_grant", "invalid_request") else None
        raise SsoFailure(SsoError.CODE_REFUSED, known or f"status {answer.status}")
    return _text(answer.data, "id_token")


def verify(issuer: str, client_id: str, id_token: str, nonce_hash: str) -> Claims:
    """Signature, issuer, audience, time and nonce of an ID token."""
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError:
        raise SsoFailure(SsoError.TOKEN_INVALID, "unreadable") from None
    algorithm, kid = header.get("alg"), header.get("kid")
    if algorithm not in ALGORITHMS:
        raise SsoFailure(SsoError.TOKEN_INVALID, "algorithm refused")
    if not isinstance(kid, str):
        raise SsoFailure(SsoError.TOKEN_INVALID, "no key id")
    data = _key(issuer, kid)
    if data.get("alg") not in (None, algorithm):
        raise SsoFailure(SsoError.TOKEN_INVALID, "algorithm does not match the key")
    try:
        key = jwt.PyJWK(data, algorithm=algorithm).key
        if isinstance(key, RSAPublicKey) and key.key_size < RSA_MIN_BITS:
            raise SsoFailure(SsoError.TOKEN_INVALID, "key too short")
        claims = jwt.decode(
            id_token,
            key=key,
            algorithms=[algorithm],
            audience=client_id,
            issuer=issuer,
            leeway=CLOCK_LEEWAY_SECONDS,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
        )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise SsoFailure(SsoError.TOKEN_INVALID, type(exc).__name__) from None
    audience = claims["aud"]
    party = claims.get("azp")
    if (isinstance(audience, list) and len(audience) > 1 and party is None) or (
        party is not None and party != client_id
    ):
        raise SsoFailure(SsoError.TOKEN_INVALID, "issued for another client")
    nonce, subject = claims["nonce"], claims["sub"]
    if not isinstance(nonce, str) or not constant_time_equals(hash_token(nonce), nonce_hash):
        raise SsoFailure(SsoError.TOKEN_INVALID, "nonce does not match")
    if not isinstance(subject, str) or not subject or len(subject) > 255 or "\x00" in subject:
        raise SsoFailure(SsoError.TOKEN_INVALID, "subject unusable")
    email = claims.get("email")
    verified = claims.get("email_verified")
    if isinstance(verified, str):  # some providers send it as text
        verified = verified.lower() == "true"
    hosted = claims.get("hd")
    return Claims(
        subject=subject,
        email=email.strip().lower() if isinstance(email, str) and "@" in email else None,
        email_verified=verified if isinstance(verified, bool) else None,
        hosted_domain=hosted.lower() if isinstance(hosted, str) else None,
    )


def check_company_account(issuer: str, claims: Claims, domains: set[str]) -> None:
    """Google only: a consumer account with a company address is not the company's."""
    if issuer == GOOGLE_ISSUER and claims.hosted_domain not in domains:
        raise SsoFailure(SsoError.EMAIL_DOMAIN, "not a Workspace account of these domains")


def usable_email(claims: Claims, domains: set[str]) -> str:
    """The address that may find an account at the first sign-in."""
    if claims.email is None or len(claims.email) > 320 or "\x00" in claims.email:
        raise SsoFailure(SsoError.EMAIL_MISSING)
    if claims.email_verified is False:
        raise SsoFailure(SsoError.EMAIL_UNVERIFIED)
    if email_domain(claims.email) not in domains:
        raise SsoFailure(SsoError.EMAIL_DOMAIN)
    return claims.email
