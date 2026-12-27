"""Single sign-on with OpenID Connect, per organisation (Sprint 13): the closed lists.

SSO replaces the password only. The platform's own authenticator is still asked, a
session opens only the organisation whose provider signed the person in, and roles never
come from the identity provider: whoever administers that provider can sign in as any
colleague, so nothing that depends on two different people may depend on it.
"""

from __future__ import annotations

from enum import StrEnum


class ConnectionStatus(StrEnum):
    DRAFT = "DRAFT"  # being written and tested; one per organisation
    ACTIVE = "ACTIVE"  # approved by a second administrator; one per organisation
    REPLACED = "REPLACED"  # by a newer approved version
    DISABLED = "DISABLED"  # by one administrator, at once
    DISCARDED = "DISCARDED"  # a draft given up


class AttemptKind(StrEnum):
    LOGIN = "login"
    TEST = "test"  # an administrator tries a draft; opens no session


class AuthMethod(StrEnum):
    PASSWORD = "password"  # noqa: S105 (a sign-in method, not a secret)
    SSO = "sso"


class LinkMethod(StrEnum):
    INVITATION = "invitation"  # completed a pending invitation
    CONFIRMED = "confirmed"  # confirmed once with password and authenticator


class SsoError(StrEnum):
    """Why a sign-in failed. The person sees one general message; the reason goes to the
    audit log and, for a test, to the administrator."""

    CANCELLED = "cancelled"  # the provider returned an error
    ATTEMPT_INVALID = "attempt_invalid"  # unknown, used, expired or from another browser
    CONNECTION_CHANGED = "connection_changed"  # disabled, replaced or edited meanwhile
    ADDRESS_REFUSED = "address_refused"  # not https, not public, redirect
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    PROVIDER_INVALID = "provider_invalid"  # discovery or key document unusable
    CODE_REFUSED = "code_refused"  # client, secret or redirect address wrong
    TOKEN_INVALID = "token_invalid"  # noqa: S105 (signature, issuer, audience, time...)
    EMAIL_MISSING = "email_missing"
    EMAIL_UNVERIFIED = "email_unverified"
    EMAIL_DOMAIN = "email_domain"  # outside the proven domains of the connection
    ACCOUNT_REFUSED = "account_refused"  # not invited, inactive, platform administrator


# Asymmetric signatures only: "none" and shared-secret algorithms are never accepted.
ALGORITHMS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
)
RSA_MIN_BITS = 2048
SCOPE = "openid email profile"
CLOCK_LEEWAY_SECONDS = 60

# A consumer Google account can carry any address its owner once confirmed; only the
# ``hd`` claim says that the account belongs to the company's Workspace.
GOOGLE_ISSUER = "https://accounts.google.com"

DOMAINS_MAX = 20
NAME_MAX = 100
REMINDER_DAYS: tuple[int, ...] = (30, 7, 1)
FAILURE_ALERT_THRESHOLD = 10  # failures of one connection within an hour

# Mail domains shared by strangers can never stand for a company, whatever DNS says.
PUBLIC_MAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "aol.com",
        "fastmail.com",
        "gmail.com",
        "gmx.com",
        "gmx.net",
        "googlemail.com",
        "hotmail.com",
        "icloud.com",
        "live.com",
        "mac.com",
        "mail.com",
        "mail.ru",
        "me.com",
        "msn.com",
        "onmicrosoft.com",
        "outlook.com",
        "proton.me",
        "protonmail.com",
        "yahoo.com",
        "yahoo.co.uk",
        "yahoo.ro",
        "yandex.com",
        "yandex.ru",
        "zoho.com",
    }
)


def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].strip().lower()
