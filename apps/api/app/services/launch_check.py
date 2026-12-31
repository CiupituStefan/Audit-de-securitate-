"""Is this installation ready for its first users? (``python -m app.cli launch-check``)

Each check asks the real service, the way the application uses it; nothing is changed
except one small file written to the file storage and erased again. A line is

* ``PASS``: asked, and in order;
* ``FAIL``: the platform must not be opened like this;
* ``TODO``: it works, but somebody still has something to do.

What cannot be known from here (a contract, a lawyer's opinion, an independent security
test) is in docs/LAUNCH.md. The texts are in ``app/i18n``; a problem is described by the
kind of the error, never by its message (it can carry an address or a credential).
"""

from __future__ import annotations

import re
import smtplib
import socket
import ssl
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import User
from app.models.report import ReportSignerProfile

State = Literal["PASS", "FAIL", "TODO"]

# The test file every antivirus knows (eicar.org), in two pieces so that this source file
# is not itself reported.
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SIGNATURES_DAYS = 7
CERTIFICATE_DAYS = 14


@dataclass(frozen=True)
class Line:
    state: State
    key: str  # launch.<key> in app/i18n
    detail: str = ""


def _versions(db: Session) -> tuple[str | None, str | None]:
    from pathlib import Path

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "alembic"))
    head = ScriptDirectory.from_config(config).get_current_head()
    return db.scalar(text("SELECT version_num FROM alembic_version")), head


def database(db: Session, settings: Settings) -> Iterator[Line]:
    from app.db.integrity import check
    from app.db.roles import privilege_problems, roles_from_settings

    now, head = _versions(db)
    yield Line("PASS" if now == head else "FAIL", "database_version", f"{now} / {head}")
    problems = privilege_problems(db.connection())
    yield Line("FAIL" if problems else "PASS", "database_rights", "; ".join(problems[:3]))
    roles = roles_from_settings(settings)
    result = check(db.connection(), list(roles.all()) if roles else [])
    yield Line("PASS" if result.ok else "FAIL", "database_rules", "; ".join(result.drift[:3]))


def redis(db: Session, settings: Settings) -> Iterator[Line]:
    import redis as client

    client.Redis.from_url(settings.redis_url, socket_timeout=5).ping()
    yield Line("PASS", "redis")


def worker(db: Session, settings: Settings) -> Iterator[Line]:
    from app.worker import celery_app

    answers = celery_app.control.ping(timeout=5)
    yield Line("PASS" if answers else "FAIL", "worker", str(len(answers)))


def file_storage(db: Session, settings: Settings) -> Iterator[Line]:
    from app.services.storage import EraseError, S3Storage, get_backend

    backend = get_backend()
    if not isinstance(backend, S3Storage):
        yield Line("FAIL", "storage_local")
        return
    key, content = f"launch-check/{uuid.uuid4()}", uuid.uuid4().bytes
    backend.put(key, content, retain_until=None)
    try:
        yield Line("PASS" if backend.get(key) == content else "FAIL", "storage")
        yield _stranger(settings, key)
        # Kept versions are what brings a file back after a mistake or an attack.
        kept = backend.client.get_bucket_versioning(Bucket=backend.bucket).get("Status")
        yield Line("PASS" if kept == "Enabled" else "TODO", "storage_versions")
    finally:
        try:
            backend.erase(key)
            erased = True
        except EraseError:
            erased = False
    # Without this right the content of disposed documents would stay readable.
    yield Line("PASS" if erased else "FAIL", "storage_erase")


def _stranger(settings: Settings, key: str) -> Line:
    """Somebody without credentials must not get the file."""
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    from botocore.exceptions import ClientError

    anonymous: Any = boto3.client(
        "s3",
        endpoint_url=settings.s3_endpoint_url,
        region_name=settings.s3_region,
        config=Config(signature_version=UNSIGNED, retries={"max_attempts": 1}),
    )
    try:
        anonymous.get_object(Bucket=settings.s3_bucket, Key=key)
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return Line("PASS" if status in (401, 403) else "FAIL", "storage_private", str(status))
    return Line("FAIL", "storage_private", "200")


def antivirus(db: Session, settings: Settings) -> Iterator[Line]:
    from app.services.antivirus import ScanStatus, get_scanner

    scanner = get_scanner()
    found = scanner.scan(_EICAR).status == ScanStatus.INFECTED
    clean = scanner.scan(b"launch check").status == ScanStatus.CLEAN
    yield Line("PASS" if found and clean else "FAIL", "antivirus")
    version = getattr(scanner, "version", str)()
    made = signatures_date(version)
    fresh = made is not None and datetime.now(UTC) - made < timedelta(days=SIGNATURES_DAYS)
    yield Line("PASS" if fresh else "FAIL", "antivirus_fresh", f"{made:%Y-%m-%d}" if made else "?")


def signatures_date(version: str) -> datetime | None:
    """From "ClamAV 1.4.3/27482/Tue Dec  8 09:25:02 2026"."""
    try:
        made = datetime.strptime(version.rsplit("/", 1)[-1].strip(), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return made.replace(tzinfo=UTC)


def mail(db: Session, settings: Settings) -> Iterator[Line]:
    """Signs in to the mail server; no message is sent."""
    if not settings.smtp_host:
        yield Line("FAIL", "mail")
        return
    if not settings.smtp_starttls:
        yield Line("FAIL", "mail_encrypted")
        return
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        smtp.starttls(context=ssl.create_default_context(cafile=settings.smtp_ca_file or None))
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        smtp.noop()
    yield Line("PASS", "mail")


def mail_records(db: Session, settings: Settings) -> Iterator[Line]:
    """SPF and DMARC of the sender's domain (DKIM: only the supplier knows its name)."""
    from app.services import mail_dns

    domain = settings.smtp_from.rsplit("@", 1)[-1]
    if domain.endswith(("example.com", ".test", ".invalid")):
        yield Line("FAIL", "mail_sender", domain)
        return
    spf = [v for v in mail_dns._txt(domain) if v.lower().startswith("v=spf1")]
    yield Line("PASS" if len(spf) == 1 else "FAIL", "mail_spf", domain)
    parts = domain.split(".")
    names = [domain] + ([".".join(parts[-2:])] if len(parts) > 2 else [])
    dmarc = any(
        v.lower().startswith("v=dmarc1") for n in names for v in mail_dns._txt(f"_dmarc.{n}")
    )
    yield Line("PASS" if dmarc else "FAIL", "mail_dmarc", domain)


def address(db: Session, settings: Settings) -> Iterator[Line]:
    """The public address, asked the way a visitor asks it."""
    host = urlsplit(settings.app_base_url).hostname or ""
    try:
        found = {i[0] for i in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        yield Line("FAIL", "address", host)
        return
    yield Line("PASS", "address", host)
    # The server answers on IPv4 only (infra/production/compose.yml).
    yield Line("FAIL" if socket.AF_INET6 in found else "PASS", "address_ipv6", host)
    until = _certificate_until(host)
    left = (until - datetime.now(UTC)).days
    yield Line("PASS" if left >= CERTIFICATE_DAYS else "FAIL", "certificate", f"{until:%Y-%m-%d}")
    with httpx.Client(timeout=15, trust_env=False) as web:
        ready = web.get(f"https://{host}/api/v1/health/ready")
        secure = "strict-transport-security" in ready.headers
        yield Line("PASS" if ready.status_code == 200 and secure else "FAIL", "site")
        plain = web.get(f"http://{host}/ro")
        moved = plain.headers.get("location", "").startswith(f"https://{host}/")
        yield Line("PASS" if plain.status_code == 301 and moved else "FAIL", "site_https")
        contact, *texts = [
            web.get(f"https://{host}/ro/{p}") for p in ("contact", "privacy", "terms", "cookies")
        ]
    yield from public_pages(contact, texts)


def _certificate_until(host: str) -> datetime:
    """Fails (as a browser does) when the certificate is not a public one for ``host``."""
    with (
        socket.create_connection((host, 443), timeout=15) as raw,
        ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls,
    ):
        cert = tls.getpeercert() or {}
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(str(cert["notAfter"])), UTC)


def public_pages(contact: httpx.Response, texts: list[httpx.Response]) -> Iterator[Line]:
    """What the visitor sees: who runs the platform, and texts that are not a draft."""

    def shown(page: httpx.Response, warning: str) -> bool:
        return page.status_code == 200 and f'data-testid="{warning}"' not in page.text

    yield Line("PASS" if shown(contact, "operator-missing") else "FAIL", "operator")
    approved = all(shown(p, "legal-draft") for p in texts)
    yield Line("PASS" if approved else "FAIL", "public_texts")


def trusted_lists(db: Session, settings: Settings) -> Iterator[Line]:
    from app.services.trust.qualified import TrustedListLookup

    lookup = TrustedListLookup(db)
    have = {s.territory for s in lookup.snapshots}
    missing = [
        c for c in re.split(r"[,\s]+", settings.trust_territories.upper()) if c and c not in have
    ]
    ok = settings.trust_lists_enabled and not missing and bool(lookup.services)
    yield Line("PASS" if ok else "FAIL", "trusted_lists", ", ".join(missing or sorted(have)))


def reports(db: Session, settings: Settings) -> Iterator[Line]:
    """Can a report be approved, signed and published here?"""
    import shutil

    from app.services.reports.pdfa import _validator_version, validator_path

    path = validator_path()
    verapdf = _validator_version(path) if path else "unknown"
    yield Line("PASS" if verapdf != "unknown" else "FAIL", "pdfa", verapdf)
    dss = shutil.which(settings.report_dss_validator_cmd.split()[0])
    yield Line("PASS" if dss else "FAIL", "signature_validator")
    provider = settings.report_signature_provider
    real = provider in ("own_certificate", "remote_qes")
    yield Line("PASS" if real else "FAIL", "signing", provider)
    signers = db.scalar(
        select(func.count())
        .select_from(ReportSignerProfile)
        .where(ReportSignerProfile.revoked_at.is_(None), ReportSignerProfile.provider == provider)
    )
    yield Line("PASS" if signers else "TODO", "signers", str(signers or 0))


def administrators(db: Session, settings: Settings) -> Iterator[Line]:
    people = db.scalars(
        select(User).where(User.is_platform_admin.is_(True), User.is_active.is_(True))
    ).all()
    # One person who loses the phone, or leaves, must not close the administration.
    yield Line(
        "PASS" if len(people) >= 2 else "TODO" if people else "FAIL",
        "administrators",
        str(len(people)),
    )
    late = sum(not p.mfa_enabled for p in people)
    yield Line("TODO" if late else "PASS", "administrators_mfa", str(late))
    yield Line("PASS" if settings.platform_admin_key_required else "TODO", "administrators_key")


CHECKS: dict[str, Callable[[Session, Settings], Iterator[Line]]] = {
    "database_version": database,
    "redis": redis,
    "worker": worker,
    "storage": file_storage,
    "antivirus": antivirus,
    "mail": mail,
    "mail_spf": mail_records,
    "address": address,
    "trusted_lists": trusted_lists,
    "pdfa": reports,
    "administrators": administrators,
}


def run(db: Session, settings: Settings) -> Iterator[Line]:
    """Every check, each on its own: one that cannot run is a FAIL and the others go on."""
    yield Line(
        "PASS" if settings.environment == "production" else "FAIL",
        "environment",
        settings.environment,
    )
    for key, check in CHECKS.items():
        try:
            yield from check(db, settings)
        except Exception as exc:
            db.rollback()
            yield Line("FAIL", key, type(exc).__name__)


def send_test(to: str, settings: Settings) -> Line:
    from app.core.i18n import t
    from app.services.mailer import deliver

    try:
        outcome = deliver(
            to, t("launch.mail_test.subject"), t("launch.mail_test.body"), template="launch_check"
        )
    except Exception as exc:
        return Line("FAIL", "mail_test", type(exc).__name__)
    return Line("PASS" if outcome == "sent" else "FAIL", "mail_test", outcome)
