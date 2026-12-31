"""What the platform holds about somebody's own account, for them to take away.

The account, memberships, sessions, company accounts, notifications and their own actions
in the log, each as JSON and CSV. Not the texts of audits, which belong to the organisations,
nor secrets. The text of a notification and the details of an action are left out: they may
speak of others, or of an organisation the person has left.
"""

from __future__ import annotations

import csv
import io
import json
import zipfile
from collections.abc import Iterable, Iterator
from tempfile import SpooledTemporaryFile
from typing import IO, Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import (
    AuditEvent,
    Membership,
    Notification,
    NotificationPreference,
    Organization,
    PersonRemoval,
    SsoIdentity,
    User,
    UserSession,
)
from app.services import user_keys
from app.services.export.tables import csv_cell
from app.services.people import places

Row = dict[str, Any]
IN_MEMORY = 8 * 1024 * 1024
README = {
    "en": (
        "What CYBERAUDIT PRO holds about your account, on {when} (UTC).\n\n"
        "Each file is there twice: data/*.json and tables/*.csv.\n"
        "places.json lists the other places where you appear, with figures.\n\n"
        "Not included: the texts of audits, reports and uploaded files, which belong to the\n"
        "organisations; the text of notifications and the details of your actions, which may\n"
        "speak of others; your password and authenticator, which nobody can read.\n"
    ),
    "ro": (
        "Ce păstrează CYBERAUDIT PRO despre contul dumneavoastră, la {when} (UTC).\n\n"
        "Fiecare fișier apare de două ori: data/*.json și tables/*.csv.\n"
        "places.json arată celelalte locuri în care apăreți, cu cifre.\n\n"
        "Nu sunt incluse: textele auditurilor, rapoartele și fișierele încărcate, care aparțin\n"
        "organizațiilor; textul notificărilor și detaliile acțiunilor, care pot vorbi despre\n"
        "alții; parola și aplicația de autentificare, pe care nu le poate citi nimeni.\n"
    ),
}


def _account(user: User) -> Row:
    return {
        "email": user.email,
        "full_name": user.full_name,
        "language": user.locale,
        "active": user.is_active,
        "platform_administrator": user.is_platform_admin,
        "authenticator": user.mfa_enabled,
        "codes_turned_off_at": user.codes_off_at,
        "created_at": user.created_at,
        "last_sign_in_at": user.last_login_at,
    }


def _sections(db: Session, user: User) -> Iterator[tuple[str, Iterable[Row]]]:
    yield "account", [_account(user)]
    yield (
        "memberships",
        (
            {
                "organization": name,
                "role": m.role.value,
                "active": m.is_active,
                "since": m.created_at,
                "ended_at": m.deactivated_at,
            }
            for m, name in db.execute(
                select(Membership, Organization.name)
                .join(Organization, Organization.id == Membership.organization_id)
                .where(Membership.user_id == user.id)
                .order_by(Membership.created_at)
            )
        ),
    )
    yield (
        "keys",
        (
            {
                "name": k.name,
                "synced": k.synced,
                "added_at": k.created_at,
                "last_used_at": k.last_used_at,
            }
            for k in user_keys.of(db, user.id)
        ),
    )
    yield (
        "sessions",
        (
            {
                "started_at": s.created_at,
                "last_seen_at": s.last_seen_at,
                "ended_at": s.revoked_at or s.expires_at,
                "signed_in_with": s.auth_method.value,
                "second_proof": s.mfa_method,
                "ip_address": s.ip_address,
                "browser": s.user_agent,
            }
            for s in db.scalars(
                select(UserSession)
                .where(UserSession.user_id == user.id)
                .order_by(UserSession.created_at)
            )
        ),
    )
    yield (
        "company_accounts",
        (
            {
                "organization": name,
                "address": i.email,
                "identifier": i.subject,
                "linked_at": i.linked_at,
                "removed_at": i.removed_at,
            }
            for i, name in db.execute(
                select(SsoIdentity, Organization.name)
                .join(Organization, Organization.id == SsoIdentity.organization_id)
                .where(SsoIdentity.user_id == user.id)
                .order_by(SsoIdentity.linked_at)
            )
        ),
    )
    yield (
        "notifications",
        (
            {
                "created_at": n.created_at,
                "kind": n.kind.value,
                "read_at": n.read_at,
            }
            for n in db.scalars(
                select(Notification)
                .where(Notification.user_id == user.id)
                .order_by(Notification.created_at)
            )
        ),
    )
    yield (
        "notification_preferences",
        (
            {"kind": p.kind.value, "in_app": p.in_app, "email": p.email}
            for p in db.scalars(
                select(NotificationPreference).where(NotificationPreference.user_id == user.id)
            )
        ),
    )
    yield (
        "removal_requests",
        (
            {"requested_at": r.requested_at, "status": r.status, "ended_at": r.ended_at}
            for r in db.scalars(
                select(PersonRemoval)
                .where(PersonRemoval.user_id == user.id)
                .order_by(PersonRemoval.requested_at)
            )
        ),
    )
    yield (
        "actions",
        (
            {
                "occurred_at": when,
                "action": action,
                "outcome": outcome,
                "organization": name,
                "ip_address": ip,
                "browser": agent,
            }
            for when, action, outcome, name, ip, agent in db.execute(
                select(
                    AuditEvent.occurred_at,
                    AuditEvent.action,
                    AuditEvent.outcome,
                    Organization.name,
                    AuditEvent.ip_address,
                    AuditEvent.user_agent,
                )
                .outerjoin(Organization, Organization.id == AuditEvent.organization_id)
                .where(AuditEvent.actor_user_id == user.id)
                .order_by(AuditEvent.id)
                .execution_options(yield_per=1000)
            )
        ),
    )


def _write(z: zipfile.ZipFile, key: str, rows: Iterable[Row]) -> None:
    """The rows go through once: JSON straight into the archive, the table beside it."""
    with SpooledTemporaryFile(max_size=IN_MEMORY, mode="w+b") as table:
        sheet = io.TextIOWrapper(table, encoding="utf-8-sig", newline="", write_through=True)
        writer = csv.writer(sheet)
        with z.open(f"data/{key}.json", "w") as out:
            out.write(b"[")
            for i, row in enumerate(rows):
                plain = {k: v.isoformat() if hasattr(v, "isoformat") else v for k, v in row.items()}
                if i == 0:
                    writer.writerow(plain)
                out.write(b"," if i else b"")
                out.write(b"\n" + json.dumps(plain, ensure_ascii=False).encode())
                writer.writerow(csv_cell(v) for v in plain.values())
            out.write(b"\n]\n")
        sheet.flush()
        table.seek(0)
        with z.open(f"tables/{key}.csv", "w") as copy:
            while chunk := table.read(65536):
                copy.write(chunk)
        sheet.detach()


def build(db: Session, user: User) -> IO[bytes]:
    out = SpooledTemporaryFile(max_size=IN_MEMORY, mode="w+b")  # noqa: SIM115
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "README.txt",
            README[user.locale if user.locale in README else "en"].format(
                when=utcnow().strftime("%Y-%m-%d %H:%M")
            ),
        )
        for key, rows in _sections(db, user):
            _write(z, key, rows)
        listed = [
            {
                "category": p.category,
                "area": p.area,
                "places": p.count,
                "when_removed": p.outcome.value,
            }
            for p in places.of(db, user)
        ]
        z.writestr("places.json", json.dumps(listed, indent=1) + "\n")
    out.seek(0)
    return out
