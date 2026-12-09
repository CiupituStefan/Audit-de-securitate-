"""Operational CLI.

    python -m app.cli create-platform-admin --email admin@example.com --name "Admin"
    python -m app.cli seed-dev        # development/test environments only

Passwords are read interactively or from the CA_BOOTSTRAP_PASSWORD environment
variable; they are never accepted as command-line arguments (shell history leak).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.core.security import hash_password, password_policy_violations
from app.db.session import get_sessionmaker
from app.models import Membership, Organization, ProviderClientLink, User
from app.services.audit import record_event
from app.services.users import get_user_by_email, normalize_email


def _read_password() -> str:
    password = os.environ.get("CA_BOOTSTRAP_PASSWORD") or getpass.getpass("Password: ")
    problems = password_policy_violations(password)
    if problems:
        sys.exit(f"Password rejected: {', '.join(problems)}")
    return password


def create_platform_admin(email: str, name: str) -> None:
    db = get_sessionmaker()()
    try:
        if get_user_by_email(db, email):
            sys.exit("A user with this email already exists.")
        user = User(
            email=normalize_email(email),
            full_name=name,
            is_platform_admin=True,
            password_hash=hash_password(_read_password()),
        )
        db.add(user)
        db.flush()
        record_event(
            db,
            action="user.platform_admin_created",
            outcome="success",
            target_type="user",
            target_id=user.id,
            details={"via": "cli"},
        )
        db.commit()
        print(
            f"Platform administrator created: {user.email} (MFA enrollment required at first login)"
        )
    finally:
        db.close()


DEV_USERS = [
    # email, name, org slug, role
    (
        "lead.auditor@provider.example.com",
        "Andrei Popescu",
        "cyberaudit-provider",
        Role.LEAD_AUDITOR,
    ),
    ("client.admin@acme.example.com", "Maria Ionescu", "acme-industries", Role.CLIENT_ADMIN),
    ("client.user@acme.example.com", "Ion Georgescu", "acme-industries", Role.CLIENT_USER),
]


def seed_dev() -> None:
    """Create demo organisations and users. Refuses to run outside development/test."""
    settings = get_settings()
    if not settings.is_dev_like:
        sys.exit("seed-dev is only allowed in development/test environments.")
    password = _read_password()
    db = get_sessionmaker()()
    try:
        orgs = {
            "cyberaudit-provider": ("CyberAudit Provider (Demo)", OrganizationKind.PROVIDER),
            "acme-industries": ("ACME Industries SRL (Demo)", OrganizationKind.CLIENT),
        }
        by_slug: dict[str, Organization] = {}
        for slug, (name, kind) in orgs.items():
            org = db.query(Organization).filter_by(slug=slug).one_or_none()
            if org is None:
                org = Organization(name=name, slug=slug, kind=kind, country_code="RO")
                db.add(org)
                db.flush()
            by_slug[slug] = org
        for email, name, slug, role in DEV_USERS:
            if get_user_by_email(db, email):
                continue
            user = User(email=email, full_name=name, password_hash=hash_password(password))
            db.add(user)
            db.flush()
            db.add(Membership(user_id=user.id, organization_id=by_slug[slug].id, role=role))
        # The demo provider is engaged by the demo client (no audits are seeded: audits,
        # scopes and authorizations must be created through the application).
        provider, client = by_slug["cyberaudit-provider"], by_slug["acme-industries"]
        linked = db.query(ProviderClientLink).filter_by(
            provider_organization_id=provider.id, client_organization_id=client.id
        )
        if linked.one_or_none() is None:
            db.add(
                ProviderClientLink(
                    provider_organization_id=provider.id, client_organization_id=client.id
                )
            )
        db.commit()
        print("Development data seeded:")
        for email, _, slug, role in DEV_USERS:
            print(f"  {email:36} {role.value:14} {slug}")
    finally:
        db.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-platform-admin")
    admin.add_argument("--email", required=True)
    admin.add_argument("--name", default="Platform Administrator")
    sub.add_parser("seed-dev")
    args = parser.parse_args(argv)
    if args.command == "create-platform-admin":
        create_platform_admin(args.email, args.name)
    elif args.command == "seed-dev":
        seed_dev()


if __name__ == "__main__":
    main()
