"""Operational CLI.

    python -m app.cli create-platform-admin --email admin@example.com --name "Admin"
    python -m app.cli seed-dev        # development/test environments only
    python -m app.cli technical-keys-init --out-dir /secure/dir   # Sprint 04 key material
    python -m app.cli technical-keys-check     # validate keys, print public fingerprints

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


def technical_keys_init(out_dir: str) -> None:
    """Generate the technical-engine key material into files readable by the owner only.

    Nothing is printed: the operator moves the files into the secret manager.
    * ``task_signing_key``: Ed25519 seed (base64) -> CA_TASK_SIGNING_KEY
    * ``agent_ca_key.pem`` / ``agent_ca_cert.pem`` -> CA_AGENT_CA_KEY / CA_AGENT_CA_CERTIFICATE
      (the certificate is also the ``ssl_client_certificate`` of the agent gateway)
    * ``agent_gateway_secret`` -> CA_AGENT_GATEWAY_SECRET (also set in the gateway)
    """
    import base64
    import secrets
    from pathlib import Path

    from app.services.technical.pki import generate_ca

    target = Path(out_dir)
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = target.lstat()
    # Sprint 04.2: an existing directory must already be private and ours.
    if target.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        print(
            f"Refusing to write keys into {target}: it must be a directory owned by you "
            "with mode 0700 (not a symlink)",
            file=sys.stderr,
        )
        sys.exit(2)
    ca_key, ca_cert = generate_ca()
    files = {
        "task_signing_key": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "agent_ca_key.pem": ca_key,
        "agent_ca_cert.pem": ca_cert,
        "agent_gateway_secret": secrets.token_urlsafe(48),
    }
    for name, content in files.items():
        path = target / name
        if path.exists():
            print(f"Refusing to overwrite {path}", file=sys.stderr)
            sys.exit(2)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
    print(f"Key material written to {target} (mode 0600). Store it in the secret manager.")


def technical_keys_check() -> None:
    """Validate the configured key material and print *public* fingerprints only.

    Compare the output between environments: staging and production must differ.
    """
    import json

    from app.core.keys import public_fingerprints

    settings = get_settings()  # production/staging validation runs here
    print(json.dumps(public_fingerprints(settings), indent=2, sort_keys=True))


def vuln_import(source: str, path: str) -> None:
    """Import a saved feed file in the official format (NVD CVE API 2.0 page, or the full
    CISA KEV catalogue). For installations without outbound access; provenance (file name,
    SHA-256) is recorded on the sync run. Prints counters only."""
    from app.services.vuln import epss_import, feeds

    db = get_sessionmaker()()
    try:
        try:
            if source == "epss":
                try:
                    with open(path, "rb") as fh:
                        raw = fh.read(epss_import.MAX_FILE_BYTES + 1)
                except OSError:
                    raise feeds.FileImportError("unreadable") from None
                run = epss_import.import_epss(db, raw, os.path.basename(path))
            elif source == "nvd":
                run = feeds.import_nvd_file(db, path)
            else:
                run = feeds.import_kev_file(db, path)
        except feeds.FileImportError as exc:
            print(f"Import refused: {exc.code}", file=sys.stderr)
            sys.exit(2)
        except feeds.SyncAlreadyRunningError:
            print("Import refused: a sync of this source is running", file=sys.stderr)
            sys.exit(2)
        print(
            f"{source}: status={run.status.value} fetched={run.fetched} created={run.created} "
            f"updated={run.updated} unchanged={run.unchanged} invalid={run.invalid_records}"
            + (f" error={run.error_code}" if run.error_code else "")
        )
        if run.status.value == "failed":
            sys.exit(1)
    finally:
        db.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-platform-admin")
    admin.add_argument("--email", required=True)
    admin.add_argument("--name", default="Platform Administrator")
    sub.add_parser("seed-dev")
    keys = sub.add_parser("technical-keys-init")
    keys.add_argument("--out-dir", required=True)
    sub.add_parser("technical-keys-check")
    vimp = sub.add_parser("vuln-import")
    vimp.add_argument("--source", choices=["nvd", "kev", "epss"], required=True)
    vimp.add_argument("--file", required=True)
    args = parser.parse_args(argv)
    if args.command == "create-platform-admin":
        create_platform_admin(args.email, args.name)
    elif args.command == "seed-dev":
        seed_dev()
    elif args.command == "technical-keys-init":
        technical_keys_init(args.out_dir)
    elif args.command == "technical-keys-check":
        technical_keys_check()
    elif args.command == "vuln-import":
        vuln_import(args.source, args.file)


if __name__ == "__main__":
    main()
