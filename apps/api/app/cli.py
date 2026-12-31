"""Operational CLI.

    python -m app.cli create-platform-admin --email admin@example.com --name "Admin"
    python -m app.cli seed-dev        # development/test environments only
    python -m app.cli technical-keys-init --out-dir /secure/dir   # Sprint 04 key material
    python -m app.cli technical-keys-check     # validate keys, print public fingerprints
    python -m app.cli db-roles-bootstrap --database cyberaudit   # Sprint 06.1, admin once
    python -m app.cli db-grants                # after every migration (as the migrator)
    python -m app.cli db-check-privileges      # the connected role's excess privileges
    python -m app.cli exports-erase            # Sprint 18, before a downgrade to 0022
    python -m app.cli launch-check             # before the first users (docs/LAUNCH.md)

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
from app.services import platform_admins
from app.services.audit import record_event
from app.services.users import get_user_by_email, normalize_email


def _read_password() -> str:
    password = os.environ.get("CA_BOOTSTRAP_PASSWORD") or getpass.getpass("Password: ")
    problems = password_policy_violations(password)
    if problems:
        sys.exit(f"Password rejected: {', '.join(problems)}")
    return password


def create_platform_admin(email: str, name: str) -> None:
    # Same validation as the login form (EmailStr): an address the API refuses would
    # create an administrator who can never sign in.
    from pydantic import EmailStr, TypeAdapter, ValidationError

    try:
        TypeAdapter(EmailStr).validate_python(email)
    except ValidationError:
        sys.exit(f"Invalid email address: {email!r}")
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
        platform_admins.from_command_line(db, user)  # the others are told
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


def _read_secret_file(env: str) -> str | None:
    path = os.environ.get(env)
    if not path:
        return None
    with open(path, encoding="utf-8") as fh:
        value = fh.readline().strip()
    if len(value) < 24:
        sys.exit(f"{env}: the password must be at least 24 characters")
    return value


def db_roles_bootstrap(database: str) -> None:
    """Create / align the owner, migrator, runtime and worker roles (R27).

    Runs once per database with an administrator connection read from CA_DB_ADMIN_URL
    (never a command-line argument). Login passwords come from the files named by
    CA_DB_MIGRATOR_PASSWORD_FILE, CA_DB_RUNTIME_PASSWORD_FILE and
    CA_DB_WORKER_PASSWORD_FILE; a missing variable leaves that password unchanged.
    """
    from sqlalchemy import create_engine

    from app.db.roles import bootstrap_roles, roles_from_settings

    admin_url = os.environ.get("CA_DB_ADMIN_URL")
    if not admin_url:
        sys.exit("CA_DB_ADMIN_URL is required")
    roles = roles_from_settings(get_settings())
    if roles is None:
        sys.exit("CA_DB_OWNER_ROLE is required")
    passwords = {
        roles.migrator: _read_secret_file("CA_DB_MIGRATOR_PASSWORD_FILE"),
        roles.runtime: _read_secret_file("CA_DB_RUNTIME_PASSWORD_FILE"),
        roles.worker: _read_secret_file("CA_DB_WORKER_PASSWORD_FILE"),
    }
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            backup_role = get_settings().db_backup_role or None
            for line in bootstrap_roles(conn, database, roles, passwords, backup_role):
                print(line)
    finally:
        engine.dispose()


def db_grants() -> None:
    """Reset the runtime and worker privileges to the table classes (as the owner)."""
    from app.db.roles import apply_grants, roles_from_settings
    from app.db.session import get_engine

    roles = roles_from_settings(get_settings())
    if roles is None:
        sys.exit("CA_DB_OWNER_ROLE is required")
    with get_engine().begin() as conn:
        for line in apply_grants(conn, roles):
            print(line)


def db_check_privileges() -> None:
    from app.db.roles import privilege_problems
    from app.db.session import get_engine

    with get_engine().connect() as conn:
        problems = privilege_problems(conn)
    for p in problems:
        print(f"PROBLEM {p}")
    if problems:
        sys.exit(1)
    print("OK: the connected role has runtime privileges only")


def crypto_keys(*, replace: bool) -> None:
    """Sprint 15: move the encrypted values to the current CA_ENCRYPTION_KEY, or only count
    those that still need an earlier key. Prints counts, never a value or a key. Run as the
    migrator; exit 1 while an earlier key is still needed or a value cannot be read."""
    from app.db.session import get_engine
    from app.services import encryption

    engine = get_engine()
    if replace:
        for name, t in encryption.reencrypt(engine).items():
            print(f"{name}: {t.replaced} replaced, {t.current} already current")
        print("--- after the run")
    result = encryption.status(engine)
    for name, t in result.items():
        print(
            f"{name}: {t.current} current, {t.earlier} need an earlier key, "
            f"{t.unreadable} unreadable"
        )
    if not encryption.finished(result):
        print("PROBLEM: do not remove the earlier keys yet")
        sys.exit(1)
    print("OK: every value uses the current key")


def storage_keys(
    *, replace: bool, leave_damaged: bool = False, list_problems: bool = False
) -> None:
    """Sprint 23: move the stored files to the current storage key, or only say which key each
    needs. Prints counts and names of keys, never a key or a file name. Run as the migrator;
    exit 1 while an earlier key is needed or a file has a problem, 2 when the storage does not
    answer."""
    from botocore.exceptions import BotoCoreError, ClientError

    from app.db.session import get_engine
    from app.services.storage import StorageError, get_document_store
    from app.services.stored_files import reencrypt as files

    engine = get_engine()
    try:
        store = get_document_store()
        active = store.keyring.active_id
        if replace:
            done = files.reencrypt(
                engine,
                store,
                leave_damaged=leave_damaged,
                progress=lambda n: print(f"... {n} files") if n % 500 == 0 else None,
            )
            print(f"{done.moved} files encrypted again with the key {active}")
            if done.gone:
                print(f"{done.gone} moved or disposed of meanwhile by the application")
            print("--- after the run")
            report = done
        else:
            report = files.status(engine, store)
    except files.NotStartedError:
        sys.exit(
            "PROBLEM: the application was not started with the current key yet. Restart the "
            "API and the workers with it first, or they cannot open the files moved to it."
        )
    except (ClientError, BotoCoreError, StorageError, OSError) as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code") or str(exc)[:200]
        print(f"PROBLEM: the storage did not answer ({type(exc).__name__}: {code})")
        print("Nothing was lost; run the command again.")
        sys.exit(2)
    except KeyboardInterrupt:
        print("Stopped. Nothing was lost; run the command again to go on.")
        sys.exit(130)
    print(f"{report.files} stored files")
    for name, n in sorted(report.by_key.items(), key=lambda i: (i[0] != active, i[0])):
        label = "without the name of a key" if name == files.UNREADABLE else f"key {name}"
        print(f"  {label}{' (current)' if name == active else ''}: {n}")
    for kind, found in sorted(report.problems.items()):
        print(f"  {kind}: {len(found)}")
        if list_problems:
            for f in found:
                print(f"    {f.source} {f.storage_key}")
    if report.last_check:
        print(f"  problems at the last regular check of whole files: {len(report.last_check)}")
        if list_problems:
            for when, result, source, place in report.last_check:
                print(f"    {when:%Y-%m-%d} {result} {source} {place}")
    old = report.older
    if old.by_key:
        until = f", the last locked until {old.locked_until:%Y-%m-%d}" if old.locked_until else ""
        held = f", {old.held} under a legal hold of the storage" if old.held else ""
        print(f"  versions of before still in the bucket: {old.by_key.total()}{until}{held}")
        for name, n in sorted(old.by_key.items()):
            print(f"    key {name}: {n}")
    left = report.earlier(active)
    if leave_damaged:
        left -= report.damaged_under
    if left or report.problems.get("refused"):
        print("PROBLEM: do not remove the earlier keys yet")
        sys.exit(1)
    print(f"OK: no stored file needs a key other than {active}")
    if report.problems:
        print("PROBLEM: some files are missing or damaged (see --problems)")
        sys.exit(1)


def _platform_roles() -> list[str]:
    from app.db.roles import roles_from_settings

    roles = roles_from_settings(get_settings())
    return list(roles.all()) if roles else []


def db_integrity_baseline() -> None:
    """Record the live triggers / functions / grants / role attributes as the baseline
    (R27). Run as the migrator right after ``alembic upgrade`` and ``db-grants``."""
    from sqlalchemy import text

    from app.db.integrity import record_baseline
    from app.db.roles import ident, roles_from_settings
    from app.db.session import get_engine

    roles = roles_from_settings(get_settings())
    with get_engine().begin() as conn:
        if roles is not None:
            # The migrator holds SET-only membership of the owner (like db-grants).
            conn.execute(text(f"SET ROLE {ident(roles.owner)}"))
        revision = conn.scalar(text("SELECT version_num FROM alembic_version"))
        value = record_baseline(conn, _platform_roles(), revision)
    print(f"OK baseline {value} (revision {revision})")


def db_integrity_check() -> None:
    """Compare the live database with the latest baseline; exit 1 on any drift."""
    from app.db.integrity import check
    from app.db.session import get_engine

    with get_engine().connect() as conn:
        result = check(conn, _platform_roles())
    for line in result.drift:
        print(f"DRIFT {line}")
    if not result.ok:
        sys.exit(1)
    print(f"OK {result.live_digest} matches baseline {result.baseline_id}")


def trusted_lists_sync(territories: str | None, lotl_file: str | None, tl_files: list[str]) -> None:
    """Download (or import offline) and verify the EU LOTL and the national lists.

    Offline import: ``--lotl-file eu-lotl.xml --tl-file RO=ro-tl.xml``; the files are
    verified exactly like a download (signature by a pinned / announced certificate,
    sequence, validity)."""
    import json

    from app.services.trust.sync import sync

    list_raw: dict[str, bytes] = {}
    for item in tl_files:
        code, _, path = item.partition("=")
        if not path:
            sys.exit("--tl-file takes TERRITORY=path")
        with open(path, "rb") as fh:
            list_raw[code.strip().upper()] = fh.read()
    lotl_raw = None
    if lotl_file:
        with open(lotl_file, "rb") as fh:
            lotl_raw = fh.read()
    wanted = [t.strip().upper() for t in territories.split(",")] if territories else None
    db = get_sessionmaker()()
    try:
        report = sync(db, territories=wanted, lotl_raw=lotl_raw, list_raw=list_raw or None)
        db.commit()
    finally:
        db.close()
    print(json.dumps(report.as_dict(), indent=2, default=str))
    if not report.ok:
        sys.exit(1)


def trusted_lists_services(territory: str, service_type: str | None) -> None:
    """Print the services of the current accepted list of ``territory`` with their
    current status (no network)."""
    from sqlalchemy import select

    from app.models.trust import TrustedListService
    from app.services.trust.qualified import current_snapshots

    db = get_sessionmaker()()
    try:
        snap = next((s for s in current_snapshots(db) if s.territory == territory.upper()), None)
        if snap is None:
            sys.exit(f"no accepted, current trusted list for {territory}")
        print(
            f"# {snap.territory} sequence {snap.sequence_number}, issued {snap.issued_at}, "
            f"next update {snap.next_update}, sha256 {snap.sha256}"
        )
        q = select(TrustedListService).where(TrustedListService.snapshot_id == snap.id)
        for row in db.scalars(q.order_by(TrustedListService.tsp_name)):
            if service_type and not row.service_type.endswith(service_type):
                continue
            print(
                f"{row.status.rsplit('/', 1)[-1]:<28} {row.service_type.rsplit('/', 1)[-1]:<28} "
                f"{row.tsp_name} | {row.service_name}"
            )
    finally:
        db.close()


def audit_export(after_id: int, prev_hash: str, out: str | None) -> None:
    """Hash-chained JSONL export of the audit trail (R10); the last line's hash is
    printed on stderr to continue the chain next time."""
    from app.services.audit_export import StillWritingError, export

    db = get_sessionmaker()()
    last = prev_hash
    fh = open(out, "a", encoding="utf-8") if out else sys.stdout  # noqa: SIM115
    try:
        for line in export(db, after_id=after_id, prev_hash=prev_hash):
            fh.write(line + "\n")
            last = line
    except StillWritingError as exc:
        sys.exit(str(exc))
    finally:
        db.close()
        if out:
            fh.close()
    import json

    if last == prev_hash:
        last_id, last_hash = after_id, prev_hash
    else:
        tail = json.loads(last)
        last_id, last_hash = tail["event"]["id"], tail["hash"]
    print(f"last_id={last_id} last_hash={last_hash}", file=sys.stderr)


def audit_verify(path: str, prev_hash: str) -> None:
    from app.services.audit_export import verify

    with open(path, encoding="utf-8") as fh:
        ok, count, last = verify(fh, prev_hash=prev_hash)
    print(f"{'OK' if ok else 'BROKEN'} lines={count} last_hash={last}")
    if not ok:
        sys.exit(1)


def backup_verify(expected_revision: str | None) -> None:
    """After a restore: every stored object referenced by the database is read back
    and its SHA-256 compared with the recorded value (R8). Exit 1 on any failure."""
    import json

    from app.services.backup_verify import verify
    from app.services.storage import get_document_store

    db = get_sessionmaker()()
    try:
        report = verify(db, get_document_store(), expected_revision=expected_revision)
    finally:
        db.close()
    print(json.dumps(report.as_dict(), indent=2))
    if not report.ok:
        sys.exit(1)


def compliance_seed() -> None:
    """Load the committed official compliance catalogue bundle (idempotent, append-only)."""
    from sqlalchemy import text

    from app.db.roles import ident, roles_from_settings
    from app.services.compliance.catalogs import seed_official

    roles = roles_from_settings(get_settings())
    db = get_sessionmaker()()
    try:
        # Run by the migrator after the migrations: like them, it writes as the owner.
        if roles is not None and db.scalar(text("SELECT current_user")) == roles.migrator:
            db.execute(text(f"SET ROLE {ident(roles.owner)}"))
        result = seed_official(db)
        db.commit()
    finally:
        db.close()
    print(f"compliance catalogues: {result['added']} added, {result['unchanged']} unchanged")


def _mail_dns_records(args: argparse.Namespace) -> list:  # type: ignore[type-arg]
    from pathlib import Path

    from app.services import mail_dns

    return mail_dns.records(
        domain=args.domain,
        selector=args.selector,
        dkim_private_pem=Path(args.dkim_key).read_bytes(),
        spf_include=args.spf_include,
        spf_ip=args.spf_ip,
        dmarc_rua=args.dmarc_rua,
        dmarc_policy=args.dmarc_policy,
        return_path_domain=args.return_path_domain,
    )


def mail_dns(args: argparse.Namespace, *, check: bool) -> None:
    """R32: print the SPF/DKIM/DMARC records, or compare them with what DNS publishes."""
    from app.services import mail_dns as md

    expected = _mail_dns_records(args)
    if not check:
        for rec in expected:
            print(rec.zone_line())
        return
    bad = 0
    for rec, state, found in md.check(expected):
        print(f"{state:9} {rec.name} {rec.value[:60]}{'...' if len(rec.value) > 60 else ''}")
        if state != "ok":
            bad += 1
            for v in found:
                print(f"          published: {v[:120]}")
    if bad:
        sys.exit(1)


def exports_erase() -> None:
    """Sprint 18: end every data export and erase its archives, before a downgrade to a
    version without exports (migration 0023 refuses while any is left)."""
    from app.services.export.jobs import erase_all

    with get_sessionmaker()() as db:
        left = erase_all(db)
    if left:
        sys.exit(f"{left} archives could not be erased; run the command again.")
    print("No data export is left in the file store.")


def launch_check(mail_to: str | None, locale: str) -> None:
    """Ask every service the platform needs, before the first users (docs/LAUNCH.md)."""
    from app.core.i18n import normalize_locale, set_locale, t
    from app.services import launch_check as checks

    settings = get_settings()
    set_locale(normalize_locale(locale) or "ro")
    count = {"PASS": 0, "FAIL": 0, "TODO": 0}

    def show(line: checks.Line) -> None:
        count[line.state] += 1
        detail = f" ({line.detail})" if line.detail else ""
        print(f"{line.state}  {t('launch.' + line.key)}{detail}", flush=True)

    with get_sessionmaker()() as db:
        for line in checks.run(db, settings):
            show(line)
    if mail_to:
        show(checks.send_test(mail_to, settings))
    result = "launch.result_bad" if count["FAIL"] else "launch.result_ok"
    print("\n" + t(result, fail=count["FAIL"], todo=count["TODO"]))
    if count["FAIL"]:
        sys.exit(1)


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
    boot = sub.add_parser("db-roles-bootstrap")
    boot.add_argument("--database", required=True)
    sub.add_parser("db-grants")
    sub.add_parser("db-check-privileges")
    sub.add_parser("compliance-seed")
    aexp = sub.add_parser("audit-export")
    aexp.add_argument("--after-id", type=int, default=0)
    aexp.add_argument("--prev-hash", default="0" * 64)
    aexp.add_argument("--out")
    aver = sub.add_parser("audit-verify")
    aver.add_argument("path")
    aver.add_argument("--prev-hash", default="0" * 64)
    bver = sub.add_parser("backup-verify")
    bver.add_argument("--expected-revision")
    sub.add_parser("crypto-status")
    sub.add_parser("crypto-reencrypt")
    status = sub.add_parser("storage-status")
    again = sub.add_parser("storage-reencrypt")
    again.add_argument(
        "--leave-damaged",
        action="store_true",
        help="count a key that only damaged files still have as not needed",
    )
    for p in (status, again):
        p.add_argument("--problems", action="store_true", help="list the place of each")
    sub.add_parser("exports-erase")
    launch = sub.add_parser("launch-check")
    launch.add_argument("--mail-to", help="also send one test message to this address")
    launch.add_argument("--lang", choices=["ro", "en"], default="ro")
    sub.add_parser("db-integrity-baseline")
    sub.add_parser("db-integrity-check")
    tls = sub.add_parser("trusted-lists-sync")
    tls.add_argument("--territories")
    tls.add_argument("--lotl-file")
    tls.add_argument("--tl-file", action="append", default=[])
    tlsv = sub.add_parser("trusted-lists-services")
    tlsv.add_argument("--territory", default="RO")
    tlsv.add_argument("--type", dest="service_type")
    for name in ("mail-dns-records", "mail-dns-check"):
        md = sub.add_parser(name)
        md.add_argument("--domain", required=True, help="sending domain (From:)")
        md.add_argument("--selector", required=True)
        md.add_argument("--dkim-key", required=True, help="PEM file of the DKIM private key")
        md.add_argument("--spf-include", action="append", default=[])
        md.add_argument("--spf-ip", action="append", default=[])
        md.add_argument("--dmarc-rua", required=True)
        md.add_argument("--dmarc-policy", default="quarantine")
        md.add_argument("--return-path-domain")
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
    elif args.command == "db-roles-bootstrap":
        db_roles_bootstrap(args.database)
    elif args.command == "db-grants":
        db_grants()
    elif args.command == "db-check-privileges":
        db_check_privileges()
    elif args.command == "audit-export":
        audit_export(args.after_id, args.prev_hash, args.out)
    elif args.command == "audit-verify":
        audit_verify(args.path, args.prev_hash)
    elif args.command == "backup-verify":
        backup_verify(args.expected_revision)
    elif args.command in ("crypto-status", "crypto-reencrypt"):
        crypto_keys(replace=args.command == "crypto-reencrypt")
    elif args.command == "storage-status":
        storage_keys(replace=False, list_problems=args.problems)
    elif args.command == "storage-reencrypt":
        storage_keys(replace=True, leave_damaged=args.leave_damaged, list_problems=args.problems)
    elif args.command == "exports-erase":
        exports_erase()
    elif args.command == "db-integrity-baseline":
        db_integrity_baseline()
    elif args.command == "db-integrity-check":
        db_integrity_check()
    elif args.command == "trusted-lists-sync":
        trusted_lists_sync(args.territories, args.lotl_file, args.tl_file)
    elif args.command == "trusted-lists-services":
        trusted_lists_services(args.territory, args.service_type)
    elif args.command == "launch-check":
        launch_check(args.mail_to, args.lang)
    elif args.command == "compliance-seed":
        compliance_seed()
    elif args.command in ("mail-dns-records", "mail-dns-check"):
        mail_dns(args, check=args.command == "mail-dns-check")


if __name__ == "__main__":
    main()
