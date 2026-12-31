"""Sprint 18 — a client's copy of its own data: what is in it, what never is, who may ask.

The engagement is made through the API (tests/test_reports.py) and widened with the
synthetic data set of tests/test_dashboards_volume.py.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, timedelta
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from sqlalchemy import LargeBinary, String, Text, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.accounts import WRONG_ANSWERS
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.base import Base, utcnow
from app.models import (
    AuditEvent,
    DataExport,
    DataExportEvent,
    DataExportPart,
    LibraryDocumentVersion,
    Membership,
    Notification,
    OperationFile,
    User,
)
from app.services.export import jobs
from app.services.export.collect import PREFIXES_LEFT_OUT, ROUTES_LEFT_OUT, SECTIONS
from app.services.export.files import safe_name
from app.services.export.reader import snapshot
from app.services.storage import LocalStorage, get_document_store
from tests.conftest import API, PASSWORD, LoggedIn, owner_role, totp_now
from tests.fake_clamd import EICAR
from tests.test_audits import PDF, Engagement, create_audit, eng, link, privileged  # noqa: F401
from tests.test_dashboards_volume import fill, methodology  # noqa: F401
from tests.test_documents_av import INFECTED_PDF
from tests.test_library import ready as library_document
from tests.test_library import share
from tests.test_operations import _conv, new_request
from tests.test_operations import upload as upload_answer
from tests.test_reports import Rep, _published, cloud, rep, sandbox  # noqa: F401
from tests.test_route_guards import routes

HOSTILE_NAME = '=HYPERLINK("http://evil.example","x")<script>alert(1)</script>.pdf'
HOSTILE_TEXT = "</td><img src=x onerror=alert(1)>@SUM(1)"


# --- helpers --------------------------------------------------------------------------


def path(s: Any, rest: str = "") -> str:
    org = getattr(s, "id", s)
    return f"/organizations/{org}/data-export{rest}"


def code_for(db: Session, user: User) -> str:
    """A code that was not used yet: the sign-in of the test may have spent it."""
    db.execute(update(User).where(User.id == user.id).values(mfa_last_used_step=None))
    db.flush()
    db.refresh(user)
    assert user.mfa_secret_encrypted
    return totp_now(crypto.decrypt(user.mfa_secret_encrypted))


def ask(db: Session, s: LoggedIn, org: Any, lang: str = "ro", **over: Any) -> Any:
    body = {"password": PASSWORD, "code": code_for(db, s.user), "lang": lang, **over}
    return s.post(path(org), json=body)


def remove(s: LoggedIn, where: str) -> Any:
    return s.client.delete(f"{API}{where}", headers=s.headers())


def error(r: Any) -> str:
    return str(r.json()["error"]["code"])


@dataclass
class Archive:
    """An export as its reader has it: every part unpacked into one folder."""

    entries: dict[str, bytes] = field(default_factory=dict)
    parts: list[set[str]] = field(default_factory=list)

    @classmethod
    def of(cls, parts: list[bytes]) -> Archive:
        out = cls()
        for data in parts:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                assert z.testzip() is None
                names = z.namelist()
                assert len(names) == len(set(names)) and not set(names) & set(out.entries)
                out.parts.append(set(names))
                out.entries |= {n: z.read(n) for n in names}
        return out

    def section(self, key: str) -> list[dict[str, Any]]:
        data = json.loads(self.entries[f"data/{key}.json"])
        assert (data["format"], data["format_version"], data["section"]) == (
            "cyberaudit-client-export",
            1,
            key,
        )
        return list(data["records"])

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(json.loads(self.entries["manifest.json"]))

    @property
    def files(self) -> dict[str, dict[str, Any]]:
        return {f["name"]: f for f in self.manifest["files"]}


def fetch(s: LoggedIn, org: Any, export: dict[str, Any]) -> Archive:
    parts = []
    for p in export["parts"]:
        r = s.get(path(org, f"/{export['id']}/parts/{p['number']}"))
        assert r.status_code == 200, r.text
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["content-disposition"].startswith('attachment; filename="')
        assert hashlib.sha256(r.content).hexdigest() == p["sha256"]
        assert len(r.content) == p["size_bytes"]
        parts.append(r.content)
    return Archive.of(parts)


def export_of(db: Session, s: LoggedIn, org: Any, lang: str = "ro") -> Archive:
    r = ask(db, s, org, lang)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "READY", r.json()
    return fetch(s, org, r.json())


@pytest.fixture
def rich(  # type: ignore[no-untyped-def]
    rep: Rep,  # noqa: F811
    sandbox: None,  # noqa: F811
    methodology: uuid.UUID,  # noqa: F811
    db: Session,
) -> Rep:
    """A client with something in most of its pages, hostile names and texts included."""
    e, aid = rep.e, rep.audit_id
    fill(db, e, rep.reviewer, methodology, range(1), 4)
    req = new_request(e, aid, title=f"=1+1 {HOSTILE_TEXT}")
    hostile = [
        upload_answer(e.client_admin, aid, req["id"], data=PDF + bytes([n])).json()["id"]
        for n in range(2)
    ]
    r = upload_answer(e.client_admin, aid, req["id"], name="bad.pdf", data=INFECTED_PDF)
    assert r.status_code == 201 and r.json()["scan_status"] == "infected"
    c = e.lead.post(f"/audits/{aid}/conversations", json=_conv("audit", aid))
    assert c.status_code == 201, c.text
    r = e.client_user.post(
        f"/audits/{aid}/conversations/{c.json()['id']}/messages", json={"body": HOSTILE_TEXT}
    )
    assert r.status_code == 201, r.text
    d = library_document(e.client_admin, e.client.id, title="Access control policy")
    assert share(e.client_admin, d, aid).status_code == 201
    _published(rep, None)
    # The upload cleans names; the export does not count on it.
    with owner_role(db):
        db.execute(text("ALTER TABLE operation_files DISABLE TRIGGER USER"))
        for i, name in zip(hostile, (HOSTILE_NAME, "../../etc/passwd.pdf"), strict=True):
            db.execute(update(OperationFile).where(OperationFile.id == i).values(filename=name))
        db.execute(text("ALTER TABLE operation_files ENABLE TRIGGER USER"))
    db.commit()
    db.expire_all()
    return rep


def strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)
    elif isinstance(value, str) and value:
        yield value


# --- the same as the pages ------------------------------------------------------------


class Browser:
    """The client administrator opens every page the client has, through the served
    application, one screen at a time. Knows nothing of the export's own reading."""

    # Answers that are not data: a form's choices, or a file.
    LISTED_AT = {"/risks": "/risk-register"}  # noqa: RUF012
    LISTED_BY_ORGANISATION = ("/library/documents",)
    FILES = ("/download", "/render", "/signed-copy", "/record", "/export")

    def __init__(self, s: LoggedIn, org: uuid.UUID) -> None:
        self.s, self.org = s, org
        self.seen: dict[str, Any] = {}

    def all(self, where: str) -> Any:
        if where in self.LISTED_BY_ORGANISATION:
            where = f"/organizations/{self.org}{where}"
        r = self.s.get(where, params={"page_size": 100} if where.count("?") == 0 else None)
        if r.status_code == 422:
            r = self.s.get(where)
        if r.status_code in (403, 404):
            return None
        if r.status_code == 405:  # no list at this address
            assert where.endswith(tuple(self.LISTED_AT)), where
            return self.all(
                where.replace(*next(x for x in self.LISTED_AT.items() if x[0] in where))
            )
        assert r.status_code == 200, (where, r.text)
        data = r.json()
        if isinstance(data, dict) and "items" in data and "total" in data:
            n = 1
            while len(data["items"]) < data["total"]:
                n += 1
                more = self.s.get(where, params={"page_size": 100, "page": n}).json()["items"]
                assert more
                data["items"] += more
        return data

    def ids(self, where: str) -> list[str]:
        data = self.seen.get(where)
        if data is None:
            data = self.seen[where] = self.all(where)
        rows = data or []
        if isinstance(data, dict):
            rows = [r for v in data.values() if isinstance(v, list) for r in v]
        return [str(r["id"]) for r in rows if isinstance(r, dict) and "id" in r]

    def expand(self, template: str) -> list[str]:
        """Every address of a page: each ``{x_id}`` is an id of the list one step above."""
        done = [""]
        for step in template.strip("/").split("/"):
            if step == "{org_id}":
                done = [f"{p}/{self.org}" for p in done]
            elif step.startswith("{"):
                done = [f"{p}/{i}" for p in done for i in self.ids(p)]
            else:
                done = [f"{p}/{step}" for p in done]
        return done

    def read_everything(self) -> dict[str, Any]:
        from app.main import create_app

        for r in routes(create_app()):
            page = r.path.removeprefix(API)
            if (
                "GET" not in r.methods
                or page in ROUTES_LEFT_OUT
                or page.startswith(tuple(PREFIXES_LEFT_OUT))
                or page.endswith(self.FILES)
            ):
                continue
            for where in self.expand(page):
                if where not in self.seen:
                    self.seen[where] = self.all(where)
        return self.seen


def test_the_export_is_what_the_pages_show(rich: Rep, db: Session) -> None:
    """Both ways: nothing the client sees is missing, nothing else was added."""
    e = rich.e
    archive = export_of(db, e.client_admin, e.client.id)
    before = db.scalar(select(func.count()).select_from(AuditEvent))
    pages = Browser(e.client_admin, e.client.id).read_everything()
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    assert len([p for p in pages.values() if p]) > 50

    exported = {s.key: archive.section(s.key) for s in SECTIONS}
    filled = {k for k, rows in exported.items() if rows}
    assert len(filled) > 25, sorted(set(exported) - filled)

    # Once more after the snapshot: what this very export added to the audit log.
    for where, answer in pages.items():
        if where.endswith("/audit-events"):
            pages[where] = [a for a in answer if a["action"] not in LATER]
    # What only guides the person's clicks stays out; the way to a file is added.
    in_pages = set(strings([without(p, {"allowed_actions"}) for p in pages.values()]))
    in_export = set(strings(without(exported, {"archive_path"})))
    names = {f["filename"] for v in exported["reports"] for f in v["files"]}
    assert in_pages - in_export == set()
    assert in_export - in_pages == names  # a published report has no file name on its page


LATER = ("data_export.ready", "data_export.downloaded")


def without(value: Any, keys: set[str]) -> Any:
    if isinstance(value, dict):
        return {k: without(v, keys) for k, v in value.items() if k not in keys}
    return [without(v, keys) for v in value] if isinstance(value, list) else value


# --- never in it ----------------------------------------------------------------------


def test_nothing_of_another_client(
    rich: Rep,
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    """The person who asks also administers a second client of the same firm."""
    e, mark = rich.e, f"MARK{uuid.uuid4().hex}"
    other = make_org(OrganizationKind.CLIENT, name=mark)
    link(db, e.provider, other)
    db.add(
        Membership(user_id=e.client_admin.user.id, organization_id=other.id, role=Role.CLIENT_ADMIN)
    )
    boss = privileged(other, Role.CLIENT_ADMIN)
    db.commit()
    two = Engagement(e.provider, other, e.lead, e.auditor, boss, boss)
    aid = create_audit(two, title=mark, description=mark)["id"]
    req = new_request(two, aid, title=mark, description=mark)
    data = PDF + mark.encode()
    assert upload_answer(boss, aid, req["id"], name=f"{mark}.pdf", data=data).status_code == 201
    library_document(boss, other.id, title=mark)

    archive = export_of(db, e.client_admin, e.client.id)
    for name, content in archive.entries.items():
        assert mark not in name
        assert mark.encode() not in content, name
        assert str(other.id).encode() not in content, name
    # And the second client's own export has it: the mark is not simply lost.
    theirs = export_of(db, boss, other.id)
    assert mark.encode() in theirs.entries["data/audits.json"]
    assert any(f["name"] == f"{mark}.pdf" for f in theirs.manifest["files"])
    acme = rich.audit_id.encode()
    assert not any(acme in content for content in theirs.entries.values())


SECRET_COLUMN = re.compile(r"password|secret|token|recovery|private|nonce|code_hash|otp|verifier")


# Public by nature: the client publishes it in its own DNS, and its page shows it.
NOT_SECRET = {("domain_verifications", "token")}


def test_no_secret_is_in_it(rich: Rep, db: Session) -> None:
    archive = export_of(db, rich.e.client_admin, rich.e.client.id)
    everything = b"\n".join(archive.entries.values())
    looked = checked = 0
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            if not SECRET_COLUMN.search(column.name) or not isinstance(
                column.type, String | Text | LargeBinary
            ):
                continue
            looked += 1
            if (table.name, column.name) in NOT_SECRET:
                continue
            for value in db.scalars(select(column).where(column.is_not(None))):
                raw = value if isinstance(value, bytes) else str(value).encode()
                if len(raw) >= 16:
                    checked += 1
                    assert raw not in everything, f"{table.name}.{column.name}"
    assert looked > 10 and checked > 10
    for name in ("password_hash", "mfa_secret", "token_hash", "storage_key", "org/"):
        assert name.encode() not in archive.entries["manifest.json"], name
    assert b"storage_key" not in everything
    assert str(get_settings().storage_local_dir).encode() not in everything


def test_provider_only_data_is_absent(rich: Rep, db: Session) -> None:
    """What the client's pages leave out, the export leaves out: the firm's undecided
    findings, its internal conversations, its tasks that are not shared."""
    e, aid = rich.e, rich.audit_id
    c = e.lead.post(f"/audits/{aid}/conversations", json=_conv("audit", aid, internal=True))
    assert c.status_code == 201, c.text
    secret = f"internal {uuid.uuid4().hex}"
    r = e.lead.post(f"/audits/{aid}/conversations/{c.json()['id']}/messages", json={"body": secret})
    assert r.status_code == 201
    r = e.lead.post(f"/audits/{aid}/tasks", json={"title": secret, "client_visible": False})
    assert r.status_code == 201, r.text
    archive = export_of(db, e.client_admin, e.client.id)
    assert not any(secret.encode() in v for v in archive.entries.values())
    rejected = rich.findings["tls.sha1_signature"]["id"].encode()
    # A published report names it, among what was not confirmed; no page of the client does.
    for name, content in archive.entries.items():
        assert rejected not in content or name.startswith("files/"), name


# --- the form -------------------------------------------------------------------------


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: dict[str, int] = defaultdict(int)
        self.links: list[str] = []
        self.handlers: list[str] = []
        self.text = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags[tag] += 1
        self.handlers += [k for k, _ in attrs if k.startswith("on")]
        self.links += [v or "" for k, v in attrs if k in ("href", "src")]

    def handle_data(self, data: str) -> None:
        self.text += data


@pytest.mark.parametrize("lang", ["ro", "en"])
def test_pages_tables_and_sums(rich: Rep, db: Session, lang: str) -> None:
    from urllib.parse import unquote

    e = rich.e
    archive = export_of(db, e.client_admin, e.client.id, lang)
    names = set(archive.entries)
    for name in names:
        where = PurePosixPath(name)
        assert not where.is_absolute() and ".." not in where.parts and "\\" not in name
    lower = [n.casefold() for n in names]
    assert len(lower) == len(set(lower))

    # The sums, as the page tells the reader to check them.
    sums = dict(
        reversed(line.split("  ", 1))  # type: ignore[misc]
        for line in archive.entries["SHA256SUMS"].decode().splitlines()
    )
    assert set(sums) == names - {"SHA256SUMS"}
    for name, digest in sums.items():
        assert hashlib.sha256(archive.entries[name]).hexdigest() == digest, name
    listed = {x["path"]: x for x in archive.manifest["entries"]}
    assert set(listed) == names - {"SHA256SUMS", "manifest.json"}
    for name, x in listed.items():
        assert (x["sha256"], x["size_bytes"]) == (sums[name], len(archive.entries[name]))

    pages = [n for n in names if n.endswith(".html") and not n.startswith("files/")]
    assert len(pages) >= len(SECTIONS) + 2
    for name in pages:
        source = archive.entries[name].decode()
        p = Page()
        p.feed(source)
        assert f'<html lang="{lang}">' in source and "default-src 'none'" in source
        assert not {"script", "img", "iframe", "object", "form"} & set(p.tags), name
        assert p.handlers == [] and p.tags["h1"] == 1, name
        for target in p.links:
            assert "://" not in target, (name, target)
            here = PurePosixPath(name).parent / unquote(target)
            resolved: list[str] = []
            for part in here.parts:
                resolved.pop() if part == ".." else resolved.append(part)
            assert "/".join(resolved) in names, (name, target)

    for section in SECTIONS:
        sheet = archive.entries[f"tables/{section.key}.csv"].decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(sheet)))
        records = archive.section(section.key)
        assert len(rows) == len(records) + 1, section.key
        for row in rows:
            assert len(row) == len(rows[0])
            for cell in row:
                number = re.fullmatch(r"-?\d+(\.\d+)?", cell)
                assert number or not cell.startswith(("=", "+", "-", "@", "\t", "\r")), cell
    page = Page()
    page.feed(archive.entries["pages/requests.html"].decode())
    assert HOSTILE_TEXT in page.text  # shown as it was written, not run
    title = "Datele organizației" if lang == "ro" else "Organisation details"
    assert title in archive.entries["index.html"].decode()


def test_files_are_whole_or_named(rich: Rep, db: Session) -> None:
    e, org, store = rich.e, rich.e.client.id, get_document_store()
    assert isinstance(store.backend, LocalStorage)
    # One file changed in the store, one gone, one disposed of, one still in quarantine.
    d1, d2, d3, d4 = (
        library_document(e.client_admin, org, title=f"File {n}") for n in ("a", "b", "c", "d")
    )
    versions = [db.get(LibraryDocumentVersion, uuid.UUID(d["versions"][0]["id"])) for d in (d1, d2)]
    changed, gone = (Path(get_settings().storage_local_dir) / v.storage_key for v in versions)  # type: ignore[union-attr]
    raw = bytearray(changed.read_bytes())
    raw[-1] ^= 1
    changed.write_bytes(bytes(raw))
    gone.unlink()
    one = {i: uuid.UUID(d["versions"][0]["id"]) for i, d in enumerate((d1, d2, d3, d4))}
    with owner_role(db):
        db.execute(text("ALTER TABLE library_document_versions DISABLE TRIGGER USER"))
        stmt = text("UPDATE library_document_versions SET filename = :f WHERE id = :i")
        for n, i in one.items():
            db.execute(stmt, {"f": f"case-{n}.pdf", "i": i})
        db.execute(
            text("UPDATE library_document_versions SET purged_at = now() WHERE id = :i"),
            {"i": one[2]},
        )
        db.execute(
            text("UPDATE library_document_versions SET scan_status = 'pending' WHERE id = :i"),
            {"i": one[3]},
        )
        db.execute(text("ALTER TABLE library_document_versions ENABLE TRIGGER USER"))
    db.commit()
    db.expire_all()

    archive = export_of(db, e.client_admin, org, "en")
    files = archive.files
    status = {n: files[f"case-{n}.pdf"]["status"] for n in range(4)}
    assert status == {0: "altered", 1: "missing", 2: "disposed", 3: "not_scanned"}
    assert files["bad.pdf"]["status"] == "infected"
    left_out = [f for f in files.values() if f["status"] != "included"]
    assert len(left_out) == 5 and all(f["path"] is None for f in left_out)
    listing = archive.entries["pages/files.html"].decode()
    assert all(f["name"] in listing for f in left_out)
    # No record points to a file that is not there.
    given = {f["path"] for f in archive.manifest["files"] if f["path"]}
    assert given <= set(archive.entries)
    for s in SECTIONS:
        for value in strings(archive.section(s.key)):
            assert not value.startswith("files/") or value in given, (s.key, value)

    # Files in their original form, under a harmless name.
    hostile = files[HOSTILE_NAME]
    assert archive.entries[hostile["path"]] == PDF + b"\0"
    assert not set('<>":|?*\\') & set(hostile["path"])
    up = next(f for n, f in files.items() if n.endswith("passwd.pdf"))
    assert archive.entries[up["path"]] == PDF + b"\1"
    assert not any(EICAR in content for content in archive.entries.values())
    report = [f for f in files.values() if f["kind"] == "report_pdf"]
    assert report and archive.entries[report[0]["path"]].startswith(b"%PDF-")
    r = e.client_admin.get(path(org)).json()["exports"][0]
    assert r["files_left_out"] == 5 and r["files_included"] == len(files) - 5


@pytest.mark.parametrize(
    ("name", "safe"),
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "_.._etc_passwd"),
        ("a\\b\\c.txt", "a_b_c.txt"),
        ("CON.txt", "_CON.txt"),
        ("..", "file"),
        ("", "file"),
        ("x\u202egpj.exe", "xgpj.exe"),
        ("Raport audit, ședință.pdf", "Raport audit, ședință.pdf"),
    ],
)
def test_safe_names(name: str, safe: str) -> None:
    assert safe_name(name) == safe


def test_long_and_strange_names_stay_usable() -> None:
    out = safe_name("ș" * 400 + ".pdf")
    assert len(out.encode()) <= 200 and out.endswith(".pdf")
    for n in range(0x20):
        assert safe_name(f"a{chr(n)}b.txt").isprintable()


def test_several_parts(rich: Rep, db: Session, monkeypatch: Any) -> None:
    e, org = rich.e, rich.e.client.id
    monkeypatch.setattr(jobs, "MIB", 40_000)  # a part of "1 MB" is 40 kB here
    monkeypatch.setattr(get_settings(), "data_export_part_mb", 1)
    for n in range(6):
        d = library_document(e.client_admin, org, title=f"Large {n}")
        r = e.client_admin.post(
            f"/library/documents/{d['id']}/versions",
            files={"file": (f"large-{n}.pdf", PDF + bytes([n]) * 20_000, "application/pdf")},
            data={"note": "x"},
        )
        assert r.status_code == 201, r.text
    archive = export_of(db, e.client_admin, org)
    assert len(archive.parts) > 2
    assert "index.html" in archive.parts[0] and "manifest.json" in archive.parts[0]
    where = {x["path"]: x["part"] for x in archive.manifest["entries"]}
    for n, names in enumerate(archive.parts, 1):
        assert all(where.get(x, 1) == n for x in names)
    assert archive.manifest["parts"] == len(archive.parts)
    assert all(archive.files[f"large-{n}.pdf"]["status"] == "included" for n in range(6))


# --- who ------------------------------------------------------------------------------


def test_only_client_administrators(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    org = eng.client.id
    mine = ask(db, eng.client_admin, org).json()
    assert mine["status"] == "READY"
    part = f"/{mine['id']}/parts/1"
    platform = privileged(None, None, platform_admin=True)
    stranger = privileged(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    viewer = privileged(eng.client, Role.VIEWER)
    for who, status in (
        (eng.client_user, 403),
        (viewer, 403),
        (platform, 403),
        (eng.lead, 404),
        (eng.auditor, 404),
        (privileged(eng.provider, Role.ORG_ADMIN), 404),
        (stranger, 404),
    ):
        assert who.get(path(org)).status_code == status
        assert ask(db, who, org).status_code == status
        assert who.get(path(org, part)).status_code == status
        assert remove(who, path(org, f"/{mine['id']}")).status_code == status
    # Another client's administrator cannot reach it through the own address either.
    own = stranger.user.memberships[0].organization_id
    assert stranger.get(path(own, part)).status_code == 404
    assert remove(stranger, path(own, f"/{mine['id']}")).status_code == 404
    # The firm has no such page for itself.
    boss = privileged(eng.provider, Role.ORG_ADMIN)
    assert boss.get(path(eng.provider.id)).status_code == 404
    # A platform administrator learns that a copy exists, nothing about its content.
    seen = platform.get(f"/admin/organizations/{org}/ending").json()["export"]
    assert set(seen) == {"ready_at", "downloaded", "in_progress"} and seen["ready_at"]


@pytest.fixture
def unhurried(monkeypatch: Any) -> None:
    """The limits per minute are for tests/test_route_guards.py."""
    monkeypatch.setattr(get_settings(), "rate_limit_sensitive_per_minute", 1000)
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 1000)


def test_identity_is_confirmed_again(eng: Engagement, db: Session, unhurried: None) -> None:  # noqa: F811
    s, org = eng.client_admin, eng.client.id
    assert error(ask(db, s, org, password="wrong")) == "auth.current_password_invalid"
    assert error(ask(db, s, org, password=None)) == "auth.current_password_invalid"
    assert error(ask(db, s, org, code="000000")) == "auth.mfa_invalid_code"
    assert db.scalar(select(func.count()).select_from(DataExport)) == 0
    refused = db.scalars(
        select(AuditEvent.details["reason"].astext)
        .where(AuditEvent.action == "auth.identity_confirm", AuditEvent.outcome == "failure")
        .order_by(AuditEvent.id)
    ).all()
    assert refused == ["password", "password", "code"]
    code = code_for(db, s.user)
    assert ask(db, s, org, code=code).status_code == 201
    # The code is spent. The same one, not that of now: 30 seconds may have ended meanwhile.
    body = {"password": PASSWORD, "code": code, "lang": "ro"}
    assert error(s.post(path(org), json=body)) == "auth.mfa_invalid_code"
    # Without a password of one's own (single sign-on) the code alone is asked for.
    s.user.password_hash = None
    db.commit()
    assert ask(db, s, org, password=None).status_code == 201


def test_guessing_the_code_locks_the_account(  # noqa: F811
    eng: Engagement,  # noqa: F811
    db: Session,
    unhurried: None,
    session_for: Any,
) -> None:
    s = eng.client_admin
    limit = get_settings().mfa_max_failures_per_hour
    answers: list[int] = []
    secret = crypto.decrypt(s.user.mfa_secret_encrypted or "")
    # Each session ends after five wrong answers (Sprint 22, R133); the account counts them
    # over all its sessions.
    for one in [s, *(session_for(s.user, secret) for _ in range(limit // WRONG_ANSWERS))]:
        answers += [
            ask(db, one, eng.client.id, code="000000").status_code for _ in range(WRONG_ANSWERS)
        ]
    assert answers[0] == 400 and answers[limit - 1] == 401  # signed out with the lock
    assert set(answers[limit:]) == {401}
    db.refresh(s.user)
    assert s.user.locked_until is not None


def test_the_others_are_told_and_every_step_is_recorded(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    org = eng.client.id
    second = privileged(eng.client, Role.CLIENT_ADMIN)

    def told(user: User) -> list[str]:
        stmt = select(Notification).where(
            Notification.user_id == user.id, Notification.organization_id == org
        )
        rows = db.scalars(stmt.order_by(Notification.created_at)).all()
        assert all(n.link == f"/app/data-export?org={org}" for n in rows)
        return sorted(n.kind.value for n in rows)

    export = ask(db, eng.client_admin, org).json()
    assert told(second.user) == ["data_export_ready", "data_export_requested"]
    assert told(eng.client_admin.user) == ["data_export_ready"]
    assert told(eng.client_user.user) == told(eng.lead.user) == []
    fetch(second, org, export)
    seen = second.get(path(org)).json()["exports"][0]
    assert [(e["kind"], e["part"]) for e in seen["events"]] == [
        ("requested", None),
        ("started", None),
        ("ready", None),
        ("downloaded", 1),
    ]
    assert seen["events"][0]["actor"]["id"] == str(eng.client_admin.user.id)
    assert seen["events"][-1]["actor"]["id"] == str(second.user.id)
    assert remove(second, path(org, f"/{export['id']}")).json()["status"] == "DELETED"
    log = db.scalars(
        select(AuditEvent.action)
        .where(AuditEvent.target_type == "data_export", AuditEvent.organization_id == org)
        .order_by(AuditEvent.id)
    ).all()
    assert log == [
        f"data_export.{a}" for a in ("requested", "ready", "downloaded", "deleted", "erased")
    ]


# --- the end of a copy ----------------------------------------------------------------


def kept(db: Session, export_id: str) -> int:
    """Objects of the export in the store, whatever the database says."""
    found = 0
    for p in db.scalars(select(DataExportPart).where(DataExportPart.export_id == export_id)):
        found += get_document_store().exists(p.organization_id, p.storage_key)
    return found


def test_expiry_deletion_and_replacement(eng: Engagement, db: Session, monkeypatch: Any) -> None:  # noqa: F811
    s, org = eng.client_admin, eng.client.id
    monkeypatch.setattr(get_settings(), "data_export_max_per_day", 3)

    def state(export: dict[str, Any]) -> str:
        db.expire_all()
        return str(db.get(DataExport, uuid.UUID(export["id"])).status)  # type: ignore[union-attr]

    def get(export: dict[str, Any]) -> Any:
        return s.get(path(org, f"/{export['id']}/parts/1"))

    first = ask(db, s, org).json()
    days = get_settings().data_export_ttl_days
    row = db.get(DataExport, uuid.UUID(first["id"]))
    assert row is not None and row.ready_at is not None
    assert row.expires_at == row.ready_at + timedelta(days=days)
    stored = (
        Path(get_settings().storage_local_dir)
        / db.scalars(
            select(DataExportPart.storage_key).where(DataExportPart.export_id == row.id)
        ).one()
    )
    assert f"org/{org}/exports/{row.id}/" in str(stored)
    assert b"PK\x03\x04" not in stored.read_bytes()[:64]  # encrypted
    assert kept(db, first["id"]) == 1

    # A newer copy takes its place.
    second = ask(db, s, org).json()
    assert (state(first), kept(db, first["id"]), state(second)) == ("DELETED", 0, "READY")
    assert error(get(first)) == "export.not_available"

    # Past its date it cannot be downloaded, even before the job comes by.
    later = utcnow() + timedelta(days=days, minutes=1)
    monkeypatch.setattr(jobs, "utcnow", lambda: later)
    assert get(second).status_code == 409 and kept(db, second["id"]) == 1
    result = jobs.maintenance(db)
    assert (result["expired"], result["erased"]) == (1, 1)
    assert (state(second), kept(db, second["id"])) == ("EXPIRED", 0)
    assert get(second).status_code == 409
    monkeypatch.undo()
    monkeypatch.setattr(get_settings(), "data_export_max_per_day", 3)

    third = ask(db, s, org).json()
    r = remove(s, path(org, f"/{third['id']}"))
    assert r.status_code == 200 and r.json()["parts"] == [] and kept(db, third["id"]) == 0
    assert remove(s, path(org, f"/{third['id']}")).status_code == 409
    assert error(ask(db, s, org)) == "export.daily_limit"


def test_a_store_that_refuses_to_erase_is_asked_again(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: Any,
) -> None:
    from app.services.storage import EraseError

    s, org = eng.client_admin, eng.client.id
    export = ask(db, s, org).json()

    def refuse(_self: Any, _key: str) -> None:
        raise EraseError("versions_left")

    with monkeypatch.context() as m:
        m.setattr(LocalStorage, "erase", refuse)
        assert remove(s, path(org, f"/{export['id']}")).json()["status"] == "DELETED"
        assert kept(db, export["id"]) == 1
        assert s.get(path(org, f"/{export['id']}/parts/1")).status_code == 409
        assert jobs.maintenance(db)["erased"] == 0
    assert jobs.maintenance(db)["erased"] == 1
    assert kept(db, export["id"]) == 0
    assert jobs.maintenance(db)["erased"] == 0


# --- failures -------------------------------------------------------------------------


@pytest.fixture
def queued(monkeypatch: Any) -> list[uuid.UUID]:
    """Requests are only written down; the test plays the worker."""
    out: list[uuid.UUID] = []
    monkeypatch.setattr(jobs, "dispatch", lambda i, *_a, **_k: out.append(i))
    return out


def test_retry_then_failure(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: Any,
    queued: list[uuid.UUID],
) -> None:
    s, org = eng.client_admin, eng.client.id
    export = ask(db, s, org).json()
    assert export["status"] == "QUEUED" and queued == [uuid.UUID(export["id"])]
    assert error(ask(db, s, org)) == "export.in_progress"

    def down(*_: Any, **__: Any) -> None:
        raise OSError("the store is down")

    with monkeypatch.context() as m:
        m.setattr(LocalStorage, "put", down)
        assert jobs.run(queued[0], db=db) == "QUEUED"
        assert jobs.run(queued[0], db=db) == "QUEUED"
    # The third attempt succeeds; nothing of the first two is left.
    assert jobs.run(queued[0], db=db) == "READY"
    seen = s.get(path(org)).json()["exports"][0]
    kinds = [e["kind"] for e in seen["events"]]
    assert kinds == ["requested", "started", "retried", "started", "retried", "started", "ready"]
    parts = db.scalars(select(DataExportPart).where(DataExportPart.export_id == queued[0])).all()
    assert [(p.attempt, p.erased_at is None) for p in sorted(parts, key=lambda p: p.attempt)] == [
        (1, False),
        (2, False),
        (3, True),
    ]
    assert jobs.run(queued[0], db=db) == "READY"  # a repeated message does nothing

    ask(db, s, org)
    with monkeypatch.context() as m:
        m.setattr(LocalStorage, "put", down)
        assert [jobs.run(queued[1], db=db) for _ in range(3)] == ["QUEUED", "QUEUED", "FAILED"]
    seen = s.get(path(org)).json()["exports"]
    assert (seen[0]["status"], seen[0]["error_code"]) == ("FAILED", "storage_error")
    assert seen[1]["status"] == "READY"  # the earlier copy is still there
    kinds = db.scalars(select(Notification.kind).where(Notification.user_id == s.user.id)).all()
    assert "data_export_failed" in [k.value for k in kinds]


@pytest.mark.parametrize(
    ("setting", "code"),
    [("data_export_max_mb", "too_large"), ("data_export_timeout_seconds", "timeout")],
)
def test_a_limit_is_stated(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: Any,
    setting: str,
    code: str,
) -> None:
    monkeypatch.setattr(get_settings(), setting, 0)
    monkeypatch.setattr(get_settings(), "data_export_max_attempts", 1)
    export = ask(db, eng.client_admin, eng.client.id).json()
    assert (export["status"], export["error_code"], export["parts"]) == ("FAILED", code, [])


def test_the_right_is_checked_again_when_the_work_starts(
    eng: Engagement,  # noqa: F811
    db: Session,
    queued: list[uuid.UUID],
) -> None:
    ask(db, eng.client_admin, eng.client.id)
    member = db.scalar(select(Membership).where(Membership.user_id == eng.client_admin.user.id))
    assert member is not None
    member.role = Role.CLIENT_USER
    db.commit()
    assert jobs.run(queued[0], db=db) == "FAILED"
    member.role = Role.CLIENT_ADMIN
    db.commit()
    ask(db, eng.client_admin, eng.client.id)
    eng.client.is_active = False
    db.commit()
    assert jobs.run(queued[1], db=db) == "FAILED"
    codes = db.scalars(select(DataExport.error_code)).all()
    assert set(codes) == {"requester_gone"}


def test_a_lost_worker(eng: Engagement, db: Session, queued: list[uuid.UUID]) -> None:  # noqa: F811
    """Its export is taken up again; if it comes back, it cannot add anything."""
    ask(db, eng.client_admin, eng.client.id)
    export = jobs._claim(db, queued[0], "lost")
    assert export is not None
    zombie = jobs._Work(db, export, inline=True)
    assert jobs.maintenance(db)["lost"] == 0
    db.execute(
        update(DataExport)
        .where(DataExport.id == export.id)
        .values(lease_expires_at=utcnow() - timedelta(seconds=1))
    )
    db.commit()
    result = jobs.maintenance(db)
    assert (result["lost"], result["waiting"]) == (1, 1)
    assert jobs.run(queued[0], db=db) == "READY"
    with pytest.raises(jobs._StoppedError):
        zombie.mine()
    assert jobs._fail(db, zombie, "internal_error", retry=True) == "READY"


def test_deleted_while_it_is_produced(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: Any,
    queued: list[uuid.UUID],
) -> None:
    """Between the row of a part and its content in the store: nothing stays behind."""
    s, org = eng.client_admin, eng.client.id
    ask(db, s, org)
    put = LocalStorage.put

    def deleted_meanwhile(self: Any, key: str, data: bytes, **kw: Any) -> None:
        assert remove(s, path(org, f"/{queued[0]}")).status_code == 200
        put(self, key, data, **kw)

    monkeypatch.setattr(LocalStorage, "put", deleted_meanwhile)
    assert jobs.run(queued[0], db=db) == "DELETED"
    assert db.scalar(select(func.count()).select_from(DataExportPart)) == 1
    assert kept(db, str(queued[0])) == 0
    assert db.scalar(select(DataExportPart.erased_at)) is not None


def test_only_so_many_run_at_once(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
    queued: list[uuid.UUID],
) -> None:
    other = make_org(OrganizationKind.CLIENT)
    boss = privileged(other, Role.CLIENT_ADMIN)
    ask(db, eng.client_admin, eng.client.id)
    ask(db, boss, other.id)
    assert jobs._claim(db, queued[0], "one") is not None
    assert jobs.run(queued[1], db=db) == "QUEUED"
    assert db.scalar(select(DataExport.attempts).where(DataExport.id == queued[1])) == 0


# --- reading has no effect ------------------------------------------------------------


def test_reading_cannot_write(eng: Engagement, db: Session) -> None:  # noqa: F811
    with snapshot(inline=db) as picture:
        with pytest.raises(DBAPIError, match="read-only"):
            picture.execute(update(User).values(full_name="x"))
        with pytest.raises(RuntimeError):
            picture.commit()
    db.execute(update(User).where(User.id == eng.lead.user.id).values(full_name="Still works"))


# --- the database's own rules ---------------------------------------------------------


REFUSED = [
    "DELETE FROM data_exports",
    "UPDATE data_exports SET expires_at = expires_at + interval '1 day'",
    "UPDATE data_exports SET status = 'RUNNING'",
    "UPDATE data_exports SET organization_id = gen_random_uuid()",
    "DELETE FROM data_export_parts",
    "UPDATE data_export_parts SET sha256 = repeat('0', 64)",
    "INSERT INTO data_export_parts (id, export_id, organization_id, attempt, number, "
    "storage_key, sha256, size_bytes) SELECT gen_random_uuid(), id, organization_id, 1, 9, "
    "'x', repeat('0', 64), 1 FROM data_exports",
    "UPDATE data_export_events SET kind = 'ready'",
    "DELETE FROM data_export_events",
    "TRUNCATE data_export_events",
    "TRUNCATE relationship_endings",
    "DELETE FROM relationship_endings",
    "UPDATE relationship_endings SET planned_on = planned_on + 1",
]


def test_the_database_refuses(eng: Engagement, db: Session, privileged: Any) -> None:  # noqa: F811
    admin = privileged(None, None, platform_admin=True)
    assert ask(db, eng.client_admin, eng.client.id).status_code == 201
    r = admin.put(
        f"/admin/organizations/{eng.client.id}/ending", json={"planned_on": str(date.today())}
    )
    assert r.status_code == 200, r.text
    for statement in REFUSED:
        with owner_role(db):
            with pytest.raises(DBAPIError) as refused, db.begin_nested():
                db.execute(text(statement))
            assert "InsufficientPrivilege" in type(refused.value.orig).__name__, statement


def test_one_active_export_and_an_ended_one_stays_ended(eng: Engagement, db: Session) -> None:  # noqa: F811
    ask(db, eng.client_admin, eng.client.id)
    row = db.scalars(select(DataExport)).one()
    remove(eng.client_admin, path(eng.client.id, f"/{row.id}"))
    with owner_role(db), pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE data_exports SET status = 'READY', ended_at = NULL"))
    assert db.scalar(select(func.count()).select_from(DataExportEvent)) >= 4


def test_erase_all_before_a_downgrade(
    eng: Engagement, db: Session, queued: list[uuid.UUID]
) -> None:  # noqa: F811
    ask(db, eng.client_admin, eng.client.id)
    jobs.run(queued[0], db=db)
    ask(db, eng.client_admin, eng.client.id)
    assert jobs.erase_all(db) == 0
    assert set(db.scalars(select(DataExport.status))) == {"DELETED"}
    assert kept(db, str(queued[0])) == 0
    assert db.scalar(select(func.count()).where(OperationFile.purged_at.is_not(None))) == 0
