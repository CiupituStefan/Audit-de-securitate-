"""Sprint 23: the stored files as a whole. A new key for all of them, the start without one
that is needed, and the regular check."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import EndpointConnectionError
from pydantic import SecretStr
from sqlalchemy import Connection, delete, inspect, select, text, update
from sqlalchemy.orm import Session

from app import cli
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import (
    AuditEvent,
    AuthorizationDocument,
    LibraryDocumentVersion,
    Notification,
    ReportSignature,
    StorageKey,
    StoredFileCheck,
    TechnicalEvidence,
)
from app.services.storage import (
    DocumentStore,
    Keyring,
    LocalStorage,
    StorageIntegrityError,
    get_document_store,
    new_key,
)
from app.services.stored_files import checks, keys, reencrypt
from app.services.stored_files.sources import ALL_FILES, BY_NAME, SOURCES, StoredFile, files
from tests.conftest import OWNER, RUNTIME, owner_role
from tests.test_audits import PDF
from tests.test_data_export import (  # noqa: F401
    ask,
    cloud,
    eng,
    methodology,
    privileged,
    rep,
    rich,
    sandbox,
)
from tests.test_reports import generate, new_report

Use = Callable[..., DocumentStore]


def new() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


OLD, NEW, THIRD = new(), new(), new()


@pytest.fixture
def use(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Use]:
    """``use("k2", NEW, k1=OLD)`` restarts the application with these keys."""
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_local_dir", str(tmp_path / "store"))

    def _use(name: str, value: str, **earlier: str) -> DocumentStore:
        monkeypatch.setattr(settings, "storage_encryption_key_id", name)
        monkeypatch.setattr(settings, "storage_encryption_key", SecretStr(value))
        monkeypatch.setattr(settings, "storage_previous_keys", SecretStr(json.dumps(earlier)))
        get_document_store.cache_clear()
        return get_document_store()

    yield _use
    monkeypatch.undo()
    get_document_store.cache_clear()


@pytest.fixture
def one_transaction(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """The commands open their own connections; here everything is in the test's."""

    @contextmanager
    def session(_: Any) -> Iterator[Session]:
        db.execute(text(f'SET ROLE "{OWNER}"'))
        db.commit()
        try:
            yield db
        finally:
            db.rollback()
            db.execute(text(f'SET ROLE "{RUNTIME}"'))
            db.commit()

    monkeypatch.setattr(reencrypt, "_owner_session", session)


@pytest.fixture
def first(use: Use) -> DocumentStore:
    """Before ``rich``, so that its files are stored with this key."""
    return use("k1", OLD)


@pytest.fixture
def every(first: DocumentStore, rich: Any, db: Session) -> Any:  # noqa: F811
    """At least one file of every kind."""
    e, aid = rich.e, rich.audit_id
    r = e.lead.post(
        f"/audits/{aid}/vulnerabilities/{rich.match_id}/documents",
        files={"file": ("fixed.pdf", PDF, "application/pdf")},
    )
    assert r.status_code == 201, r.text
    assert ask(db, e.client_admin, e.client).status_code == 201
    rid = new_report(rich)
    vid = generate(rich, rid)["id"]
    for form in ("pdf", "html"):
        url = f"{rich.base}/{rid}/versions/{vid}/render-jobs"
        r = e.lead.post(url, json={"format": form})
        assert r.status_code in (200, 201, 202), r.text
    # The sandbox has no independent validator: what one would have left.
    sig = db.scalar(select(ReportSignature).limit(1))
    assert sig is not None
    said = {}
    for name in ("simple.xml", "detailed.xml"):
        key, data = new_key(e.client.id, "reports", "dss"), name.encode()
        first.put(e.client.id, key, data)
        said[name] = {"key": key, "sha256": hashlib.sha256(data).hexdigest()}
    with owner_role(db):
        db.execute(text("ALTER TABLE report_signatures DISABLE TRIGGER USER"))
        db.execute(
            update(ReportSignature)
            .where(ReportSignature.id == sig.id)
            .values(independent_validation={"stored_reports": said})
        )
        db.execute(text("ALTER TABLE report_signatures ENABLE TRIGGER USER"))
    db.commit()
    counts = {s.name: len(list(files(db, s))) for s in SOURCES}
    assert all(counts.values()), counts
    return rich


def all_files(db: Session) -> list[StoredFile]:
    return [StoredFile(*r) for r in db.execute(text(ALL_FILES))]


def one(db: Session, source: str) -> StoredFile:
    return next(files(db, BY_NAME[source]))


def place(file: StoredFile) -> Path:
    return Path(get_settings().storage_local_dir) / file.storage_key


def names(db: Session) -> dict[str, bool]:
    """Every key the application remembers: whether files may still need it."""
    db.expire_all()
    return {k.name: k.retired_at is None for k in db.scalars(select(StorageKey))}


def events(db: Session, action: str) -> list[AuditEvent]:
    return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action).order_by("id")))


def flip(path: Path, at: int = -3) -> bytes:
    data = bytearray(path.read_bytes())
    data[at] ^= 1
    path.write_bytes(data)
    return bytes(data)


# --- the list of places -------------------------------------------------------------------


def test_no_kind_of_stored_file_is_forgotten(connection: Connection) -> None:
    """A new column that names a file has to be in the list, or be explained here."""
    schema = inspect(connection)
    found = {
        (table, c["name"])
        for table in schema.get_table_names()
        for c in schema.get_columns(table)
        if re.search(r"(^|_)(storage|pdf|html|document|file|object|artifact)_key$", c["name"])
    }
    listed = {(s.table, s.column or s.key.removeprefix("t.")) for s in SOURCES}
    assert found - {("stored_file_checks", "storage_key")} == listed - {
        ("report_signatures", "independent_validation")
    }


def test_every_place_a_file_is_stored_from_is_known() -> None:
    """The code stores files from these places only; each has its kind in the list."""
    app = Path(reencrypt.__file__).parents[2]
    puts = {
        str(p.relative_to(app))
        for p in app.rglob("*.py")
        if re.search(r"(store|get_document_store\(\))\.put\(", p.read_text())
    }
    assert puts == {
        "services/documents.py",
        "services/export/jobs.py",
        "services/library/files.py",
        "services/operations/files.py",
        "services/reports/jobs.py",
        "services/reports/workflow.py",
        "services/technical/orchestrator.py",
        "services/vuln/documents.py",
    }


# --- a new key ----------------------------------------------------------------------------


def run_cli(*args: str) -> int:
    try:
        cli.main(list(args))
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code)
            return 1
        return int(exc.code or 0)
    return 0


def test_every_kind_moves_to_the_new_key(
    every: Any, use: Use, db: Session, one_transaction: None, capsys: Any
) -> None:
    before = {f.storage_key: f for f in all_files(db)}
    was = {k: place(f).read_bytes() for k, f in before.items()}
    assert {Keyring.name_in(b) for b in was.values()} == {"k1"}
    keys.register(db, get_document_store().keyring)

    store = use("k2", NEW, k1=OLD)
    assert run_cli("storage-status") == 1
    shown = capsys.readouterr().out
    assert f"key k1: {len(before)}" in shown and "do not remove the earlier keys" in shown
    # The application has to know the new key first, or it could not open what is moved.
    assert run_cli("storage-reencrypt") == 1
    assert "Restart the API" in capsys.readouterr().out
    assert {Keyring.name_in(place(f).read_bytes()) for f in before.values()} == {"k1"}

    keys.register(db, store.keyring)
    assert run_cli("storage-reencrypt") == 0
    shown = capsys.readouterr().out
    assert f"{len(before)} files encrypted again with the key k2" in shown
    assert "OK: no stored file needs a key other than k2" in shown
    assert not any(secret in shown for secret in (OLD, NEW)) and "org/" not in shown

    alone = use("k2", NEW)  # the earlier key is gone
    after = {f.storage_key: f for f in all_files(db)}
    assert after == before  # no record changed
    for k, f in after.items():
        blob = place(f).read_bytes()
        assert Keyring.name_in(blob) == "k2"
        assert blob[7:80] != was[k][7:80]  # another data key, not only another wrapping
        assert alone.get(f.tenant, k, sha256=f.sha256)
    assert names(db) == {"k1": False, "k2": True}
    assert keys.problems(db, alone.keyring) == []
    assert not list(Path(get_settings().storage_local_dir).rglob("*.new"))

    assert run_cli("storage-reencrypt") == 0
    assert "0 files encrypted again" in capsys.readouterr().out
    first_run, second = events(db, "storage.reencrypted")
    assert (first_run.outcome, first_run.details["moved"]) == ("success", len(before))
    assert second.details == {"key": "k2", "moved": 0, "older_versions": 0}
    # People open them as before.
    e, aid = every.e, every.audit_id
    d = e.lead.get(f"/audits/{aid}/documents").json()[0]
    assert e.lead.get(f"/audits/{aid}/documents/{d['id']}/download").status_code == 200


def test_what_is_wrong_is_left_as_it_is(
    every: Any, use: Use, db: Session, one_transaction: None, capsys: Any
) -> None:
    old = get_document_store()
    keys.register(db, old.keyring)
    cut, other, gone, strange = (
        one(db, n)
        for n in ("technical_evidence", "report_pdf", "signed_reports", "library_document_versions")
    )
    flip(place(cut))  # does not decrypt any more
    place(other).write_bytes(old.keyring.encrypt(b"another", other.storage_key.encode()))
    place(gone).unlink()
    place(strange).write_bytes(
        Keyring("k9", {"k9": os.urandom(32)}).encrypt(PDF, strange.storage_key.encode())
    )
    left = {f.storage_key: place(f).read_bytes() for f in (cut, other, strange)}
    total = len(all_files(db))

    store = use("k2", NEW, k1=OLD)
    keys.register(db, store.keyring)
    assert run_cli("storage-reencrypt", "--problems") == 1
    shown = capsys.readouterr().out
    assert f"{total - 4} files encrypted again" in shown
    for line in ("damaged: 2", "missing: 1", "no_key: 1", "key k1: 2", "key k9: 1"):
        assert line in shown, line
    assert "do not remove the earlier keys yet" in shown
    for f in (cut, other, gone, strange):
        assert f"{f.source} {f.storage_key}" in shown
    assert {k: place(f).read_bytes() for k, f in zip(left, (cut, other, strange), strict=True)} == (
        left
    )
    assert not place(gone).exists() and names(db) == {"k1": True, "k2": True}
    assert events(db, "storage.reencrypted")[0].details == {
        "key": "k2",
        "moved": total - 4,
        "older_versions": 0,
        "damaged": 2,
        "missing": 1,
        "no_key": 1,
    }
    # No key opens the damaged ones: the earlier key can go once somebody decides so.
    assert run_cli("storage-reencrypt", "--leave-damaged") == 1
    assert "do not remove the earlier keys yet" in capsys.readouterr().out  # k9 is still needed
    assert names(db) == {"k1": False, "k2": True}


def test_it_can_be_stopped_anywhere_and_goes_on(
    every: Any, use: Use, db: Session, one_transaction: None, monkeypatch: Any
) -> None:
    keys.register(db, get_document_store().keyring)
    store = use("k2", NEW, k1=OLD)
    keys.register(db, store.keyring)
    total = len(all_files(db))
    real, calls = os.replace, 0

    def stops(src: Any, dst: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 4:
            raise KeyboardInterrupt
        real(src, dst)

    monkeypatch.setattr("app.services.storage.os.replace", stops)
    assert run_cli("storage-reencrypt") == 130
    for f in all_files(db):  # every one opens, with one key or the other
        assert store.get(f.tenant, f.storage_key, sha256=f.sha256)
    seen = reencrypt.status(None, store)  # type: ignore[arg-type]
    assert seen.by_key == {"k2": 3, "k1": total - 3} and not seen.finished("k2")
    assert names(db) == {"k1": True, "k2": True}
    done = reencrypt.reencrypt(None, store)  # type: ignore[arg-type]
    assert done.moved == total - 3 and done.finished("k2")


def test_a_bad_write_never_replaces_a_file(
    every: Any, use: Use, db: Session, one_transaction: None, monkeypatch: Any
) -> None:
    """What the store gives back is not what was written: the old one stays."""
    keys.register(db, get_document_store().keyring)
    store = use("k2", NEW, k1=OLD)
    keys.register(db, store.keyring)
    was = {f.storage_key: place(f).read_bytes() for f in all_files(db)}
    real = store.keyring.encrypt

    def wrong(data: bytes, aad: bytes) -> bytes:
        blob = real(data, aad)
        return blob[:-1] + bytes([blob[-1] ^ 1])  # always another byte

    monkeypatch.setattr(store.keyring, "encrypt", wrong)
    done = reencrypt.reencrypt(None, store)  # type: ignore[arg-type]
    assert done.moved == 0 and not done.finished("k2")
    assert {k: (Path(get_settings().storage_local_dir) / k).read_bytes() for k in was} == was


def test_a_store_that_does_not_answer_ends_the_command(
    every: Any, use: Use, db: Session, one_transaction: None, monkeypatch: Any, capsys: Any
) -> None:
    keys.register(db, get_document_store().keyring)

    def down(*_: Any) -> bytes:
        raise EndpointConnectionError(endpoint_url="http://storage")

    monkeypatch.setattr(LocalStorage, "head", down)
    for command in ("storage-status", "storage-reencrypt"):
        assert run_cli(command) == 2
        assert "did not answer" in capsys.readouterr().out
    assert names(db) == {"k1": True}


# --- the start ----------------------------------------------------------------------------


@pytest.fixture
def start(db: Session, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    @contextmanager
    def session() -> Iterator[Session]:
        yield db

    monkeypatch.setattr("app.db.session.get_sessionmaker", lambda: session)
    # Another module may have started the application for real, on this database.
    with owner_role(db):
        db.execute(delete(StorageKey))
    db.commit()

    def _start(environment: str = "production") -> None:
        monkeypatch.setattr(get_settings(), "environment", environment)
        try:
            keys.check_at_start("api")
        finally:
            monkeypatch.setattr(get_settings(), "environment", "test")

    return _start


def test_no_start_without_a_key_files_need(
    every: Any, use: Use, db: Session, start: Callable[..., None], one_transaction: None
) -> None:
    start()
    assert names(db) == {"k1": True}
    use("k2", NEW)  # the earlier key was forgotten
    for environment in ("staging", "production"):
        with pytest.raises(RuntimeError) as exc:
            start(environment)
        assert "the key k1, which is not configured" in str(exc.value)
        assert OLD not in str(exc.value) and NEW not in str(exc.value)
    assert names(db) == {"k1": True}  # nothing is registered by a start that failed
    start("development")  # only a warning in the log
    store = use("k2", NEW, k1=OLD)
    start()
    assert names(db) == {"k1": True, "k2": True}
    assert reencrypt.reencrypt(None, store).finished("k2")  # type: ignore[arg-type]
    use("k2", NEW)
    start()
    assert names(db) == {"k1": False, "k2": True}


def test_no_start_with_another_key_under_the_same_name(
    every: Any, use: Use, db: Session, start: Callable[..., None], one_transaction: None
) -> None:
    start()
    use("k1", NEW)
    with pytest.raises(RuntimeError, match="a new key needs a new name"):
        start()
    # Also under a name that is not needed any more: a backup may still name it.
    store = use("k2", NEW, k1=OLD)
    start()
    reencrypt.reencrypt(None, store)  # type: ignore[arg-type]
    use("k1", THIRD, k2=NEW)
    with pytest.raises(RuntimeError, match="the key given as k1 is not the one"):
        start()


def test_the_files_say_which_key_is_right(
    every: Any, use: Use, db: Session, start: Callable[..., None], one_transaction: None
) -> None:
    """The first start with this version was with a wrong key, which was then remembered."""
    use("k1", THIRD)
    start()
    store = use("k1", THIRD)
    assert len(reencrypt.status(None, store).problems["damaged"]) == len(all_files(db))  # type: ignore[arg-type]
    start()  # it says nothing about the files: storage-status does
    store = use("k1", OLD)
    with pytest.raises(RuntimeError, match="storage-status"):
        start()
    assert reencrypt.status(None, store).finished("k1")  # type: ignore[arg-type]
    start()


def test_the_worker_does_not_start_either(monkeypatch: pytest.MonkeyPatch) -> None:
    from celery import signals

    import app.worker  # noqa: F401 (connects it)

    def refuses(component: str) -> None:
        raise RuntimeError(f"{component}: stored files may need the key k1")

    monkeypatch.setattr("app.services.stored_files.keys.check_at_start", refuses)
    with pytest.raises(SystemExit, match="worker: stored files may need"):
        signals.worker_init.send(sender=None)


# --- the regular check --------------------------------------------------------------------


@pytest.fixture
def admin(make_user: Any, session_for: Any) -> Any:
    return session_for(make_user(platform_admin=True))


def told(db: Session, admin: Any) -> list[dict[str, Any]]:
    return [
        n.params
        for n in db.scalars(
            select(Notification)
            .where(
                Notification.user_id == admin.user.id, Notification.kind == "stored_files_problem"
            )
            .order_by(Notification.created_at)
        )
    ]


def test_a_problem_is_found_told_once_and_seen_to_end(every: Any, db: Session, admin: Any) -> None:
    store, now = get_document_store(), utcnow()
    e = every.e
    total = len(all_files(db))
    assert checks.run(db, store, now).as_dict() == {
        "looked": total,
        "ok": total,
        "new_problems": 0,
        "stopped": None,
    }
    assert told(db, admin) == [] and events(db, "file.check") == []

    letter, evidence = one(db, "authorization_documents"), one(db, "technical_evidence")
    good = place(letter).read_bytes(), place(evidence).read_bytes()
    flip(place(letter))
    place(evidence).unlink()
    done = checks.run(db, store, now + timedelta(days=1))
    assert (done.new_problems, done.found["damaged"], done.found["missing"]) == (2, 1, 1)
    # Nothing is touched.
    assert place(letter).read_bytes() != good[0] and not place(evidence).exists()
    assert told(db, admin) == [{"count": "2", "change": "found"}]
    found = {ev.target_type: ev for ev in events(db, "file.check")}
    firm = e.lead.user.memberships[0].organization_id
    # Each for whoever it belongs to: the letter is the client's, the evidence the firm's.
    assert {k: (v.organization_id, v.details["result"]) for k, v in found.items()} == {
        "authorization_documents": (e.client.id, "damaged"),
        "technical_evidence": (firm, "missing"),
    }
    assert found["authorization_documents"].details["audit_id"] == every.audit_id
    log = e.client_admin.get(f"/organizations/{e.client.id}/audit-events").json()
    mine = [x for x in log if x["action"] == "file.check"]
    assert [(x["outcome"], x["details"]["result"]) for x in mine] == [("failure", "damaged")]
    assert mine[0]["details"]["filename"] and mine[0]["what"]

    # The next night says nothing new; and then somebody put them back.
    assert checks.run(db, store, now + timedelta(days=2)).new_problems == 0
    assert len(told(db, admin)) == 1 and len(events(db, "file.check")) == 2
    page = admin.get("/admin/stored-files").json()
    assert [(p["source"], p["result"], p["count"]) for p in page["problems"]] == [
        ("authorization_documents", "damaged", 1),
        ("technical_evidence", "missing", 1),
    ]
    assert page["problems"][0]["since"][:10] == (now + timedelta(days=1)).date().isoformat()
    place(letter).write_bytes(good[0])
    place(evidence).write_bytes(good[1])
    done = checks.run(db, store, now + timedelta(days=3))
    assert done.found == {"ok": total}
    assert [ev.outcome for ev in events(db, "file.check")] == ["failure"] * 2 + ["success"] * 2
    assert admin.get("/admin/stored-files").json()["problems"] == []


def test_nothing_is_called_missing_when_the_store_gives_nothing(
    every: Any, db: Session, admin: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, now = get_document_store(), utcnow()
    checks.run(db, store, now)
    root = Path(get_settings().storage_local_dir)
    root.rename(root.with_name("unplugged"))
    for day in (1, 2):
        done = checks.run(db, store, now + timedelta(days=day))
        assert done.stopped == "nothing_readable" and not done.looked
    root.with_name("unplugged").rename(root)
    assert set(db.scalars(select(StoredFileCheck.result))) == {"ok"}
    assert events(db, "file.check") == []

    def down(*_: Any) -> bytes:
        raise EndpointConnectionError(endpoint_url="http://storage")

    monkeypatch.setattr(LocalStorage, "get", down)
    assert checks.run(db, store, now + timedelta(days=9)).stopped == "no_answer"
    # Once a week at most.
    assert [p["change"] for p in told(db, admin)] in (
        ["nothing_readable", "no_answer"],
        ["nothing_readable", "nothing_readable", "no_answer"],
    )
    page = admin.get("/notifications").json()["items"]
    assert any("nu răspunde" in n["text"] or "not answer" in n["text"] for n in page)


def test_one_missing_file_is_believed_when_others_are_read(every: Any, db: Session) -> None:
    store, now = get_document_store(), utcnow()
    checks.run(db, store, now)
    gone = one(db, "report_html")
    content = place(gone).read_bytes()
    place(gone).unlink()

    real = checks.tonight
    checks.tonight = lambda db, now: [gone]  # type: ignore[assignment]
    try:
        done = checks.run(db, store, now + timedelta(days=1))
    finally:
        checks.tonight = real  # type: ignore[assignment]
        place(gone).write_bytes(content)
    assert (done.found["missing"], done.stopped) == (1, None)


def test_a_file_without_its_key_and_one_that_is_refused(
    every: Any, db: Session, monkeypatch: pytest.MonkeyPatch, use: Use
) -> None:
    letter, page = one(db, "authorization_documents"), one(db, "report_pdf")
    store = get_document_store()
    place(letter).write_bytes(
        Keyring("k9", {"k9": os.urandom(32)}).encrypt(PDF, letter.storage_key.encode())
    )
    real = Path.read_bytes

    def refuses(self: Path) -> bytes:
        if self.name == place(page).name:
            raise PermissionError
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", refuses)
    done = checks.run(db, store)
    assert (done.found["no_key"], done.found["refused"], done.new_problems) == (1, 1, 2)
    row = db.get(StoredFileCheck, letter.storage_key)
    assert row is not None and (row.result, row.key_name) == ("no_key", "k9")


def test_the_command_also_says_what_the_regular_check_found(
    every: Any, db: Session, one_transaction: None, capsys: Any
) -> None:
    """Damage further on in a file is not seen in its beginning."""
    store = get_document_store()
    keys.register(db, store.keyring)
    cut = one(db, "technical_evidence")
    flip(place(cut))
    assert run_cli("storage-status") == 0
    assert "regular check" not in capsys.readouterr().out
    checks.run(db, store)
    run_cli("storage-status")
    shown = capsys.readouterr().out
    assert "problems at the last regular check of whole files: 1" in shown
    assert cut.storage_key not in shown
    run_cli("storage-status", "--problems")
    assert f"damaged {cut.source} {cut.storage_key}" in capsys.readouterr().out


def test_every_file_has_its_turn(
    every: Any, db: Session, monkeypatch: pytest.MonkeyPatch, admin: Any
) -> None:
    """The oldest first, a part each night, what is late or wrong always; and what is no
    longer there is forgotten."""
    monkeypatch.setattr(checks, "AT_LEAST", 1)
    monkeypatch.setattr(get_settings(), "stored_file_check_days", 5)
    store, now = get_document_store(), utcnow()
    total = len(all_files(db))
    share = -(-total // 3)
    page = admin.get("/admin/stored-files").json()
    assert (page["total"], page["never_checked"], page["oldest_check_at"]) == (total, total, None)
    assert page["keys"] == [{"name": "k1", "files": 0, "current": True}]
    for night in range(3):
        checks.run(db, store, now + timedelta(days=night))
    seen = db.scalars(select(StoredFileCheck.checked_at)).all()
    assert len(seen) == total
    assert max(seen.count(day) for day in set(seen)) == share
    # A week later all are late, and all are looked at the same night.
    late = now + timedelta(days=9)
    assert checks.overview(db, late)["late"] == total
    assert checks.run(db, store, late).looked == total
    page = checks.overview(db, late)
    assert (page["late"], page["never_checked"], page["days"]) == (0, 0, 5)
    assert page["oldest_check_at"] == page["last_check_at"] == late

    doc = db.scalar(select(LibraryDocumentVersion).limit(1))
    assert doc is not None
    doc.purged_at = utcnow()
    db.flush()
    checks.run(db, store, late + timedelta(days=1))
    assert db.get(StoredFileCheck, doc.storage_key, populate_existing=True) is None


def test_a_file_disposed_of_while_it_is_read_is_no_problem(every: Any, db: Session) -> None:
    store = get_document_store()
    file = one(db, "technical_evidence")
    row = db.get(TechnicalEvidence, file.row_id)
    assert row is not None
    seen = checks.look(store, file)
    place(file).unlink()
    row.purged_at = utcnow()
    db.commit()
    out = checks.Run()
    checks._keep(db, store, file, checks.Look("missing"), utcnow(), out)
    assert seen.result == "ok" and out.looked == 0 and events(db, "file.check") == []


def test_a_key_in_use_again_is_remembered(every: Any, db: Session) -> None:
    """Files of a restored backup with a key that no file needed."""
    store = get_document_store()
    keys.register(db, store.keyring)
    db.execute(update(StorageKey).values(retired_at=utcnow()))
    db.commit()
    checks.run(db, store)
    assert names(db) == {"k1": True}


def test_only_platform_administrators_see_the_page(every: Any, admin: Any, db: Session) -> None:
    checks.run(db, get_document_store())
    for session in (every.e.lead, every.e.client_admin):
        assert session.get("/admin/stored-files").status_code in (403, 404)
    shown = admin.get("/admin/stored-files")
    assert shown.status_code == 200 and "org/" not in shown.text
    assert every.e.client.name not in shown.text
    letter = db.scalar(select(AuthorizationDocument).limit(1))
    assert letter is not None and letter.filename not in shown.text


# --- the store itself ---------------------------------------------------------------------


def test_the_name_of_the_key_and_whether_it_opens() -> None:
    ring = Keyring("k1", {"k1": os.urandom(32)})
    blob = ring.encrypt(b"content", b"place")
    assert Keyring.name_in(blob) == "k1" and ring.opens(blob[:512], b"place")
    assert not ring.opens(blob, b"another place")
    assert not Keyring("k1", {"k1": os.urandom(32)}).opens(blob, b"place")
    for broken in (b"", b"CAE1", b"CAE1\x02k", b"CAE1\x02\xff\xfe" + bytes(80), PDF):
        assert Keyring.name_in(broken) is None and not ring.opens(broken, b"place")
    with pytest.raises(StorageIntegrityError):
        ring.decrypt(b"CAE1", b"place")
