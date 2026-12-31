"""The check before the first users: every line is asked for real, a check that cannot run
is a problem and not a silence, and nothing secret is shown."""

from __future__ import annotations

import ast
import os
import smtplib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy.orm import Session

from app import cli
from app.core.config import get_settings
from app.core.i18n import catalog
from app.services import launch_check as lc
from tests.fake_clamd import FakeClamd

SOURCE = Path(lc.__file__).read_text(encoding="utf-8")


def _states(lines: Any) -> dict[str, str]:
    return {line.key: line.state for line in lines}


def test_every_line_has_a_text() -> None:
    keys = set(lc.CHECKS)
    for node in ast.walk(ast.parse(SOURCE)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Line":
            key = node.args[1]
            if isinstance(key, ast.Constant):
                keys.add(key.value)
    texts = {k.removeprefix("launch.") for k in catalog("ro") if k.startswith("launch.")}
    assert keys <= texts
    assert texts - keys == {"mail_test.subject", "mail_test.body", "result_ok", "result_bad"}


def test_a_check_that_cannot_run_is_a_problem_and_the_others_go_on(
    db: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_: Any) -> Any:
        raise RuntimeError("password=hunter2")
        yield

    def fine(*_: Any) -> Any:
        yield lc.Line("PASS", "redis")
        yield lc.Line("TODO", "signers", "0")

    monkeypatch.setattr(lc, "CHECKS", {"mail": broken, "redis": fine})
    monkeypatch.setattr(cli, "get_sessionmaker", lambda: lambda: _Kept(db))
    with pytest.raises(SystemExit) as stop:
        cli.main(["launch-check", "--lang", "en"])
    assert stop.value.code == 1
    out = capsys.readouterr().out
    assert "hunter2" not in out
    assert "FAIL  The mail server accepts the sign-in (RuntimeError)" in out
    assert "PASS  The work queue answers" in out
    assert "The platform does NOT open yet. Problems: 2. To do: 1." in out

    # Not production: also a problem. In production, with nothing wrong, it ends well.
    monkeypatch.setattr(lc, "CHECKS", {"redis": fine})
    monkeypatch.setattr(get_settings(), "environment", "production")
    cli.main(["launch-check"])
    assert "Nimic nu oprește deschiderea. De făcut: 1." in capsys.readouterr().out


class _Kept:
    """The session of the test, left open by the ``with`` of the command."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def __enter__(self) -> Session:
        return self.db

    def __exit__(self, *_: Any) -> None:
        return None


def test_the_database_is_compared_with_this_version(db: Session) -> None:
    got = _states(lc.database(db, get_settings()))
    assert got["database_version"] == "PASS"
    assert set(got) == {"database_version", "database_rights", "database_rules"}


def test_antivirus_must_find_the_test_file_and_be_recent(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = get_settings()
    server = FakeClamd().start()
    try:
        monkeypatch.setattr(settings, "av_backend", "clamd")
        monkeypatch.setattr(settings, "av_clamd_host", "127.0.0.1")
        monkeypatch.setattr(settings, "av_clamd_port", server.port)
        # The stand-in does not say from when its signatures are: not good enough.
        assert _states(lc.antivirus(db, settings)) == {
            "antivirus": "PASS",
            "antivirus_fresh": "FAIL",
        }
        stamp = f"{datetime.now(UTC):%a %b %d %H:%M:%S %Y}"
        monkeypatch.setattr("tests.fake_clamd.ENGINE", f"ClamAV 1.4.3/27482/{stamp}")
        assert set(_states(lc.antivirus(db, settings)).values()) == {"PASS"}
        server.mode = "garbage"
        assert _states(lc.antivirus(db, settings))["antivirus"] == "FAIL"
    finally:
        server.shutdown()
        server.server_close()
    assert lc.signatures_date("ClamAV 1.4.3/27482/Tue Dec  8 09:25:02 2026") == datetime(
        2026, 12, 8, 9, 25, 2, tzinfo=UTC
    )


def test_mail_signs_in_over_an_encrypted_connection_and_sends_nothing(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    done: list[str] = []

    class Server:
        def __init__(self, *_: Any, **__: Any) -> None: ...
        def __enter__(self) -> Server:
            return self

        def __exit__(self, *_: Any) -> None: ...
        def __getattr__(self, name: str) -> Any:
            return lambda *_, **__: done.append(name)

    settings = get_settings().model_copy(
        update={
            "smtp_host": "mail.firm.example",
            "smtp_username": "u",
            "smtp_password": SecretStr("p"),
            "smtp_starttls": False,
        }
    )
    monkeypatch.setattr(smtplib, "SMTP", Server)
    assert _states(lc.mail(db, settings)) == {"mail_encrypted": "FAIL"}
    assert done == []
    settings = settings.model_copy(update={"smtp_starttls": True})
    assert _states(lc.mail(db, settings)) == {"mail": "PASS"}
    assert done == ["starttls", "login", "noop"]


def test_the_records_of_the_senders_domain(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    zone = {"mail.firm.ro": ["v=spf1 include:x -all"], "_dmarc.firm.ro": ["v=DMARC1; p=reject"]}
    monkeypatch.setattr("app.services.mail_dns._txt", lambda name: zone.get(name, []))
    settings = get_settings().model_copy(update={"smtp_from": "no-reply@mail.firm.ro"})
    assert set(_states(lc.mail_records(db, settings)).values()) == {"PASS"}
    zone["mail.firm.ro"].append("v=spf1 -all")  # two records: receivers refuse both
    del zone["_dmarc.firm.ro"]
    assert set(_states(lc.mail_records(db, settings)).values()) == {"FAIL"}
    assert _states(lc.mail_records(db, get_settings())) == {"mail_sender": "FAIL"}


def test_public_pages_must_name_the_operator_and_not_be_a_draft() -> None:
    def page(body: str, code: int = 200) -> httpx.Response:
        return httpx.Response(code, text=body)

    good, draft = page("<p>x</p>"), page('<div data-testid="legal-draft">')
    assert _states(lc.public_pages(good, [good] * 3)) == {
        "operator": "PASS",
        "public_texts": "PASS",
    }
    assert _states(
        lc.public_pages(page('<div data-testid="operator-missing">'), [good, draft])
    ) == {
        "operator": "FAIL",
        "public_texts": "FAIL",
    }
    assert set(_states(lc.public_pages(page("", 500), [page("", 404)])).values()) == {"FAIL"}


def test_the_warnings_of_the_public_pages_have_these_names() -> None:
    """The check reads what the web application writes."""
    web = Path(__file__).resolve().parents[3] / "apps/web/src"
    texts = "".join(p.read_text(encoding="utf-8") for p in web.rglob("*.tsx"))
    for name in ("operator-missing", "legal-draft"):
        assert f'data-testid="{name}"' in texts
        assert name in SOURCE


def test_two_administrators_with_the_second_step(db: Session, make_user: Any) -> None:
    settings = get_settings()
    assert _states(lc.administrators(db, settings))["administrators"] == "FAIL"
    first = make_user(platform_admin=True)
    assert _states(lc.administrators(db, settings))["administrators"] == "TODO"
    second = make_user(platform_admin=True)
    first.mfa_enabled = True
    second.mfa_enabled = False
    db.flush()
    got = _states(lc.administrators(db, settings))
    assert (got["administrators"], got["administrators_mfa"]) == ("PASS", "TODO")


def test_reports_need_a_real_signature(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "report_signature_provider", "sandbox")
    assert _states(lc.reports(db, settings))["signing"] == "FAIL"
    monkeypatch.setattr(settings, "report_signature_provider", "own_certificate")
    got = _states(lc.reports(db, settings))
    assert (got["signing"], got["signers"]) == ("PASS", "TODO")


def test_local_files_are_not_a_real_storage(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "storage_backend", "local")
    assert _states(lc.file_storage(db, get_settings())) == {"storage_local": "FAIL"}


@pytest.mark.skipif(not os.environ.get("CA_TEST_S3_ENDPOINT"), reason="CA_TEST_S3_ENDPOINT not set")
def test_a_real_storage_server(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.storage import S3Storage

    s = get_settings()
    monkeypatch.setattr(s, "storage_backend", "s3")
    monkeypatch.setattr(s, "s3_endpoint_url", os.environ["CA_TEST_S3_ENDPOINT"])
    monkeypatch.setattr(s, "s3_access_key", SecretStr(os.environ["CA_TEST_S3_ACCESS_KEY"]))
    monkeypatch.setattr(s, "s3_secret_key", SecretStr(os.environ["CA_TEST_S3_SECRET_KEY"]))
    monkeypatch.setattr(s, "s3_bucket", "launch-check-test")
    client = S3Storage().client
    client.create_bucket(Bucket=s.s3_bucket)
    got = _states(lc.file_storage(db, s))
    assert got == {
        "storage": "PASS",
        "storage_private": "PASS",
        "storage_versions": "TODO",
        "storage_erase": "PASS",
    }
    assert not client.list_objects_v2(Bucket=s.s3_bucket).get("Contents")
