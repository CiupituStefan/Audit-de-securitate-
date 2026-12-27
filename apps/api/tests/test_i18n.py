import json
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.i18n import catalog, negotiate_locale, t
from app.emails.render import render_email
from app.services.reports.templates import TEMPLATES
from tests.conftest import API


def test_catalogs_have_identical_keys() -> None:
    assert set(catalog("ro")) == set(catalog("en"))


def test_locale_negotiation() -> None:
    assert negotiate_locale(None) == "ro"
    assert negotiate_locale("en-US,en;q=0.9") == "en"
    assert negotiate_locale("de-DE, ro;q=0.5, en;q=0.4") == "ro"
    assert negotiate_locale("fr") == "ro"


def test_translation_parameters() -> None:
    assert "12" in t("validation.string_too_short", "en", min_length=12)


def test_errors_default_to_romanian(client: TestClient) -> None:
    r = client.post(f"{API}/auth/login", json={"email": "nobody@example.com", "password": "x"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "auth.invalid_credentials"
    assert r.json()["error"]["message"] == catalog("ro")["auth.invalid_credentials"]


def test_errors_in_english_when_requested(client: TestClient) -> None:
    r = client.post(
        f"{API}/auth/login",
        json={"email": "nobody@example.com", "password": "x"},
        headers={"Accept-Language": "en-US"},
    )
    assert r.json()["error"]["message"] == "Invalid email or password."


def test_validation_errors_are_localised(client: TestClient) -> None:
    r = client.post(
        f"{API}/auth/login", json={"email": "not-an-email"}, headers={"Accept-Language": "en"}
    )
    assert r.status_code == 422
    body = r.json()["error"]
    assert body["code"] == "validation.failed"
    fields = {f["field"]: f for f in body["fields"]}
    assert fields["email"]["code"] == "validation.invalid_email"
    assert fields["password"]["message"] == "This field is required."

    r = client.post(f"{API}/auth/login", json={"email": "not-an-email"})
    fields = {f["field"]: f for f in r.json()["error"]["fields"]}
    assert fields["password"]["message"] == "Acest câmp este obligatoriu."


def test_email_templates_render_in_both_languages() -> None:
    when = datetime(2026, 3, 5, 14, 30, tzinfo=UTC)
    ro = render_email("mfa_enabled", "ro", "Maria", when=when)
    en = render_email("mfa_enabled", "en", "Maria", when=when)
    assert ro.subject == "Autentificarea multi-factor a fost activată"
    assert "Bună ziua, Maria," in ro.body and "05.03.2026" in ro.body
    assert en.subject == "Multi-factor authentication enabled"
    assert "Hello Maria," in en.body and "March 5, 2026" in en.body


def test_every_report_section_has_a_name_in_the_web_catalogs() -> None:
    """The report form lists the sections of the template by name (Sprint 15: the ones
    added by later sprints had been forgotten and showed as raw keys)."""
    sections = {name for template in TEMPLATES.values() for name, _ in template.sections}
    messages = Path(__file__).parents[2] / "web" / "src" / "messages"
    for locale in ("ro", "en"):
        known = json.loads((messages / f"{locale}.json").read_text(encoding="utf-8"))
        assert sections <= set(known["Reports"]["section"]), locale
