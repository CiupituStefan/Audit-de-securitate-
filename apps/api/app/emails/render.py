"""Localised email rendering. Templates live in ``templates/<locale>/<name>.txt``."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from app.core.i18n import Locale, normalize_locale, t

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(["html"]),
    undefined=StrictUndefined,
    keep_trailing_newline=True,
)


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    body: str
    locale: Locale


def format_datetime(value: datetime, locale: Locale) -> str:
    """Locale-aware date formatting without external dependencies."""
    if locale == "ro":
        return value.strftime("%d.%m.%Y, %H:%M UTC")
    return value.strftime("%B %d, %Y, %H:%M UTC").replace(" 0", " ")


def render_email(name: str, locale: str, name_of_user: str, **context: Any) -> RenderedEmail:
    loc = normalize_locale(locale) or "ro"
    ctx = {
        k: (format_datetime(v, loc) if isinstance(v, datetime) else v) for k, v in context.items()
    }
    body = _env.get_template(f"{loc}/{name}.txt").render(
        greeting=t("email.greeting", loc, name=name_of_user), **ctx
    )
    return RenderedEmail(subject=t(f"email.{name}.subject", loc), body=body, locale=loc)
