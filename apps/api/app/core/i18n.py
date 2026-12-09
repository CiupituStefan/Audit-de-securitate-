"""Server-side internationalisation for API messages, validation errors and emails.

Supported locales: ``ro`` (default) and ``en``. Message catalogs live in
``app/i18n/<locale>.json`` and are required to contain identical key sets
(enforced by ``tests/test_i18n.py``).
"""

from __future__ import annotations

import json
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, cast

Locale = Literal["ro", "en"]
SUPPORTED_LOCALES: tuple[Locale, ...] = ("ro", "en")
DEFAULT_LOCALE: Locale = "ro"

_CATALOG_DIR = Path(__file__).resolve().parent.parent / "i18n"
_current_locale: ContextVar[Locale] = ContextVar("current_locale", default=DEFAULT_LOCALE)


@lru_cache
def catalog(locale: Locale) -> dict[str, str]:
    with (_CATALOG_DIR / f"{locale}.json").open(encoding="utf-8") as fh:
        return cast(dict[str, str], json.load(fh))


def normalize_locale(value: str | None) -> Locale | None:
    if not value:
        return None
    base = value.strip().lower().replace("_", "-").split("-")[0]
    return base if base in SUPPORTED_LOCALES else None


def negotiate_locale(accept_language: str | None) -> Locale:
    """Pick the best supported locale from an Accept-Language header."""
    if not accept_language:
        return DEFAULT_LOCALE
    candidates: list[tuple[float, Locale]] = []
    for part in accept_language.split(","):
        lang, _, q = part.strip().partition(";q=")
        loc = normalize_locale(lang)
        if loc is None:
            continue
        try:
            weight = float(q) if q else 1.0
        except ValueError:
            weight = 0.0
        candidates.append((weight, loc))
    if not candidates:
        return DEFAULT_LOCALE
    return max(candidates, key=lambda c: c[0])[1]


def set_locale(locale: Locale) -> None:
    _current_locale.set(locale)


def get_locale() -> Locale:
    return _current_locale.get()


def t(key: str, locale: Locale | None = None, **params: Any) -> str:
    loc = locale or get_locale()
    template = catalog(loc).get(key) or catalog(DEFAULT_LOCALE).get(key) or key
    try:
        return template.format(**params)
    except (KeyError, IndexError):
        return template
