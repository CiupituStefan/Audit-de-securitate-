"""Sprint 18 — nothing is forgotten silently by the data export.

Every table and every page of the API is either in a section of the export or on a list
that says why it is not. A new one fails here until somebody decides.
"""

from __future__ import annotations

import subprocess
import sys
from collections import Counter
from pathlib import Path

import app.models  # noqa: F401
from app.core.rbac import ROLE_PERMISSIONS, Permission, Role
from app.db.base import Base
from app.main import create_app
from app.services.export import labels
from app.services.export.collect import (
    PREFIXES_LEFT_OUT,
    ROUTES_LEFT_OUT,
    SECTIONS,
    TABLES_LEFT_OUT,
)
from tests.conftest import API
from tests.test_route_guards import routes


def pages() -> set[str]:
    return {r.path.removeprefix(API) for r in routes(create_app()) if "GET" in r.methods}


def test_every_table_is_in_the_export_or_left_out_for_a_reason() -> None:
    tables = set(Base.metadata.tables)
    inside = {t for s in SECTIONS for t in s.tables}
    assert len(tables) > 90 and len(inside) > 50
    assert tables - inside - set(TABLES_LEFT_OUT) == set(), "add to a section or say why not"
    assert (inside | set(TABLES_LEFT_OUT)) - tables == set(), "no longer exists"
    assert inside & set(TABLES_LEFT_OUT) == set()


def test_every_page_is_in_the_export_or_left_out_for_a_reason() -> None:
    inside = {r for s in SECTIONS for r in s.routes}
    known = inside | set(ROUTES_LEFT_OUT)
    assert len(inside) > 70
    left = {p for p in pages() - known if not p.startswith(tuple(PREFIXES_LEFT_OUT))}
    assert left == set(), "add to a section or say why not"
    assert known - pages() == set(), "no longer exists"
    assert inside & set(ROUTES_LEFT_OUT) == set()
    for reason in (*ROUTES_LEFT_OUT.values(), *TABLES_LEFT_OUT.values()):
        assert len(reason) > 10


def test_every_section_and_column_has_a_name_in_both_languages() -> None:
    keys = [s.key for s in SECTIONS]
    assert max(Counter(keys).values()) == 1
    assert {s.chapter for s in SECTIONS} == set(labels.CHAPTERS)
    for names in (labels.CHAPTERS, labels.SECTIONS, labels.FIELDS, labels.TEXT, labels.FILE_STATUS):
        for key, words in names.items():
            assert len(words) == 2 and all(words), key
    assert set(keys) == set(labels.SECTIONS)
    for section in SECTIONS:
        assert section.columns, section.key
        for column in section.columns:
            assert column.label in labels.FIELDS, (section.key, column.label)


def test_the_words_for_values_are_those_of_the_web_pages() -> None:
    script = Path(__file__).parents[1] / "scripts" / "build_export_labels.py"
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(script), "--check"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_only_client_administrators_have_the_right() -> None:
    having = {role for role, p in ROLE_PERMISSIONS.items() if Permission.CLIENT_DATA_EXPORT in p}
    assert having == {Role.CLIENT_ADMIN, Role.ORG_ADMIN}  # org_admin: only inside a client
