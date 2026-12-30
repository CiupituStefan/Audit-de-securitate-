"""Sprint 19 — the map of what may name a person (app/core/personal_data.py) is complete."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import JSON, Enum, String
from sqlalchemy.dialects.postgresql import ARRAY

from app.core.personal_data import AREA_OF, AREAS, COLUMNS, DELETED_ROWS, Held, columns_of
from app.db.base import Base
from app.services.people.places import person_fields
from app.services.people.search import SOURCES

TABLES = Base.metadata.tables


def _speaks(column: object) -> bool:
    kind = column.type  # type: ignore[attr-defined]
    if isinstance(kind, ARRAY):
        kind = kind.item_type
    return isinstance(kind, String | JSON) and not isinstance(kind, Enum)


def test_every_column_that_can_hold_words_has_a_class() -> None:
    """A new text or JSON column fails here until somebody decides what it may hold."""
    there = {(t.name, c.name) for t in TABLES.values() for c in t.columns if _speaks(c)}
    listed = [pair for held in Held for pair in columns_of(held)]
    assert [p for p, n in Counter(listed).items() if n > 1] == [], "one class for a column"
    assert there - set(listed) == set(), "decide what these may hold about a person"
    assert set(listed) - there == set(), "no longer there"


def test_every_reference_to_an_account_is_deleted_or_counted() -> None:
    naming = {
        t.name
        for t in TABLES.values()
        for c in t.columns
        if any(fk.column.table.name == "users" for fk in c.foreign_keys)
    }
    assert set(DELETED_ROWS).isdisjoint(AREA_OF)
    assert naming == set(DELETED_ROWS) | set(AREA_OF)
    assert sum(len(v.split()) for v in AREAS.values()) == len(AREA_OF), "a table in two areas"
    for table, column in DELETED_ROWS.items():
        assert column in TABLES[table].columns


def test_the_search_knows_every_field_made_for_a_person() -> None:
    assert set(SOURCES) == set(person_fields())
    assert set(COLUMNS) <= set(TABLES)
