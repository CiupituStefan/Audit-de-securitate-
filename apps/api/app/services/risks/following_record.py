"""The client's risk list as one self-contained HTML page (no script, no external
resource), in Romanian or English."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from html import escape

from app.core.client_risks import expired
from app.core.i18n import Locale, t
from app.models import ClientRisk
from app.services.retention.record import CSS, _when
from app.services.risks import following as svc

COLUMNS = ("entry", "level", "status", "treatment", "owner", "due", "history")


def render(
    organization: str,
    rows: Sequence[ClientRisk],
    steps: Mapping[uuid.UUID, Sequence[svc.Step]],
    owners: Mapping[uuid.UUID, str],
    *,
    locale: Locale,
    generated_at: datetime,
) -> str:
    def x(key: str, **params: object) -> str:
        return escape(t(f"client_risk.record.{key}", locale, **params))

    today = generated_at.date()

    def level(value: str | None) -> str:
        return x(f"level.{value}") if value else "—"

    def status(e: ClientRisk) -> str:
        if e.merged_into_id is not None:
            keep = next((k for k in rows if k.id == e.merged_into_id), None)
            return x("merged", entry=svc.label(keep) if keep else "")
        out = x(f"status.{e.status.value}")
        if e.accepted_until:
            late = expired(e.accepted_until, today)
            out += f" ({x('expired' if late else 'until', date=e.accepted_until.isoformat())})"
        return out

    def past(e: ClientRisk) -> str:
        return "<br>".join(
            f"{s.assessment.assessed_at.date().isoformat()} · {escape(s.audit.reference)} "
            f"({escape(s.provider)}): {level(s.assessment.level)}"
            + (f" — {x('methodology_changed')}" if s.methodology_changed else "")
            for s in steps.get(e.id, ())
        )

    def current(e: ClientRisk) -> str:
        mine = [s for s in steps.get(e.id, ()) if s.entry.id == e.id]
        return level(mine[-1].assessment.level) if mine else "—"

    body = "".join(
        "<tr>"
        f"<td><strong>{svc.label(e)}</strong> — {escape(e.title)}</td>"
        f"<td>{current(e)}</td>"
        f"<td>{status(e)}</td>"
        f"<td>{x('treatment.' + e.treatment.value) if e.treatment else '—'}"
        f"{'<br>' + escape(e.treatment_plan) if e.treatment_plan else ''}</td>"
        f"<td>{escape(owners.get(e.owner_user_id, '—')) if e.owner_user_id else '—'}</td>"
        f"<td>{e.due_date.isoformat() if e.due_date else '—'}</td>"
        f"<td>{past(e)}</td>"
        "</tr>"
        for e in rows
    )
    title = x("title", organization=organization)
    return (
        f'<!DOCTYPE html><html lang="{escape(locale)}"><head><meta charset="utf-8">'
        f"<title>{title}</title><style>{CSS}</style></head><body><h1>{title}</h1>"
        f"<p>{x('generated')}: {_when(generated_at)}</p>"
        f'<p class="note">{x("note")}</p>'
        f"<table><thead><tr>{''.join(f'<th>{x(c)}</th>' for c in COLUMNS)}</tr></thead>"
        f"<tbody>{body or f'<tr><td colspan={len(COLUMNS)}>{x("empty")}</td></tr>'}</tbody>"
        "</table></body></html>"
    )
