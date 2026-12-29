"""The client's list of problems to fix as one self-contained HTML page (no script, no
external resource), in Romanian or English."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from html import escape

from sqlalchemy.orm import Session

from app.core.i18n import Locale, t
from app.models import ClientFix
from app.services import audits as audit_svc
from app.services.fixes import following as svc
from app.services.retention.record import CSS, _when

COLUMNS = ("entry", "severity", "status", "plan", "owner", "due", "history")


def render(
    db: Session,
    organization: str,
    rows: Sequence[ClientFix],
    *,
    locale: Locale,
    generated_at: datetime,
) -> str:
    def x(key: str, **params: object) -> str:
        return escape(t(f"client_fix.record.{key}", locale, **params))

    ids = [e.id for e in rows]
    found, checked = svc.occurrences(db, ids), svc.verifications(db, ids)
    audits = svc.audits_by_id(
        db,
        [
            *(o.audit_id for group in found.values() for o in group),
            *(v.audit_id for group in checked.values() for v in group),
        ],
    )
    owners = audit_svc.user_refs(db, [e.owner_user_id for e in rows])

    def status(e: ClientFix) -> str:
        out = x(f"status.{e.status.value}")
        if e.accepted_until:
            out += f" ({x('until', date=e.accepted_until.isoformat())})"
        return out

    def level(e: ClientFix) -> str:
        o = svc.last_of(found[e.id])[0]
        if o.conclusion:  # a non-compliance has no severity
            return x(f"conclusion.{o.conclusion.value}")
        return x(f"severity.{o.severity or 'none'}")

    def past(e: ClientFix) -> str:
        lines = [
            (
                o.concluded_at,
                o.audit_id,
                x(f"conclusion.{o.conclusion.value}")
                if o.conclusion
                else x(
                    "found",
                    severity=t(f"client_fix.record.severity.{o.severity or 'none'}", locale),
                ),
            )
            for o in found[e.id]
        ] + [
            (v.created_at, v.audit_id, x(f"result.{v.result.value}")) for v in checked.get(e.id, [])
        ]
        return "<br>".join(
            f"{at.date().isoformat()} · {escape(audits[a][0].reference)} "
            f"({escape(audits[a][1])}): {text}"
            for at, a, text in sorted(lines, key=lambda i: i[0])
        )

    def owner(e: ClientFix) -> str:
        ref = owners.get(e.owner_user_id) if e.owner_user_id else None
        return escape(ref.full_name) if ref else "—"

    body = "".join(
        "<tr>"
        f"<td><strong>{svc.label(e)}</strong> — {escape(e.title)}<br>{escape(e.target)}</td>"
        f"<td>{level(e)}</td>"
        f"<td>{status(e)}</td>"
        f"<td>{escape(e.plan) if e.plan else '—'}</td>"
        f"<td>{owner(e)}</td>"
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
