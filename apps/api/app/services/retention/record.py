"""The disposal record: one self-contained HTML page (no script, no external resource),
for the provider (whole list) or for one client (its own files only, without names)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from html import escape

from app.core.i18n import Locale, t
from app.core.retention import ItemStatus, list_label
from app.models import DisposalItem, DisposalList

CSS = (
    "body{font:14px/1.5 sans-serif;margin:32px;color:#111}"
    "table{border-collapse:collapse;width:100%;font-size:12px}"
    "th,td{border:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top}"
    "code{word-break:break-all;font-size:10px}"
    ".note{border-left:4px solid #b45309;padding:4px 12px;margin:16px 0}"
)


def _when(value: datetime | None) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if value else "—"


def render(
    row: DisposalList,
    items: Sequence[DisposalItem],
    *,
    locale: Locale,
    provider: str,
    policy_number: int,
    submitted_by: str | None,
    approved_by: str | None,
    clients: Mapping[uuid.UUID, str],
    audits: Mapping[uuid.UUID, str],
    generated_at: datetime,
    for_provider: bool,
) -> str:
    def x(key: str, **params: object) -> str:
        return escape(t(f"retention.record.{key}", locale, **params))

    facts = [
        (x("provider"), escape(provider)),
        (x("policy"), f"v{policy_number}"),
        (x("submitted"), _when(row.submitted_at) + _by(submitted_by)),
        (x("approved"), _when(row.decided_at) + _by(approved_by)),
        (x("completed"), _when(row.completed_at)),
        (x("generated"), _when(generated_at)),
    ]
    head = "".join(
        f"<th>{x(k)}</th>"
        for k in ("client", "audit", "kind", "file", "size", "sha256", "stored", "status")
    )
    body = "".join(
        "<tr>"
        f"<td>{escape(clients.get(i.client_organization_id, ''))}</td>"
        f"<td>{escape(audits.get(i.audit_id, ''))}</td>"
        f"<td>{x('kind.' + i.kind.value)}</td>"
        f"<td>{escape(i.label) if for_provider or i.client_visible else x('internal')}</td>"
        f"<td>{i.size_bytes}</td>"
        f"<td><code>{escape(i.sha256)}</code></td>"
        f"<td>{_when(i.stored_at)}</td>"
        f"<td>{x('status.' + i.status.value)}"
        f"{' ' + _when(i.disposed_at) if i.disposed_at else ''}"
        f"{' — ' + escape(i.note) if i.note else ''}</td>"
        "</tr>"
        for i in items
    )
    gone = sum(1 for i in items if i.status == ItemStatus.DISPOSED)
    title = x("title", list=list_label(row.number))
    return (
        f'<!DOCTYPE html><html lang="{escape(locale)}"><head><meta charset="utf-8">'
        f"<title>{title}</title><style>{CSS}</style></head><body><h1>{title}</h1>"
        + "".join(f"<p><strong>{k}:</strong> {v}</p>" for k, v in facts)
        + f"<p>{x('summary', disposed=gone, total=len(items))}</p>"
        + f'<p class="note">{x("backups")}</p>'
        + f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></body></html>"
    )


def _by(name: str | None) -> str:
    return f" — {escape(name)}" if name else ""
