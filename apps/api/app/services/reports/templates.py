"""Versioned report templates (Sprint 06).

A template turns (snapshot, human text, auditor decisions, version metadata) into a
neutral *document model*: a list of blocks (headings, paragraphs, key/value lists,
tables). Renderers (``render.py``) turn the document model into HTML or PDF and escape
every value; templates never produce markup.

Templates are append-only: ``TEMPLATES[(key, version)]``. Changing what a template
produces requires a new version number, so that a stored report version re-renders to
the same bytes (pinned by a test).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.core.client_risks import compare
from app.core.reports import ReportKind
from app.services.reports.i18n import t

Block = dict[str, Any]
Decisions = dict[tuple[str, str], dict[str, Any]]


@dataclass
class Document:
    title: str
    subtitle: str
    final: bool
    lang: str
    header: str
    blocks: list[Block] = field(default_factory=list)


@dataclass
class Context:
    snapshot: dict[str, Any]
    meta: dict[str, Any]  # version metadata (ids, status, author, approver, ...)
    texts: dict[str, str | None]  # human-authored fields
    decisions: Decisions
    lang: str
    final: bool

    def t(self, key: str, **params: Any) -> str:
        return t(self.lang, key, **params)

    def v(self, value: Any) -> str:
        if value is None or value == "" or value == []:
            return t(self.lang, "none")
        if isinstance(value, bool):
            return t(self.lang, "yes" if value else "no")
        if isinstance(value, list):
            return ", ".join(str(x) for x in value)
        return str(value)

    def decision(self, item_type: str, item_id: str) -> dict[str, Any] | None:
        return self.decisions.get((item_type, item_id))


# --- helpers ---------------------------------------------------------------------------


def h(level: int, text: str) -> Block:
    return {"t": f"h{level}", "text": text}


def p(text: str, style: str = "normal") -> Block:
    return {"t": "p", "text": text, "style": style}


def kv(rows: list[tuple[str, str]]) -> Block:
    return {"t": "kv", "rows": [[a, b] for a, b in rows]}


def table(head: list[str], rows: list[list[str]], widths: list[float] | None = None) -> Block:
    return {"t": "table", "head": head, "rows": rows, "widths": widths}


def bullets(items: list[str]) -> Block:
    return {"t": "ul", "items": items}


RISK_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


def _included(c: Context, item_type: str, item: dict[str, Any]) -> bool:
    """A confirmed item stays in the confirmed sections unless the auditor rejected it."""
    d = c.decision(item_type, item["id"])
    return item["category"] == "confirmed" and not (d and d["decision"] == "REJECT")


def _excluded(c: Context, item_type: str, item: dict[str, Any]) -> bool:
    d = c.decision(item_type, item["id"])
    return item["category"] == "confirmed" and bool(d and d["decision"] == "REJECT")


def _decision_text(c: Context, item_type: str, item_id: str) -> tuple[str, str]:
    d = c.decision(item_type, item_id)
    if d is None:
        return c.t("decision.none"), c.t("none")
    return c.t(f"decision.{d['decision']}"), d["justification"]


def _risk(c: Context, m: dict[str, Any]) -> str:
    r = m.get("risk")
    if r is None:
        return c.t("risk.none")
    score = r["score"] if r["score"] is not None else c.t("none")
    return f"{r['level']} ({score}; v{r['model_version']})"


def _cvss(c: Context, m: dict[str, Any]) -> str:
    cv = m["cvss"]
    if cv["base_score"] is None:
        return "UNKNOWN"
    return f"{cv['base_score']} ({cv['version']})"


def _epss(c: Context, m: dict[str, Any]) -> str:
    e = m["epss"]
    if e["score"] is None:
        return c.t("none")
    out = f"{e['score']} ({e['date']})"
    return f"{out} — {c.t('epss.stale')}" if e["stale"] else out


def _finding_label(f: dict[str, Any]) -> str:
    return str(f["title"] or f["rule_id"])


# --- shared sections --------------------------------------------------------------------


def sec_control(c: Context) -> list[Block]:
    m = c.meta
    rows = [
        (c.t("ctl.report_id"), m["report_id"]),
        (c.t("ctl.version"), str(m["number"])),
        (c.t("ctl.version_id"), m["version_id"]),
        (c.t("ctl.previous"), c.v(m.get("previous_version_id"))),
        (c.t("ctl.reason"), c.v(m.get("reason"))),
        (c.t("ctl.status"), m["status"]),
        (c.t("ctl.audit"), f"{c.snapshot['audit']['reference']} ({c.snapshot['audit']['id']})"),
        (c.t("ctl.template"), f"{m['template_key']}@{m['template_version']}"),
        (c.t("ctl.risk_model"), c.v(m.get("risk_model_version"))),
        (c.t("ctl.generated"), m["generated_at"]),
        (c.t("ctl.dataset"), m["snapshot_sha256"]),
        (c.t("ctl.author"), c.v(m.get("author"))),
        (c.t("ctl.auditor_review"), c.v(m.get("auditor_reviewer"))),
        (c.t("ctl.approver"), c.v(m.get("approver"))),
        (c.t("ctl.language"), c.lang.upper()),
    ]
    blocks = [h(1, c.t("sec.control")), kv(rows)]
    if not c.final:
        blocks.append(p(c.t("ctl.draft_notice"), "warning"))
    return blocks


def sec_identification(c: Context) -> list[Block]:
    a = c.snapshot["audit"]
    period = f"{c.v(a['start_date'])} \u2013 {c.v(a['end_date'])}"
    return [
        h(1, c.t("sec.identification")),
        kv(
            [
                (c.t("id.reference"), a["reference"]),
                (c.t("id.title"), a["title"]),
                (c.t("id.client"), c.v(a["client"])),
                (c.t("id.provider"), c.v(a["provider"])),
                (c.t("id.lead"), c.v(a["lead_auditor"])),
                (c.t("id.period"), period),
                (c.t("id.audit_status"), a["status"]),
            ]
        ),
    ]


def sec_scope(c: Context) -> list[Block]:
    s = c.snapshot["scope"]
    blocks: list[Block] = [h(1, c.t("sec.scope"))]
    if s is None:
        return [*blocks, p(c.t("scope.none"), "warning")]
    blocks.append(
        kv(
            [
                (c.t("scope.version"), str(s["version"])),
                (c.t("scope.objectives"), c.v(s["objectives"])),
                (c.t("scope.systems"), c.v(s["systems"])),
                (c.t("scope.domains"), c.v(s["domains"])),
                (c.t("scope.networks"), c.v(s["networks"])),
                (c.t("scope.cloud"), c.v(s["cloud_services"])),
                (c.t("scope.exclusions"), c.v(s["exclusions"])),
                (c.t("scope.frameworks"), c.v(s["frameworks"])),
                (c.t("scope.approved"), f"{c.v(s['approved_by'])} ({c.v(s['approved_at'])})"),
            ]
        )
    )
    auths = c.snapshot["authorizations"]
    if auths:
        blocks.append(h(2, c.t("scope.authorizations")))
        blocks.append(
            table(
                [c.t("col.version"), c.t("ctl.status"), c.t("col.valid"), c.t("ctl.approver")],
                [
                    [
                        str(x["version"]),
                        x["status"],
                        f"{x['valid_from']} \u2013 {x['valid_until']}",
                        c.v(x["approved_by"]),
                    ]
                    for x in auths
                ],
            )
        )
    return blocks


def limitation_items(c: Context, *, technical: bool) -> list[str]:
    s = c.snapshot
    items = [c.t("lim.absence"), c.t("lim.model"), c.t("lim.exceptions")]
    for f in s["feeds"]:
        if f["freshness"] != "fresh":
            items.append(c.t("lim.feed", source=f["source"], freshness=f["freshness"]))
    stale = sum(1 for m in s["vulnerabilities"] if m["epss"]["stale"])
    if stale:
        items.append(c.t("lim.epss_stale", n=stale))
    inv = s["inventory"]
    if inv["collected_unmapped"] or inv["manual_without_cpe"]:
        items.append(
            c.t(
                "lim.unmapped",
                n=inv["collected_unmapped"],
                m=inv["manual_without_cpe"],
                map=inv["map_version"],
            )
        )
    unconfirmed = sum(1 for x in s["findings"] if x["category"] == "unconfirmed") + sum(
        1 for x in s["vulnerabilities"] if x["category"] == "unconfirmed"
    )
    if unconfirmed:
        items.append(c.t("lim.unconfirmed", n=unconfirmed))
    incomplete = sum(1 for e in s["evidence"] if e["outcome"] != "success")
    if incomplete and technical:
        items.append(c.t("lim.evidence_incomplete", n=incomplete))
    for fw in s["compliance"]["frameworks"]:
        if fw["completeness"] != "COMPLETE":
            # An own list may be declared incomplete without saying what is missing.
            note = fw["completeness_note"]
            items.append(
                c.t("lim.compliance_incomplete", name=fw["name"], note=note[c.lang])
                if note
                else c.t("lim.compliance_partial", name=fw["name"])
            )
    scope = s["scope"]
    if scope and scope["limitations"]:
        items.append(c.t("lim.scope_text", text=scope["limitations"]))
    if scope and scope["exclusions"]:
        items.append(c.t("lim.exclusions", items=", ".join(scope["exclusions"])))
    if c.texts.get("limitations_note"):
        items.append(c.t("lim.auditor", text=c.texts["limitations_note"]))
    return items


def sec_limitations(c: Context) -> list[Block]:
    return [h(1, c.t("sec.limitations")), bullets(limitation_items(c, technical=False))]


def sec_tech_limitations(c: Context) -> list[Block]:
    return [h(1, c.t("sec.tech_limitations")), bullets(limitation_items(c, technical=True))]


def sec_conclusion(c: Context) -> list[Block]:
    text = c.texts.get("auditor_conclusion")
    return [
        h(1, c.t("sec.conclusion")),
        p(text, "quote") if text else p(c.t("conclusion.missing"), "warning"),
    ]


def sec_annex(c: Context) -> list[Block]:
    ev = c.snapshot["evidence"]
    blocks: list[Block] = [h(1, c.t("sec.annex"))]
    if not ev:
        return [*blocks, p(c.t("annex.none"))]
    rows = []
    for e in ev:
        d, _just = _decision_text(c, "evidence", e["id"])
        rows.append(
            [
                e["id"],
                f"{e['check_type']} — {e['target']}",
                c.v(e["asset"]),
                f"{c.snapshot['audit']['reference']}",
                e["collected_at"],
                e["source"],
                e["sha256"],
                f"{e['scanner']} {e['scanner_version']}",
                f"{e['profile']} / task {e['task_id']}"
                + (f" / agent {e['executor_id']}" if e["executor_id"] else ""),
                f"{e['validation']} ({c.v(e['reviewed_by'])}); {d}",
                c.v(e["findings"]),
            ]
        )
    blocks.append(
        table(
            [
                c.t("col.id"),
                c.t("col.check"),
                c.t("col.asset"),
                c.t("ctl.audit"),
                c.t("col.collected"),
                c.t("col.source"),
                c.t("col.sha256"),
                c.t("col.tool_version"),
                c.t("col.collector"),
                c.t("col.verification"),
                c.t("col.linked"),
            ],
            rows,
            widths=[1.0, 1.4, 0.9, 0.7, 1.0, 0.6, 1.6, 0.9, 1.3, 1.1, 1.0],
        )
    )
    return blocks


def sec_documents(c: Context) -> list[Block]:
    docs = c.snapshot["documents"]
    blocks: list[Block] = [h(1, c.t("sec.documents")), p(c.t("documents.note"), "muted")]
    if not docs:
        return [*blocks, p(c.t("documents.none"))]
    blocks.append(
        table(
            [
                c.t("col.file"),
                c.t("col.type"),
                c.t("col.sha256"),
                c.t("col.antivirus"),
                c.t("col.author"),
            ],
            [
                [d["filename"], d["kind"], d["sha256"], d["scan_status"], c.v(d["uploaded_by"])]
                for d in docs
            ],
            widths=[2.0, 1.4, 2.6, 0.9, 1.3],
        )
    )
    return blocks


# --- executive ---------------------------------------------------------------------------


def _confirmed_vulns(c: Context) -> list[dict[str, Any]]:
    return [m for m in c.snapshot["vulnerabilities"] if _included(c, "vulnerability", m)]


def sec_summary(c: Context) -> list[Block]:
    text = c.texts.get("executive_summary")
    return [
        h(1, c.t("sec.summary")),
        p(text, "quote") if text else p(c.t("summary.missing"), "warning"),
    ]


def sec_overall(c: Context) -> list[Block]:
    vulns = _confirmed_vulns(c)
    levels = [m["risk"]["level"] for m in vulns if m.get("risk")]
    known = [lv for lv in levels if lv in RISK_ORDER]
    unknown = len(vulns) - len(known)
    blocks: list[Block] = [h(1, c.t("sec.overall"))]
    if known:
        top = min(known, key=RISK_ORDER.index)
        blocks.append(p(c.t("overall.level", level=top), "strong"))
    else:
        blocks.append(p(c.t("overall.none"), "warning"))
    if unknown:
        blocks.append(p(c.t("overall.unknown", n=unknown), "warning"))
    model = c.snapshot.get("risk_model") or {}
    blocks.append(p(c.t("overall.method", version=c.v(model.get("version")))))
    dist: dict[str, int] = {}
    for m in vulns:
        lv = m["risk"]["level"] if m.get("risk") else c.t("risk.none")
        dist[lv] = dist.get(lv, 0) + 1
    if dist:
        order = [*RISK_ORDER, "UNKNOWN", "INSUFFICIENT_DATA", c.t("risk.none")]
        blocks.append(h(2, c.t("overall.distribution")))
        blocks.append(
            table(
                [c.t("col.level"), c.t("col.count")],
                [[lv, str(dist[lv])] for lv in order if lv in dist],
            )
        )
    return blocks


def _vuln_rows(c: Context, items: list[dict[str, Any]]) -> list[list[str]]:
    return [
        [
            m["cve"],
            c.v(m["asset"]),
            f"{m['product']} {c.v(m['version'])}",
            _cvss(c, m),
            _epss(c, m),
            _risk(c, m),
            c.v(m["kev"]["listed"]),
        ]
        for m in items
    ]


def _vuln_head(c: Context) -> list[str]:
    return [
        c.t("col.cve"),
        c.t("col.asset"),
        c.t("col.product"),
        c.t("col.cvss"),
        c.t("col.epss"),
        c.t("col.risk"),
        c.t("col.kev"),
    ]


def sec_critical(c: Context) -> list[Block]:
    items = [
        m
        for m in _confirmed_vulns(c)
        if m.get("risk") and m["risk"]["level"] in ("CRITICAL", "HIGH")
    ]
    blocks: list[Block] = [h(1, c.t("sec.critical"))]
    if not items:
        return [*blocks, p(c.t("critical.none"))]
    items.sort(key=lambda m: (RISK_ORDER.index(m["risk"]["level"]), m["cve"], m["id"]))
    return [
        *blocks,
        p(c.t("vulns.scores_note"), "muted"),
        table(_vuln_head(c), _vuln_rows(c, items)),
    ]


def sec_deficiencies(c: Context) -> list[Block]:
    finds = [
        f
        for f in c.snapshot["findings"]
        if _included(c, "finding", f) and f["severity"] in ("high", "critical")
    ]
    controls = [
        (fw["name"], ctl)
        for fw in c.snapshot["compliance"]["frameworks"]
        for ctl in fw["controls"]
        if ctl["status"] == "NON_COMPLIANT"
    ]
    blocks: list[Block] = [h(1, c.t("sec.deficiencies"))]
    if not finds and not controls:
        return [*blocks, p(c.t("deficiencies.none"))]
    if finds:
        blocks.append(
            table(
                [c.t("col.finding"), c.t("col.severity"), c.t("col.asset"), c.t("col.target")],
                [[_finding_label(f), f["severity"], c.v(f["asset"]), f["target"]] for f in finds],
            )
        )
    if controls:
        blocks.append(
            table(
                [c.t("col.framework"), c.t("col.control"), c.t("ctl.status")],
                [[fw, ctl["id"], ctl["status"]] for fw, ctl in controls],
            )
        )
    return blocks


def _remediation_rows(c: Context) -> list[list[str]]:
    rows = []
    for m in _confirmed_vulns(c):
        for r in m["remediation"]:
            rows.append(
                [
                    r["priority"],
                    m["cve"],
                    c.v(m["asset"]),
                    r["recommendation"],
                    c.v(r["due_date"]),
                    r["status"],
                ]
            )
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "UNSET": 4}
    rows.sort(key=lambda r: (order.get(r[0], 9), r[1], r[2]))
    return rows


def sec_recommendations(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.recommendations"))]
    if c.texts.get("recommendations"):
        blocks += [
            h(2, c.t("recommendations.auditor")),
            p(str(c.texts["recommendations"]), "quote"),
        ]
    rows = _remediation_rows(c)
    if rows:
        blocks.append(
            table(
                [
                    c.t("col.priority"),
                    c.t("col.cve"),
                    c.t("col.asset"),
                    c.t("col.recommendation"),
                    c.t("col.due"),
                    c.t("ctl.status"),
                ],
                rows,
                widths=[0.6, 1.1, 1.0, 3.2, 0.8, 1.0],
            )
        )
    elif not c.texts.get("recommendations"):
        blocks.append(p(c.t("recommendations.none")))
    return blocks


# --- technical ---------------------------------------------------------------------------


def sec_assets(c: Context) -> list[Block]:
    assets = c.snapshot["assets"]
    blocks: list[Block] = [h(1, c.t("sec.assets"))]
    if not assets:
        return [*blocks, p(c.t("assets.none"))]
    return [
        *blocks,
        table(
            [
                c.t("col.asset"),
                c.t("col.type"),
                c.t("col.environment"),
                c.t("col.criticality"),
                c.t("col.exposure"),
                c.t("col.verification"),
            ],
            [
                [
                    a["name"] + (f" ({a['hostname']})" if a["hostname"] else ""),
                    a["type"],
                    a["environment"],
                    a["criticality"],
                    a["exposure"],
                    f"{a['verification_status']} / {a['source']}",
                ]
                for a in assets
            ],
        ),
    ]


def sec_methods(c: Context) -> list[Block]:
    methods = c.snapshot["methods"]
    blocks: list[Block] = [h(1, c.t("sec.methods"))]
    scope = c.snapshot["scope"]
    if scope and scope["methodology"]:
        blocks.append(p(scope["methodology"]))
    if not methods:
        return [*blocks, p(c.t("methods.none"))]
    return [
        *blocks,
        table(
            [
                c.t("col.check"),
                c.t("col.profile"),
                c.t("col.tool"),
                c.t("col.tool_version"),
                c.t("col.source"),
            ],
            [list(m) for m in methods],
        ),
    ]


def sec_results(c: Context) -> list[Block]:
    finds = [f for f in c.snapshot["findings"] if _included(c, "finding", f)]
    blocks: list[Block] = [h(1, c.t("sec.results"))]
    if not finds:
        return [*blocks, p(c.t("results.none"))]
    return [
        *blocks,
        table(
            [
                c.t("col.finding"),
                c.t("col.severity"),
                c.t("col.confidence"),
                c.t("col.status"),
                c.t("col.asset"),
                c.t("col.target"),
                c.t("col.reviewed_by"),
                c.t("col.evidence"),
            ],
            [
                [
                    _finding_label(f),
                    f["severity"],
                    f["confidence"],
                    f["status"],
                    c.v(f["asset"]),
                    f["target"],
                    c.v(f["reviewed_by"]),
                    str(len(f["evidence"])),
                ]
                for f in finds
            ],
        ),
    ]


def sec_vulns(c: Context) -> list[Block]:
    vulns = _confirmed_vulns(c)
    blocks: list[Block] = [h(1, c.t("sec.vulns")), p(c.t("vulns.scores_note"), "muted")]
    if not vulns:
        return [*blocks, p(c.t("vulns.none"))]
    blocks.append(table(_vuln_head(c), _vuln_rows(c, vulns)))
    hist = []
    for m in vulns:
        for e in m["history"]:
            if e["to"] or e["note"]:
                hist.append(
                    [
                        m["cve"],
                        e["at"],
                        f"{c.v(e['from'])} → {c.v(e['to'])}",
                        c.v(e["by"]),
                        c.v(e["note"]),
                    ]
                )
    if hist:
        blocks.append(h(2, c.t("col.history")))
        blocks.append(
            table(
                [
                    c.t("col.cve"),
                    c.t("col.date"),
                    c.t("ctl.status"),
                    c.t("col.reviewed_by"),
                    c.t("col.justification"),
                ],
                hist,
            )
        )
    return blocks


def sec_unconfirmed(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.unconfirmed")), p(c.t("unconfirmed.note"), "warning")]
    rows = []
    for f in c.snapshot["findings"]:
        if f["category"] == "unconfirmed":
            d, just = _decision_text(c, "finding", f["id"])
            rows.append([_finding_label(f), f["status"], c.v(f["asset"]), d, just])
    for m in c.snapshot["vulnerabilities"]:
        if m["category"] == "unconfirmed":
            d, just = _decision_text(c, "vulnerability", m["id"])
            rows.append(
                [
                    f"{m['cve']} — {m['product']} {c.v(m['version'])}",
                    f"{m['status']} / {m['match_class']}",
                    c.v(m["asset"]),
                    d,
                    just,
                ]
            )
    if not rows:
        return [*blocks, p(c.t("unconfirmed.none"))]
    return [
        *blocks,
        table(
            [
                c.t("col.finding"),
                c.t("col.status"),
                c.t("col.asset"),
                c.t("col.decision"),
                c.t("col.justification"),
            ],
            rows,
            widths=[2.2, 1.6, 1.0, 1.0, 2.2],
        ),
    ]


def sec_false_positives(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.false_positives"))]
    rows = [
        [_finding_label(f), f["status"], c.v(f["asset"]), c.v(f["review_note"])]
        for f in c.snapshot["findings"]
        if f["category"] == "false_positive"
    ]
    rows += [
        [m["cve"], m["status"], c.v(m["asset"]), c.v(m["decision_note"])]
        for m in c.snapshot["vulnerabilities"]
        if m["category"] == "false_positive"
    ]
    if rows:
        blocks.append(
            table(
                [c.t("col.finding"), c.t("col.status"), c.t("col.asset"), c.t("col.justification")],
                rows,
            )
        )
    else:
        blocks.append(p(c.t("fp.none")))
    excluded = []
    for item_type, items, label in (
        ("finding", c.snapshot["findings"], _finding_label),
        ("vulnerability", c.snapshot["vulnerabilities"], lambda m: m["cve"]),
    ):
        for it in items:
            if _excluded(c, item_type, it):
                _d, just = _decision_text(c, item_type, it["id"])
                excluded.append([label(it), it["status"], c.v(it["asset"]), just])
    if excluded:
        blocks += [
            h(2, c.t("excluded.title")),
            table(
                [c.t("col.finding"), c.t("col.status"), c.t("col.asset"), c.t("col.justification")],
                excluded,
            ),
        ]
    exc = [
        [
            m["cve"],
            x["kind"],
            x["status"],
            f"{x['starts_on']} \u2013 {x['expires_on']}",
            _risk(c, m),
        ]
        for m in c.snapshot["vulnerabilities"]
        for x in m["exceptions"]
    ]
    blocks.append(h(2, c.t("exc.title")))
    if exc:
        blocks.append(
            table(
                [
                    c.t("col.cve"),
                    c.t("col.exception"),
                    c.t("ctl.status"),
                    c.t("col.valid"),
                    c.t("col.risk"),
                ],
                exc,
            )
        )
    else:
        blocks.append(p(c.t("exc.none")))
    return blocks


def sec_evidence(c: Context) -> list[Block]:
    ev = c.snapshot["evidence"]
    blocks: list[Block] = [h(1, c.t("sec.evidence")), p(c.t("evidence.summary", n=len(ev)))]
    counts: dict[tuple[str, str], int] = {}
    for e in ev:
        counts[(e["outcome"], e["validation"])] = counts.get((e["outcome"], e["validation"]), 0) + 1
    if counts:
        blocks.append(
            table(
                [c.t("col.outcome"), c.t("col.verification"), c.t("col.count")],
                [[o, v, str(n)] for (o, v), n in sorted(counts.items())],
            )
        )
    return blocks


def sec_tech_recommendations(c: Context) -> list[Block]:
    blocks = sec_recommendations(c)
    blocks[0] = h(1, c.t("sec.tech_recommendations"))
    return blocks


def sec_remediation(c: Context) -> list[Block]:
    rows = []
    for m in c.snapshot["vulnerabilities"]:
        if m["category"] != "confirmed":
            continue
        last = m["retests"][-1] if m["retests"] else None
        for r in m["remediation"] or [None]:
            if r is None and last is None:
                continue
            rows.append(
                [
                    m["cve"],
                    c.v(m["asset"]),
                    r["status"] if r else c.t("none"),
                    f"{last['result']} ({last['method']}, {last['performed_at']})"
                    if last
                    else c.t("none"),
                ]
            )
    blocks: list[Block] = [h(1, c.t("sec.remediation"))]
    if not rows:
        return [*blocks, p(c.t("remediation.none"))]
    return [
        *blocks,
        table([c.t("col.cve"), c.t("col.asset"), c.t("ctl.status"), c.t("col.retest")], rows),
    ]


# --- compliance ---------------------------------------------------------------------------


def _frameworks(c: Context) -> list[dict[str, Any]]:
    fws: list[dict[str, Any]] = c.snapshot["compliance"]["frameworks"]
    return fws


def _ctl_title(c: Context, ctl: dict[str, Any]) -> str:
    title = ctl.get("title")
    return title[c.lang] if title else c.t("title.not_reproduced")


def sec_frameworks(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.frameworks")), p(c.t("compliance.disclaimer"), "warning")]
    fws = _frameworks(c)
    if not fws:
        return [*blocks, p(c.t("frameworks.none"))]
    return [
        *blocks,
        table(
            [c.t("col.framework"), c.t("col.version"), c.t("col.completeness"), c.t("col.source")],
            [[f["name"], f["version"], f["completeness"], f["source"]] for f in fws],
        ),
    ]


def sec_controls(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.controls"))]
    for fw in _frameworks(c):
        blocks.append(h(2, f"{fw['name']} {fw['version']}"))
        blocks.append(
            table(
                [
                    c.t("col.control"),
                    c.t("col.title"),
                    c.t("ctl.status"),
                    c.t("col.justification"),
                    c.t("col.evidence"),
                    c.t("col.assessor"),
                    c.t("col.date"),
                ],
                [
                    [
                        ctl["id"],
                        _ctl_title(c, ctl),
                        ctl["status"],
                        c.v(ctl["justification"]),
                        str(len(ctl["evidence_refs"]) + len(ctl["finding_refs"])),
                        c.v(ctl["assessed_by"]),
                        c.v(ctl["assessed_at"]),
                    ]
                    for ctl in fw["controls"]
                ],
                widths=[0.8, 2.0, 1.2, 2.4, 0.6, 1.0, 1.0],
            )
        )
    if len(blocks) == 1:
        blocks.append(p(c.t("frameworks.none")))
    return blocks


def sec_compliance_deficiencies(c: Context) -> list[Block]:
    bad = ("NON_COMPLIANT", "PARTIALLY_COMPLIANT", "INSUFFICIENT_EVIDENCE")
    rows = [
        [fw["name"], ctl["id"], ctl["status"], c.v(ctl["justification"])]
        for fw in _frameworks(c)
        for ctl in fw["controls"]
        if ctl["status"] in bad
    ]
    blocks: list[Block] = [h(1, c.t("sec.compliance_deficiencies"))]
    if not rows:
        return [*blocks, p(c.t("compliance.no_deficiencies"))]
    return [
        *blocks,
        table(
            [c.t("col.framework"), c.t("col.control"), c.t("ctl.status"), c.t("col.justification")],
            rows,
        ),
    ]


def sec_compliance_recommendations(c: Context) -> list[Block]:
    rows = [
        [fw["name"], ctl["id"], ctl["recommendation"]]
        for fw in _frameworks(c)
        for ctl in fw["controls"]
        if ctl["recommendation"]
    ]
    blocks: list[Block] = [h(1, c.t("sec.compliance_recommendations"))]
    if not rows:
        return [*blocks, p(c.t("recommendations.none"))]
    return [
        *blocks,
        table([c.t("col.framework"), c.t("col.control"), c.t("col.recommendation")], rows),
    ]


def sec_not_applicable(c: Context) -> list[Block]:
    rows = [
        [fw["name"], ctl["id"], c.v(ctl["justification"])]
        for fw in _frameworks(c)
        for ctl in fw["controls"]
        if ctl["status"] == "NOT_APPLICABLE"
    ]
    blocks: list[Block] = [h(1, c.t("sec.not_applicable"))]
    if not rows:
        return [*blocks, p(c.t("na.none"))]
    return [
        *blocks,
        table([c.t("col.framework"), c.t("col.control"), c.t("col.justification")], rows),
    ]


def sec_interpretation(c: Context) -> list[Block]:
    items = [
        c.t("interpretation.text", name=fw["name"])
        for fw in _frameworks(c)
        if fw["requires_human_interpretation"]
    ]
    blocks: list[Block] = [h(1, c.t("sec.interpretation"))]
    return [*blocks, bullets(items) if items else p(c.t("interpretation.none"))]


# Sprint 17 (compliance v5): what each conclusion rests on, whose list was used and which
# frameworks of the scope have no conclusion.


def sec_frameworks_v5(c: Context) -> list[Block]:
    blocks: list[Block] = [h(1, c.t("sec.frameworks")), p(c.t("compliance.disclaimer"), "warning")]
    missing: list[dict[str, Any]] = c.snapshot["compliance"]["unassessed"]
    left_out = {m["key"] for m in missing}
    fws = [f for f in _frameworks(c) if f["key"] not in left_out]
    if fws:
        blocks.append(
            table(
                [
                    c.t("col.framework"),
                    c.t("col.version"),
                    c.t("col.list"),
                    c.t("col.assessed"),
                    c.t("col.completeness"),
                    c.t("col.source"),
                ],
                [
                    [
                        f["name"],
                        f["version"],
                        c.t(f"list.{f['list_owner']}"),
                        c.t(
                            "list.assessed",
                            n=sum(x["status"] != "NOT_ASSESSED" for x in f["controls"]),
                            total=len(f["controls"]),
                        ),
                        f["completeness"],
                        f["source"],
                    ]
                    for f in fws
                ],
                widths=[1.8, 0.9, 1.6, 0.9, 1.1, 2.2],
            )
        )
    else:
        blocks.append(p(c.t("frameworks.none_assessed")))
    if missing:
        blocks += [
            h(2, c.t("frameworks.not_assessed")),
            p(c.t("frameworks.not_assessed_text"), "warning"),
            table(
                [c.t("col.framework"), c.t("col.reason")],
                [[m["name"], c.t(f"frameworks.reason.{m['reason']}")] for m in missing],
            ),
        ]
    return blocks


def _source_text(c: Context, s: dict[str, Any]) -> str:
    out = c.t(f"source.{s['kind']}")
    if s["kind"] == "observation":
        out += f" ({c.t('source.method.' + s['method'])}, {s['on']}, {s['label']}): {s['text']}"
    else:
        out += f": {s['label']}"
        if s["sha256"]:
            out += f" (SHA-256 {s['sha256'][:16]}…)"
    if s["problem"]:
        out += f" — {c.t('source.problem.' + s['problem'])}"
    return out


def sec_control_sources(c: Context) -> list[Block]:
    """Every "compliant" and "partially compliant" conclusion with its sources, and any
    other conclusion that has some."""
    blocks: list[Block] = [h(1, c.t("sec.control_sources")), p(c.t("sources.text"))]
    empty = True
    for fw in _frameworks(c):
        rows = [
            [ctl["id"], ctl["status"], _source_text(c, s)]
            for ctl in fw["controls"]
            for s in ctl["sources"]
        ]
        rows += [
            [ctl["id"], ctl["status"], c.t("source.none")]
            for ctl in fw["controls"]
            if ctl["status"] in ("COMPLIANT", "PARTIALLY_COMPLIANT") and not ctl["sources"]
        ]
        if rows:
            empty = False
            blocks += [
                h(2, f"{fw['name']} {fw['version']}"),
                table(
                    [c.t("col.control"), c.t("ctl.status"), c.t("col.rests_on")],
                    rows,
                    widths=[0.8, 1.3, 5.0],
                ),
            ]
    return blocks if not empty else [*blocks, p(c.t("sources.none"))]


def sec_earlier_noncompliances(c: Context) -> list[Block]:
    """Non-compliances of earlier audits the client asked this one to check. The result is
    this audit's; the conclusion is the earlier audit's."""
    items: list[dict[str, Any]] = c.snapshot["earlier_noncompliances"]
    blocks: list[Block] = [
        h(1, c.t("sec.earlier_noncompliances")),
        p(c.t("earlier_nc.disclaimer")),
    ]
    if not items:
        return [*blocks, p(c.t("earlier_nc.none"))]
    return [
        *blocks,
        table(
            [
                c.t("col.id"),
                c.t("col.control"),
                c.t("earlier_nc.col.conclusion"),
                c.t("earlier.col.result"),
                c.t("earlier.col.on"),
                c.t("earlier.note"),
            ],
            [
                [
                    i["reference"],
                    f"{i['title']} — {i['target']}",
                    i["conclusion"] or c.t("none"),
                    c.t(f"earlier.result.{i['result'] or 'none'}"),
                    (i["checked_at"] or "")[:10] or c.t("none"),
                    c.v(i["note"]),
                ]
                for i in items
            ],
        ),
    ]


# --- information provided by the client (Sprint 08) ----------------------------------------


def _answer_text(c: Context, a: dict[str, Any]) -> str:
    if a["type"] == "file":
        names = [f"{f['filename']} ({f['sha256'][:12]}…, {f['scan_status']})" for f in a["files"]]
        return ", ".join(names) if names else c.t("client_info.no_answer")
    value = a["value"]
    if value is None or value == "" or value == []:
        return c.t("client_info.no_answer")
    labels = {o["key"]: o["label"] for o in a.get("options") or []}
    if a["type"] == "yes_no_na":
        return c.t(f"client_info.{value}")
    if a["type"] == "single_choice":
        return str(c.v(labels.get(value, {}).get(c.lang, value)))
    if a["type"] == "multi_choice":
        return ", ".join(str(labels.get(v, {}).get(c.lang, v)) for v in value)
    return str(c.v(value))


def sec_client_information(c: Context) -> list[Block]:
    """Answers provided by the client in questionnaires: information, not verified
    evidence; the review column shows the auditor's decision on each answer."""
    items: list[dict[str, Any]] = c.snapshot.get("client_information") or []
    blocks: list[Block] = [
        h(1, c.t("sec.client_information")),
        p(c.t("client_info.disclaimer"), "warning"),
    ]
    if not items:
        return [*blocks, p(c.t("client_info.none"))]
    for q in items:
        title = q["title"].get(c.lang) or q["title"]["en"]
        blocks.append(
            h(
                2,
                c.t(
                    "client_info.questionnaire",
                    label=q["label"],
                    title=title,
                    version=q["template_version"],
                    status=c.t(f"client_info.status.{q['status']}"),
                ),
            )
        )
        rows = [
            [
                a["text"].get(c.lang) or a["text"]["en"],
                _answer_text(c, a),
                c.t(f"client_info.review.{a['review'] or 'none'}")
                + (f" — {a['review_note']}" if a.get("review_note") else ""),
                ", ".join(f"{x['framework']} {x['control_id']}" for x in a["controls"]) or "—",
            ]
            for a in q["answers"]
        ]
        blocks.append(
            table(
                [
                    c.t("col.question"),
                    c.t("col.client_answer"),
                    c.t("col.review"),
                    c.t("col.controls"),
                ],
                rows,
                widths=[2.6, 2.2, 1.6, 1.4],
            )
        )
    return blocks


# --- organisational risk register (Sprint 09) -----------------------------------------------


def _risk_level(c: Context, rating: dict[str, Any] | None) -> str:
    if not rating:
        return c.t("risk.none")
    level = c.t(f"risk.level.{rating['level']}")
    return f"{level} (P{rating['likelihood']} / I{rating['impact']})"


def _label(c: Context, text: dict[str, str]) -> str:
    return text.get(c.lang) or text["en"]


def sec_risk_methodology(c: Context) -> list[Block]:
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risk_methodology"))]
    if not reg:
        return [*blocks, p(c.t("risk.no_register"))]
    m = reg["methodology"]
    blocks += [
        p(c.t("risk.disclaimer"), "warning"),
        p(
            c.t(
                "risk.methodology",
                title=_label(c, m["title"]),
                version=m["version"],
                sha=(m["sha256"] or "")[:16],
            )
        ),
        p(c.t("risk.threshold", level=c.t(f"risk.level.{m['acceptance_threshold']}"))),
    ]
    for axis in ("likelihood", "impact"):
        blocks.append(
            table(
                [c.t(f"col.{axis}"), c.t("col.title"), c.t("col.description")],
                [
                    [
                        str(x["value"]),
                        _label(c, x["label"]),
                        _label(c, x["description"]) if x.get("description") else "—",
                    ]
                    for x in m[axis]
                ],
                widths=[0.8, 1.8, 4.4],
            )
        )
    return blocks


def _heat_table(c: Context, reg: dict[str, Any], kind: str) -> Block:
    grid = reg["maps"][kind]
    impacts = reg["methodology"]["impact"]
    rows = []
    for li in range(len(grid) - 1, -1, -1):
        rows.append(
            [f"P{li + 1}"]
            + [f"{c.t('risk.level.' + cell['level'])} ({cell['count']})" for cell in grid[li]]
        )
    return table([c.t("col.likelihood")] + [f"I{x['value']}" for x in impacts], rows)


def sec_risk_heatmap(c: Context) -> list[Block]:
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risk_heatmap"))]
    if not reg:
        return [*blocks, p(c.t("risk.no_register"))]
    counts = reg["counts"]
    blocks += [p(c.t("risk.counts", **counts)), p(c.t("risk.map.axis"))]
    for kind in ("inherent", "residual"):
        blocks += [h(2, c.t(f"risk.map.{kind}")), _heat_table(c, reg, kind)]
    return blocks


def _risk_rows(c: Context, risks: list[dict[str, Any]]) -> list[list[str]]:
    return [
        [
            f"{r['label']} — {r['title']}",
            _risk_level(c, r["inherent"]),
            _risk_level(c, r["residual"]),
            c.t(f"risk.treatment.{r['treatment']}") if r["treatment"] else "—",
            r["owner"] or "—",
            r["due_date"] or "—",
            c.t(f"risk.status.{r['status']}"),
        ]
        for r in risks
    ]


def _risk_head(c: Context) -> list[str]:
    return [
        c.t("col.org_risk"),
        c.t("col.inherent"),
        c.t("col.residual"),
        c.t("col.treatment"),
        c.t("col.owner"),
        c.t("col.due"),
        c.t("col.risk_status"),
    ]


def sec_risks(c: Context) -> list[Block]:
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risks"))]
    if not reg:
        return [*blocks, p(c.t("risk.no_register"))]
    if not reg["risks"]:
        return [*blocks, p(c.t("risk.no_risks"))]
    categories = {x["key"]: _label(c, x["label"]) for x in reg["methodology"]["categories"]}
    for r in reg["risks"]:
        blocks.append(h(2, f"{r['label']} — {r['title']}"))
        rows: list[tuple[str, str]] = [
            (c.t("col.description"), c.v(r["description"])),
            (c.t("risk.field.threat"), c.v(r["threat"])),
            (c.t("risk.field.vulnerability"), c.v(r["vulnerability"])),
            (c.t("risk.field.consequence"), c.v(r["consequence"])),
            (
                c.t("risk.field.categories"),
                c.v([categories.get(k, k) for k in r["categories"]]),
            ),
            (c.t("risk.field.existing_controls"), c.v(r["existing_controls"])),
            (
                c.t("col.controls"),
                c.v([f"{x['framework']} {x['control_id']}" for x in r["control_refs"]]),
            ),
            (c.t("col.inherent"), _risk_level(c, r["inherent"])),
            (c.t("col.residual"), _risk_level(c, r["residual"])),
            (c.t("col.risk_status"), c.t(f"risk.status.{r['status']}")),
            (c.t("col.sources"), c.v([s["label"] for s in r["sources"]])),
        ]
        blocks.append(kv(rows))
    return blocks


def sec_risk_treatment(c: Context) -> list[Block]:
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risk_treatment"))]
    if not reg:
        return [*blocks, p(c.t("risk.no_register"))]
    if not reg["risks"]:
        return [*blocks, p(c.t("risk.no_risks"))]
    blocks.append(table(_risk_head(c), _risk_rows(c, reg["risks"])))
    for r in reg["risks"]:
        if r["treatment_plan"]:
            blocks.append(kv([(f"{r['label']} — {c.t('risk.field.plan')}", r["treatment_plan"])]))
    return blocks


def sec_risk_carried(c: Context) -> list[Block]:
    """Sprint 14 (risk-register template v3): the earlier level of each risk the client
    shared from its own list, and what it declared since."""
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risk_carried"))]
    carried = [r for r in reg["risks"] if r.get("earlier")] if reg else []
    if not carried:
        return [*blocks, p(c.t("risk.carried.none"))]
    rows = []
    for r in carried:
        before = r["earlier"]["assessments"][-1]
        now = (r["residual"] or r["inherent"] or {}).get("level")
        level = c.t(f"risk.level.{now}") if now else c.t("risk.none")
        if now:
            level += f" ({c.t('risk.change.' + compare(before['level'], now).value)})"
        rows.append(
            [
                f"{r['label']} — {r['title']} ({r['earlier']['label']})",
                f"{c.t('risk.level.' + before['level'])} ({before['assessed_on']})",
                level,
                "; ".join(
                    f"{u['on']}, {c.t('risk.declared.' + u['kind'])}: {u['body']}"
                    for u in r["earlier"]["updates"]
                )
                or c.t("risk.carried.nothing"),
            ]
        )
    head = [c.t(f"col.{k}") for k in ("org_risk", "earlier_level", "level_now", "declared")]
    return [
        *blocks,
        p(c.t("risk.carried.note"), "warning"),
        table(head, rows, widths=[2.4, 1.4, 1.6, 3.0]),
    ]


def sec_risk_summary(c: Context) -> list[Block]:
    """Short risk section of the compliance report (template v3)."""
    reg: dict[str, Any] | None = c.snapshot.get("risk_register")
    blocks: list[Block] = [h(1, c.t("sec.risk_summary"))]
    if not reg:
        return [*blocks, p(c.t("risk.no_register"))]
    blocks += [p(c.t("risk.disclaimer"), "warning"), p(c.t("risk.counts", **reg["counts"]))]
    if reg["risks"]:
        blocks.append(table(_risk_head(c), _risk_rows(c, reg["risks"])))
    else:
        blocks.append(p(c.t("risk.no_risks")))
    return blocks


def sec_library_documents(c: Context) -> list[Block]:
    """Sprint 10: client library versions shared with the audit (metadata and hash only;
    compliance template v4, risk-register template v2)."""
    items: list[dict[str, Any]] = c.snapshot.get("library_documents") or []
    blocks: list[Block] = [
        h(1, c.t("sec.library_documents")),
        p(c.t("libdoc.disclaimer"), "warning"),
    ]
    if not items:
        return [*blocks, p(c.t("libdoc.none"))]
    head = [
        c.t("col.id"),
        c.t("col.title"),
        c.t("col.type"),
        c.t("col.classification"),
        c.t("col.version"),
        c.t("col.file"),
        c.t("col.sha256"),
        c.t("col.date"),
        c.t("col.expiry"),
        c.t("col.review"),
    ]
    rows = [
        [
            d["reference"],
            d["title"],
            c.t(f"libdoc.type.{d['doc_type']}"),
            c.t(f"libdoc.class.{d['classification']}"),
            str(d["version"]),
            d["filename"],
            d["sha256"],
            (d["shared_at"] or "")[:10] or c.t("none"),
            d["expiry_date"] or c.t("none"),
            c.t(f"libdoc.review.{d['review_status'] or 'none'}"),
        ]
        for d in items
    ]
    return [*blocks, table(head, rows)]


def sec_contestations(c: Context) -> list[Block]:
    """Sprint 11: contested findings, both positions and the outcome (technical v2)."""
    items: list[dict[str, Any]] = c.snapshot.get("contestations") or []
    blocks: list[Block] = [h(1, c.t("sec.contestations")), p(c.t("contest.disclaimer"))]
    if not items:
        return [*blocks, p(c.t("contest.none"))]
    head = [
        c.t("col.id"),
        c.t("contest.col.item"),
        c.t("contest.col.grounds"),
        c.t("contest.col.status"),
        c.t("contest.col.change"),
        c.t("contest.col.decided"),
    ]
    rows = [
        [
            i["reference"],
            i["item"],
            c.t(f"contest.grounds.{i['grounds']}"),
            c.t(f"contest.status.{i['status']}"),
            _contest_change(c, i["change"]),
            (i["decided_at"] or "")[:10] or c.t("none"),
        ]
        for i in items
    ]
    blocks.append(table(head, rows))
    for i in items:
        pairs = [(c.t("contest.statement"), i["statement"])]
        if i["response"]:
            pairs.append((c.t("contest.response"), i["response"]))
        if i["reasoning"]:
            pairs.append((c.t("contest.reasoning"), i["reasoning"]))
        blocks += [h(2, i["reference"]), kv(pairs)]
    return blocks


def _contest_change(c: Context, change: dict[str, Any] | None) -> str:
    if not change:
        return c.t("none")
    text = c.t(f"contest.change.{change['kind']}")
    if change["kind"] in ("severity", "priority"):
        text += f" ({change['from']} → {change['to']})"
    return text


def sec_earlier_problems(c: Context) -> list[Block]:
    """Sprint 16: problems of earlier audits the client asked this one to check (technical
    v3). The result is this audit's; the severity is the earlier audit's."""
    items: list[dict[str, Any]] = c.snapshot.get("earlier_problems") or []
    blocks: list[Block] = [h(1, c.t("sec.earlier_problems")), p(c.t("earlier.disclaimer"))]
    if not items:
        return [*blocks, p(c.t("earlier.none"))]
    head = [
        c.t("col.id"),
        c.t("earlier.col.problem"),
        c.t("earlier.col.severity"),
        c.t("earlier.col.result"),
        c.t("earlier.col.on"),
    ]
    rows = [
        [
            i["reference"],
            f"{i['title']} — {i['target']}",
            c.t(f"earlier.severity.{i['severity'] or 'none'}"),
            c.t(f"earlier.result.{i['result'] or 'none'}"),
            (i["checked_at"] or "")[:10] or c.t("none"),
        ]
        for i in items
    ]
    blocks.append(table(head, rows))
    for i in items:
        if i["note"]:
            blocks += [
                h(2, i["reference"]),
                kv(
                    [
                        (c.t("earlier.note"), i["note"]),
                        (c.t("earlier.evidence"), str(i["evidence"])),
                    ]
                ),
            ]
    return blocks


def sec_contestation_count(c: Context) -> list[Block]:
    """Sprint 11: the executive summary gives only the number (executive v2)."""
    items: list[dict[str, Any]] = c.snapshot.get("contestations") or []
    upheld = sum(1 for i in items if i["status"] in ("UPHELD", "PARTIALLY_UPHELD"))
    return [
        h(1, c.t("sec.contestations")),
        p(c.t("contest.count", total=len(items), upheld=upheld)),
    ]


# --- registry ------------------------------------------------------------------------------

Section = Callable[[Context], list[Block]]


@dataclass(frozen=True)
class Template:
    key: str
    version: int
    sections: tuple[tuple[str, Section], ...]
    mandatory: frozenset[str]

    def section_keys(self) -> list[str]:
        return [k for k, _ in self.sections]


TEMPLATES: dict[tuple[str, int], Template] = {
    ("executive", 1): Template(
        "executive",
        1,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("summary", sec_summary),
            ("overall", sec_overall),
            ("critical", sec_critical),
            ("deficiencies", sec_deficiencies),
            ("recommendations", sec_recommendations),
            ("limitations", sec_limitations),
            ("conclusion", sec_conclusion),
            ("annex", sec_annex),
        ),
        frozenset({"identification", "overall", "limitations", "conclusion"}),
    ),
    ("technical", 1): Template(
        "technical",
        1,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("assets", sec_assets),
            ("methods", sec_methods),
            ("results", sec_results),
            ("vulns", sec_vulns),
            ("unconfirmed", sec_unconfirmed),
            ("false_positives", sec_false_positives),
            ("evidence", sec_evidence),
            ("tech_recommendations", sec_tech_recommendations),
            ("remediation", sec_remediation),
            ("tech_limitations", sec_tech_limitations),
            ("conclusion", sec_conclusion),
            ("annex", sec_annex),
            ("documents", sec_documents),
        ),
        frozenset({"identification", "unconfirmed", "tech_limitations"}),
    ),
    ("compliance", 1): Template(
        "compliance",
        1,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("frameworks", sec_frameworks),
            ("controls", sec_controls),
            ("compliance_deficiencies", sec_compliance_deficiencies),
            ("compliance_recommendations", sec_compliance_recommendations),
            ("not_applicable", sec_not_applicable),
            ("interpretation", sec_interpretation),
            ("limitations", sec_limitations),
            ("conclusion", sec_conclusion),
            ("annex", sec_annex),
        ),
        frozenset({"identification", "frameworks", "interpretation", "limitations"}),
    ),
    # Sprint 08: version 2 adds "information provided by the client" (questionnaires).
    # Version 1 stays unchanged, so earlier report versions render exactly as before.
    ("compliance", 2): Template(
        "compliance",
        2,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("frameworks", sec_frameworks),
            ("controls", sec_controls),
            ("compliance_deficiencies", sec_compliance_deficiencies),
            ("compliance_recommendations", sec_compliance_recommendations),
            ("not_applicable", sec_not_applicable),
            ("client_information", sec_client_information),
            ("interpretation", sec_interpretation),
            ("limitations", sec_limitations),
            ("conclusion", sec_conclusion),
            ("annex", sec_annex),
        ),
        frozenset(
            {"identification", "frameworks", "client_information", "interpretation", "limitations"}
        ),
    ),
    # Sprint 09: version 3 adds the organisational risks. Versions 1 and 2 stay unchanged.
    ("compliance", 3): Template(
        "compliance",
        3,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("frameworks", sec_frameworks),
            ("controls", sec_controls),
            ("compliance_deficiencies", sec_compliance_deficiencies),
            ("compliance_recommendations", sec_compliance_recommendations),
            ("not_applicable", sec_not_applicable),
            ("client_information", sec_client_information),
            ("risk_summary", sec_risk_summary),
            ("interpretation", sec_interpretation),
            ("limitations", sec_limitations),
            ("conclusion", sec_conclusion),
            ("annex", sec_annex),
        ),
        frozenset(
            {"identification", "frameworks", "client_information", "interpretation", "limitations"}
        ),
    ),
    ("risk_register", 1): Template(
        "risk_register",
        1,
        (
            ("identification", sec_identification),
            ("scope", sec_scope),
            ("risk_methodology", sec_risk_methodology),
            ("risk_heatmap", sec_risk_heatmap),
            ("risks", sec_risks),
            ("risk_treatment", sec_risk_treatment),
            ("limitations", sec_limitations),
            ("conclusion", sec_conclusion),
        ),
        frozenset({"identification", "risk_methodology", "risk_heatmap", "limitations"}),
    ),
    ("evidence_annex", 1): Template(
        "evidence_annex",
        1,
        (
            ("identification", sec_identification),
            ("annex", sec_annex),
            ("documents", sec_documents),
        ),
        frozenset({"identification", "annex"}),
    ),
}


# Sprint 10: compliance v4 = v3 + the client documents relied on; risk register v2 =
# v1 + the same section. Earlier versions are unchanged (reports keep their version).
def _with_section(base: Template, version: int, after: str, key: str, section: Section) -> Template:
    out: list[tuple[str, Section]] = []
    for k, fn in base.sections:
        out.append((k, fn))
        if k == after:
            out.append((key, section))
    assert key in dict(out), after
    return Template(base.key, version, tuple(out), base.mandatory)


TEMPLATES[("compliance", 4)] = _with_section(
    TEMPLATES[("compliance", 3)], 4, "risk_summary", "library_documents", sec_library_documents
)
TEMPLATES[("risk_register", 2)] = _with_section(
    TEMPLATES[("risk_register", 1)],
    2,
    "risk_treatment",
    "library_documents",
    sec_library_documents,
)

TEMPLATES[("risk_register", 3)] = _with_section(
    TEMPLATES[("risk_register", 2)], 3, "risk_treatment", "risk_carried", sec_risk_carried
)
TEMPLATES[("technical", 2)] = _with_section(
    TEMPLATES[("technical", 1)], 2, "remediation", "contestations", sec_contestations
)
TEMPLATES[("technical", 3)] = _with_section(
    TEMPLATES[("technical", 2)], 3, "contestations", "earlier_problems", sec_earlier_problems
)
TEMPLATES[("executive", 2)] = _with_section(
    TEMPLATES[("executive", 1)], 2, "deficiencies", "contestations", sec_contestation_count
)

# Sprint 17: compliance v5 = v4 + the frameworks of the scope without a conclusion, the
# sources and the earlier non-compliances. What the client is later asked to fix comes
# from this report, so the parts that show it cannot be left out.
_COMPLIANCE_V5 = _with_section(
    _with_section(
        TEMPLATES[("compliance", 4)], 5, "controls", "control_sources", sec_control_sources
    ),
    5,
    "compliance_recommendations",
    "earlier_noncompliances",
    sec_earlier_noncompliances,
)
TEMPLATES[("compliance", 5)] = Template(
    "compliance",
    5,
    tuple((k, sec_frameworks_v5 if k == "frameworks" else fn) for k, fn in _COMPLIANCE_V5.sections),
    _COMPLIANCE_V5.mandatory
    | {"controls", "compliance_deficiencies", "compliance_recommendations"},
)

CURRENT_TEMPLATE: dict[ReportKind, tuple[str, int]] = {
    ReportKind.EXECUTIVE: ("executive", 2),
    ReportKind.TECHNICAL: ("technical", 3),
    ReportKind.COMPLIANCE: ("compliance", 5),
    ReportKind.EVIDENCE_ANNEX: ("evidence_annex", 1),
    ReportKind.RISK_REGISTER: ("risk_register", 3),
}


def resolve_sections(template: Template, requested: list[str] | None) -> list[str]:
    """Keep the template order; mandatory sections cannot be removed."""
    keys = template.section_keys()
    if requested is None:
        return keys
    unknown = set(requested) - set(keys)
    if unknown:
        raise ValueError(sorted(unknown))
    chosen = set(requested) | template.mandatory
    return [k for k in keys if k in chosen]


def build(template: Template, ctx: Context, sections: list[str]) -> Document:
    kind_title = t(ctx.lang, f"kind.{template.key}")
    audit = ctx.snapshot["audit"]
    doc = Document(
        title=kind_title,
        subtitle=f"{audit['reference']} — {audit['title']}",
        final=ctx.final,
        lang=ctx.lang,
        header=f"{kind_title} · {ctx.meta['report_id'][:8]} v{ctx.meta['number']}",
    )
    doc.blocks.extend(sec_control(ctx))
    funcs = dict(template.sections)
    for key in sections:
        doc.blocks.extend(funcs[key](ctx))
    return doc
