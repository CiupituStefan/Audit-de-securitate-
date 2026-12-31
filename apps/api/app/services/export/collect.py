"""What goes into a client's export: every page the client has, read in full.

``SECTIONS`` is the only list. Each section names the routes it reads and the tables
those routes answer from; what is deliberately left out is named, with the reason, in
``ROUTES_LEFT_OUT`` and ``TABLES_LEFT_OUT``. ``tests/test_export_coverage.py`` fails when
a new route or a new table is in neither list, so nothing can be forgotten silently.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.models import ComplianceCatalog, ComplianceCatalogControl
from app.services.compliance import importing
from app.services.export.files import FileRef, Files
from app.services.export.reader import Reader

Record = dict[str, Any]

# Answers of the API that describe what the person may click, not the client's data.
_UI = frozenset(
    {
        "viewer_side",
        "allowed_transitions",
        "allowed_actions",
        "available_sections",
        "mandatory_sections",
        "manage",
        "offer",
        "work",
        "respond",
        "owners",
        "unread",
        "render_jobs",
        "can_assess",
        "can_verify",
        "can_contest",
        "can_download",
        "can_share",
        "can_edit",
        "can_decide",
        "can_revoke",
    }
)


def clean(value: Any, drop: frozenset[str] = frozenset()) -> Any:
    """The same data without the hints meant for buttons."""
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items() if k not in _UI and k not in drop}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


@dataclass
class Source:
    reader: Reader
    files: Files
    snapshot_at: datetime
    _audits: list[Record] | None = None

    @property
    def org(self) -> str:
        return f"/organizations/{self.reader.organization_id}"

    @property
    def audits(self) -> list[Record]:
        """The audits the client is shown, oldest first."""
        if self._audits is None:
            self._audits = sorted(
                self.reader.pages("/audits"), key=lambda a: (a["created_at"], a["id"])
            )
        return self._audits

    def each(self, path: str) -> Iterator[tuple[Record, str]]:
        for a in self.audits:
            yield a, f"/audits/{a['id']}{path}"

    def file(self, kind: str, data: Record, folder: str) -> None:
        """Take the file described by ``data`` along and note where it will be."""
        data["archive_path"] = self.files.add(kind, data, folder)


def _of(audit: Record, record: Record, drop: frozenset[str] = frozenset()) -> Record:
    return {
        "audit_reference": audit["reference"],
        "audit_id": audit["id"],
        **{k: v for k, v in clean(record, drop).items() if k not in ("audit_id",)},
    }


# --- organisation ---------------------------------------------------------------------


def _organization(s: Source) -> Iterator[Record]:
    row = dict(s.reader.get(s.org))
    logs = s.reader.get(f"{s.org}/agent-log-centralization") or {}
    row["agent_log_centralization"] = logs.get("enabled")
    row["signing_policy"] = s.reader.get(f"{s.org}/signing/policy")
    yield clean(row)


def _members(s: Source) -> Iterator[Record]:
    yield from (clean(m) for m in s.reader.rows(f"{s.org}/members"))


def _sso(s: Source) -> Iterator[Record]:
    data = s.reader.get(f"{s.org}/sso")
    if data is not None:
        yield clean(data)


def _audit_log(s: Source) -> Iterator[Record]:
    yield from s.reader.events(f"{s.org}/audit-events")


def _assets(s: Source) -> Iterator[Record]:
    for row in s.reader.pages(f"{s.org}/assets"):
        path = f"{s.org}/assets/{row['id']}"
        yield {
            **clean(row),
            "business_context": s.reader.get(f"{path}/business-context"),
            "criticality_history": s.reader.rows(f"{path}/criticality-history"),
        }


def _software(s: Source) -> Iterator[Record]:
    for row in s.reader.pages(f"{s.org}/assets"):
        for sw in s.reader.rows(f"{s.org}/assets/{row['id']}/software"):
            yield {"asset_name": row["name"], **clean(sw)}


def _collections(s: Source) -> Iterator[Record]:
    for row in s.reader.pages(f"{s.org}/assets"):
        for c in s.reader.rows(f"{s.org}/assets/{row['id']}/inventory-collections"):
            yield {"asset_name": row["name"], **clean(c)}


def _domains(s: Source) -> Iterator[Record]:
    yield from (clean(r) for r in s.reader.rows(f"{s.org}/ownership/domains"))


def _ip_ranges(s: Source) -> Iterator[Record]:
    yield from (clean(r) for r in s.reader.rows(f"{s.org}/ownership/ip-ranges"))


def _agents(s: Source) -> Iterator[Record]:
    for a in s.reader.rows(f"{s.org}/agents"):
        tasks = s.reader.rows(f"{s.org}/agents/{a['id']}/tasks")
        yield {**clean(a, frozenset({"online"})), "task_ids": [t["id"] for t in tasks]}


def _agent_tokens(s: Source) -> Iterator[Record]:
    yield from (clean(r) for r in s.reader.rows(f"{s.org}/agent-tokens"))


def _stops(s: Source) -> Iterator[Record]:
    seen: set[str] = set()
    for r in s.reader.rows(f"{s.org}/technical/stops"):
        seen.add(r["id"])
        yield {"audit_reference": None, "audit_id": None, **clean(r)}
    for a, path in s.each("/technical/stops"):
        for r in s.reader.rows(path):
            if r["id"] not in seen:
                seen.add(r["id"])
                yield _of(a, r)


def _retention(s: Source) -> Iterator[Record]:
    data = s.reader.get(f"{s.org}/retention/client")
    if data is None:
        return
    for row in data["disposals"]:
        # The record of a disposal names this client's disposed files.
        path = f"{s.org}/retention/client/lists/{row['id']}/record"
        page = s.reader.text(path, locale=s.reader.lang)
        name = f"{row['label']}.html"
        row["archive_path"] = s.files.add_text(
            "disposal_record", str(row["id"]), name, "disposals", page
        )
    yield clean(data)


# --- audits ---------------------------------------------------------------------------


def _audits(s: Source) -> Iterator[Record]:
    drop = frozenset({"permissions", "progress"})
    for _a, path in s.each(""):
        yield {
            **clean(s.reader.get(path), drop),
            "scope_frameworks": s.reader.rows(f"{path}/scope/frameworks"),
        }


def _audit_history(s: Source) -> Iterator[Record]:
    for a, path in s.each("/history"):
        yield from (_of(a, e) for e in s.reader.events(path))


def _team(s: Source) -> Iterator[Record]:
    for a, path in s.each("/team"):
        yield from (_of(a, m) for m in s.reader.rows(path))


def _team_history(s: Source) -> Iterator[Record]:
    for a, path in s.each("/team/history"):
        yield from (_of(a, m) for m in s.reader.rows(path))


def _scope(s: Source) -> Iterator[Record]:
    for a, path in s.each("/scope/versions"):
        yield from (_of(a, v) for v in s.reader.rows(path))


def _authorizations(s: Source) -> Iterator[Record]:
    for a, path in s.each("/authorizations"):
        for row in s.reader.rows(path):
            for d in row["documents"]:
                s.file("authorization", d, f"{a['reference']}/authorizations")
            yield _of(a, row)


def _consents(s: Source) -> Iterator[Record]:
    for a, path in s.each("/technical/consents"):
        yield from (_of(a, r) for r in s.reader.rows(path))


def _calendar(s: Source) -> Iterator[Record]:
    """Everything ever planned: the page's window, wide open for the export."""
    span = {
        "from": (s.snapshot_at - timedelta(days=365 * 50)).isoformat(),
        "to": (s.snapshot_at + timedelta(days=365 * 50)).isoformat(),
        "include_cancelled": True,
    }
    for a, path in s.each("/calendar"):
        for e in s.reader.rows(path, **span):
            yield {**_of(a, e), "history": s.reader.rows(f"{path}/{e['id']}/history")}


def _tasks(s: Source) -> Iterator[Record]:
    for a, path in s.each("/tasks"):
        for t in s.reader.pages(path):
            # The history of a task is shown to the team only.
            yield {**_of(a, t), "history": s.reader.rows(f"{path}/{t['id']}/history")}


def _requests(s: Source) -> Iterator[Record]:
    for a, path in s.each("/requests"):
        for r in s.reader.pages(path):
            row = s.reader.get(f"{path}/{r['id']}")
            for f in row["files"]:
                s.file("operation", f, f"{a['reference']}/requests")
            yield {**_of(a, row), "history": s.reader.rows(f"{path}/{r['id']}/history")}


def _messages(s: Source) -> Iterator[Record]:
    for a, path in s.each("/conversations"):
        for c in s.reader.rows(path):
            about = {
                "conversation_id": c["id"],
                "conversation": {
                    k: c[k] for k in ("title", "subject_type", "subject_id", "created_at")
                },
            }
            messages = s.reader.pages(f"{path}/{c['id']}/messages")
            if not messages:
                yield _of(a, about)
            for m in messages:
                for f in m["attachments"]:
                    s.file("operation", f, f"{a['reference']}/messages")
                yield {**_of(a, m), **about}


def _questionnaires(s: Source) -> Iterator[Record]:
    for a, path in s.each("/questionnaires"):
        for q in s.reader.rows(path):
            row = s.reader.get(f"{path}/{q['id']}")
            for answer in row["answers"]:
                for f in answer["files"]:
                    s.file("operation", f, f"{a['reference']}/questionnaires")
            yield {**_of(a, row), "history": s.reader.rows(f"{path}/{q['id']}/history")}


def _questions(definition: Record) -> dict[str, Any]:
    return {
        q["key"]: q.get("text") or q.get("title") or q.get("label")
        for section in definition.get("sections", [])
        for q in section.get("questions", [])
    }


def _answers(s: Source) -> Iterator[Record]:
    """The same questionnaires, one line for each answer (for a table)."""
    for a, path in s.each("/questionnaires"):
        for q in s.reader.rows(path):
            row = s.reader.get(f"{path}/{q['id']}")
            texts = _questions(row["definition"])
            for answer in row["answers"]:
                for f in answer["files"]:
                    s.file("operation", f, f"{a['reference']}/questionnaires")
                yield {
                    "audit_reference": a["reference"],
                    "audit_id": a["id"],
                    "questionnaire_id": q["id"],
                    "questionnaire": q["label"],
                    "question": texts.get(answer["question_key"]),
                    **clean(answer),
                }


def _contestations(s: Source) -> Iterator[Record]:
    for a, path in s.each("/contestations"):
        for c in s.reader.rows(path):
            row = s.reader.get(f"{path}/{c['id']}")
            for f in row["files"]:
                s.file("operation", f, f"{a['reference']}/contestations")
            yield _of(a, row)


def _shared_documents(s: Source) -> Iterator[Record]:
    for a, path in s.each("/documents"):
        yield from (_of(a, d) for d in s.reader.rows(path))


def _technical_tasks(s: Source) -> Iterator[Record]:
    for a, path in s.each("/technical/tasks"):
        for t in s.reader.rows(path):
            yield _of(a, s.reader.get(f"{path}/{t['id']}"))


def _findings(s: Source) -> Iterator[Record]:
    for a, path in s.each("/technical/findings"):
        yield from (_of(a, f) for f in s.reader.rows(path))


def _vulnerabilities(s: Source) -> Iterator[Record]:
    for a, path in s.each("/vulnerabilities"):
        for m in s.reader.pages(path):
            one = f"{path}/{m['id']}"
            row = s.reader.get(one)
            for d in row["documents"]:
                s.file("vulnerability", d, f"{a['reference']}/vulnerabilities")
            yield {
                **_of(a, row, frozenset({"permissions", "suggested_findings"})),
                "cvss_context": s.reader.rows(f"{one}/cvss-context"),
                "remediation_steps": clean(s.reader.get(f"{one}/remediation/lifecycle")),
            }


def _exceptions(s: Source) -> Iterator[Record]:
    for a, path in s.each("/vulnerabilities/exceptions"):
        yield from (_of(a, x) for x in s.reader.rows(path))


def _risk_registers(s: Source) -> Iterator[Record]:
    for a, path in s.each("/risk-register"):
        data = s.reader.get(path)
        if data is not None:
            yield _of(a, {k: v for k, v in data.items() if k not in ("risks", "maps")})


def _risks(s: Source) -> Iterator[Record]:
    for a, path in s.each("/risk-register"):
        for r in (s.reader.get(path) or {}).get("risks", []):
            yield _of(a, s.reader.get(f"/audits/{a['id']}/risks/{r['id']}"))


def _reports(s: Source) -> Iterator[Record]:
    for a, path in s.each("/reports"):
        for r in s.reader.rows(path):
            about = {"report_kind": r["kind"], "report_created_at": r["created_at"]}
            for v in s.reader.rows(f"{path}/{r['id']}/versions"):
                row = clean(s.reader.get(f"{path}/{r['id']}/versions/{v['id']}"))
                folder = f"{a['reference']}/reports"
                row["files"] = []
                for fmt in ("pdf", "html"):
                    name = f"{r['kind']}-v{v['number']}-{v['language']}.{fmt}"
                    item = {
                        "id": v["id"],
                        "filename": name,
                        "sha256": v[f"artifact_{fmt}_sha256"],
                        "size_bytes": v["artifact_pdf_size"] if fmt == "pdf" else None,
                    }
                    s.file(f"report_{fmt}", item, folder)
                    row["files"].append(item)
                for signature in row["signatures"]:
                    if (signature["status"], signature["signature_algorithm"]) == (
                        "SIGNED",
                        "PAdES",
                    ):
                        item = {
                            "id": signature["id"],
                            "filename": f"{r['kind']}-v{v['number']}-{v['language']}-signed.pdf",
                            "sha256": signature["signed_document_sha256"],
                            "size_bytes": None,
                        }
                        s.file("report_signed", item, folder)
                        row["files"].append(item)
                yield {**_of(a, row), **about}


# --- followed across audits, library --------------------------------------------------


def _client_risks(s: Source) -> Iterator[Record]:
    path = f"{s.org}/client-risks"
    for e in (s.reader.get(path) or {}).get("entries", []):
        yield clean(s.reader.get(f"{path}/{e['id']}"))


def _client_fixes(s: Source) -> Iterator[Record]:
    path = f"{s.org}/client-fixes"
    for e in (s.reader.get(path) or {}).get("entries", []):
        row = s.reader.get(f"{path}/{e['id']}")
        for f in row["files"]:
            s.file("operation", f, "problems-to-fix")
        yield clean(row, frozenset({"risks"}))


def _control_lists(s: Source) -> Iterator[Record]:
    data = s.reader.get(f"{s.org}/compliance/lists") or {}
    for row in data.get("lists", []):
        # The download itself is recorded, so it cannot be read here: same rows, same CSV.
        controls = s.reader.db.scalars(
            select(ComplianceCatalogControl)
            .join(ComplianceCatalog, ComplianceCatalog.id == ComplianceCatalogControl.catalog_id)
            .where(
                ComplianceCatalog.id == uuid.UUID(row["id"]),
                ComplianceCatalog.organization_id == s.reader.organization_id,
            )
            .order_by(ComplianceCatalogControl.position)
        )
        table = importing.export_csv(controls).decode()
        name = f"{row['framework']}-{row['version']}-r{row['revision']}.csv"
        path = s.files.add_text("control_list", str(row["id"]), name, "control-lists", table)
        yield {**clean(row), "archive_path": path}


def _compliance(s: Source) -> Iterator[Record]:
    """The published conclusions, one line for each control and audit."""
    data = s.reader.get(f"{s.org}/compliance/overview") or {}
    for fw in data.get("frameworks", []):
        for control in fw["controls"]:
            for column, cell in zip(fw["columns"], control["cells"], strict=True):
                if cell is None:
                    continue
                yield {
                    "audit_reference": column["audit"]["reference"],
                    "audit_id": column["audit"]["id"],
                    "framework": fw["name"],
                    "framework_key": fw["key"],
                    "framework_version": fw["version"],
                    "control_id": control["id"],
                    "title": control["title"],
                    **clean(cell),
                    "report_id": column["report_id"],
                    "version_id": column["version_id"],
                    "published_at": column["published_at"],
                }


def _library(s: Source) -> Iterator[Record]:
    for d in s.reader.rows(f"{s.org}/library/documents", include_archived=True):
        path = f"/library/documents/{d['id']}"
        row = s.reader.get(path)
        for v in row["versions"]:
            s.file("library", v, f"library/{row['reference']}")
        current = row.get("current_version")
        if current is not None:
            same = next((v for v in row["versions"] if v["id"] == current["id"]), None)
            current["archive_path"] = same["archive_path"] if same else None
        yield {**clean(row), "history": s.reader.rows(f"{path}/history")}


# --- the list -------------------------------------------------------------------------


@dataclass(frozen=True)
class Column:
    path: str  # "owner.full_name", "documents[].filename"
    label: str  # labels.FIELDS
    kind: str = "text"  # text, date, time, bool, title, size, files or a group of values


@dataclass(frozen=True)
class Section:
    key: str  # the name of its files and of its page
    chapter: str
    read: Callable[[Source], Iterator[Record]]
    routes: tuple[str, ...]
    tables: tuple[str, ...]
    columns: tuple[Column, ...] = field(default=())


def _cols(spec: str) -> tuple[Column, ...]:
    """``path=label:kind`` separated by spaces; the label defaults to the path."""
    out = []
    for item in spec.split():
        rest, _, kind = item.partition(":")
        path, _, label = rest.partition("=")
        out.append(Column(path, label or path, kind or "text"))
    return tuple(out)


_A = "/audits/{audit_id}"
_O = "/organizations/{org_id}"

SECTIONS: tuple[Section, ...] = (
    Section(
        "organization",
        "organization",
        _organization,
        (_O, f"{_O}/agent-log-centralization", f"{_O}/signing/policy"),
        ("organizations",),
        _cols(
            "name slug country_code created_at:time is_active=active:bool "
            "agent_log_centralization:bool"
        ),
    ),
    Section(
        "members",
        "organization",
        _members,
        (f"{_O}/members",),
        ("memberships", "users"),
        _cols(
            "full_name=name email role:Roles membership_active=active:bool "
            "mfa_enabled:bool joined_at:time"
        ),
    ),
    Section(
        "sign_in",
        "organization",
        _sso,
        (f"{_O}/sso",),
        ("sso_connections", "sso_active_domains", "sso_events", "sso_identities"),
        _cols(
            "required:bool active.issuer=issuer active.activated_at=since:time "
            "domains[].domain=domains members[].company_email=members"
        ),
    ),
    Section(
        "assets",
        "organization",
        _assets,
        (
            f"{_O}/assets",
            f"{_O}/assets/{{asset_id}}/business-context",
            f"{_O}/assets/{{asset_id}}/criticality-history",
        ),
        ("assets", "asset_criticality_history"),
        _cols(
            "name asset_type=type:AssetType hostname ip_address "
            "environment:AssetEnvironment criticality:Criticality owner_name=owner "
            "verification_status:VerificationStatus last_verified_at:time description"
        ),
    ),
    Section(
        "software",
        "organization",
        _software,
        (f"{_O}/assets/{{asset_id}}/software",),
        ("asset_software",),
        _cols(
            "asset_name=asset vendor product version source:Vuln.source "
            "observed_at:time retired_at:time"
        ),
    ),
    Section(
        "software_collections",
        "organization",
        _collections,
        (f"{_O}/assets/{{asset_id}}/inventory-collections",),
        ("software_inventory_collections",),
        _cols("asset_name=asset status:Vuln.invStatus received_at:time"),
    ),
    Section(
        "domains",
        "organization",
        _domains,
        (f"{_O}/ownership/domains",),
        ("domain_verifications", "domain_verification_checks"),
        _cols(
            "domain status:Ownership.domainStatus verified_at:time valid_until:time "
            "created_by.full_name=created_by"
        ),
    ),
    Section(
        "ip_ranges",
        "organization",
        _ip_ranges,
        (f"{_O}/ownership/ip-ranges",),
        ("ip_range_attestations",),
        _cols(
            "cidr status:Ownership.ipStatus document_filename=document "
            "authorized_person_name=signatory statement valid_until:time"
        ),
    ),
    Section(
        "agents",
        "organization",
        _agents,
        (f"{_O}/agents", f"{_O}/agents/{{agent_id}}/tasks"),
        ("agents",),
        _cols(
            "name status:Technical.agentStatus hostname os_info version created_at:time "
            "revoked_at:time revocation_reason=reason"
        ),
    ),
    Section(
        "agent_enrolments",
        "organization",
        _agent_tokens,
        (f"{_O}/agent-tokens",),
        ("agent_registration_tokens",),
        _cols("name created_at:time expires_at:time used_at:time revoked_at:time"),
    ),
    Section(
        "retention",
        "organization",
        _retention,
        (f"{_O}/retention/client", f"{_O}/retention/client/lists/{{list_id}}/record"),
        ("retention_policies", "legal_holds", "disposal_lists", "disposal_items"),
        _cols(
            "policies[].provider.name=retention_policies holds[].label=legal_holds "
            "upcoming_total=upcoming_disposals disposals=files:files"
        ),
    ),
    Section(
        "audits",
        "audits",
        _audits,
        ("/audits", _A, f"{_A}/scope/frameworks"),
        ("audits",),
        _cols(
            "reference title provider_organization.name=firm "
            "lead_auditor.full_name=lead_auditor status:AuditStatus start_date:date "
            "end_date:date description"
        ),
    ),
    Section(
        "team",
        "audits",
        _team,
        (f"{_A}/team",),
        ("audit_team_members",),
        _cols(
            "audit_reference=audit user.full_name=name user.email=email role:TeamRoles "
            "status:Team.statuses starts_on:date ends_on:date responsibilities"
        ),
    ),
    Section(
        "team_history",
        "audits",
        _team_history,
        (f"{_A}/team/history",),
        ("audit_team_events",),
        _cols(
            "audit_reference=audit created_at=when:time member.full_name=name "
            "action:Team.actions actor.full_name=by note"
        ),
    ),
    Section(
        "scope_versions",
        "audits",
        _scope,
        (f"{_A}/scope/versions",),
        ("audit_scope_versions",),
        _cols(
            "audit_reference=audit version status:ScopeStatus objectives systems domains "
            "networks exclusions decided_by.full_name=decided_by decided_at:time"
        ),
    ),
    Section(
        "authorizations",
        "audits",
        _authorizations,
        (
            f"{_A}/authorizations",
            f"{_A}/authorizations/{{authorization_id}}/documents/{{document_id}}/download",
        ),
        ("audit_authorizations", "authorization_assets", "authorization_documents"),
        _cols(
            "audit_reference=audit version effective_status=status:AuthorizationStatus "
            "client_signatory_name=signatory valid_from:time valid_until:time "
            "assets[].name=assets documents=files:files revocation_reason=reason"
        ),
    ),
    Section(
        "test_approvals",
        "audits",
        _consents,
        (f"{_A}/technical/consents",),
        ("profile_consents",),
        _cols(
            "audit_reference=audit profile_key=test:Technical.profileName "
            "approved_by.full_name=approved_by approved_at:time revoked_at:time note"
        ),
    ),
    Section(
        "calendar",
        "audits",
        _calendar,
        (f"{_A}/calendar", f"{_A}/calendar/{{event_id}}/history"),
        ("calendar_events", "calendar_event_attendees", "calendar_event_history"),
        _cols(
            "audit_reference=audit title kind=type:Operations.calendar.kinds "
            "starts_at:time ends_at:time location status:Export.eventStatus description"
        ),
    ),
    Section(
        "tasks",
        "audits",
        _tasks,
        (f"{_A}/tasks", f"{_A}/tasks/{{task_id}}/history"),
        ("audit_tasks",),
        _cols(
            "audit_reference=audit title status:Operations.tasks.statuses "
            "priority:Operations.tasks.priorities assignee.full_name=assignee "
            "due_date:date description"
        ),
    ),
    Section(
        "requests",
        "audits",
        _requests,
        (
            f"{_A}/requests",
            f"{_A}/requests/{{request_id}}",
            f"{_A}/requests/{{request_id}}/history",
            f"{_A}/requests/{{request_id}}/files/{{file_id}}/download",
        ),
        ("document_requests", "document_request_events", "operation_files"),
        _cols(
            "audit_reference=audit label=number title kind=type:Operations.requests.kinds "
            "status:Operations.requests.statuses due_date:date description "
            "response_text=response files:files"
        ),
    ),
    Section(
        "messages",
        "audits",
        _messages,
        (
            f"{_A}/conversations",
            f"{_A}/conversations/{{conversation_id}}/messages",
            f"{_A}/conversations/{{conversation_id}}/attachments/{{file_id}}/download",
        ),
        ("conversations", "messages", "message_receipts"),
        _cols(
            "audit_reference=audit conversation.title=conversation created_at=when:time "
            "author.full_name=author body=message attachments=files:files"
        ),
    ),
    Section(
        "questionnaires",
        "audits",
        _questionnaires,
        (
            f"{_A}/questionnaires",
            f"{_A}/questionnaires/{{questionnaire_id}}",
            f"{_A}/questionnaires/{{questionnaire_id}}/history",
            f"{_A}/questionnaires/{{questionnaire_id}}/files/{{file_id}}/download",
        ),
        ("audit_questionnaires", "questionnaire_answers", "questionnaire_template_versions"),
        _cols(
            "audit_reference=audit label=number title:title "
            "status:Questionnaires.statuses due_date:date sent_at:time completed_at:time "
            "answered questions"
        ),
    ),
    Section(
        "answers",
        "audits",
        _answers,
        (),
        (),
        _cols(
            "audit_reference=audit questionnaire question:title value=answer "
            "answered_by.full_name=by answered_at=when:time "
            "review_status=review:Questionnaires.reviews review_note=note files:files"
        ),
    ),
    Section(
        "shared_documents",
        "audits",
        _shared_documents,
        (f"{_A}/documents",),
        ("library_shares", "library_reviews", "library_evidence_links"),
        _cols(
            "audit_reference=audit reference title version.number=version "
            "status:Documents.shareStatuses shared_at:time revoked_at:time"
        ),
    ),
    Section(
        "tests_run",
        "audits",
        _technical_tasks,
        (f"{_A}/technical/tasks", f"{_A}/technical/tasks/{{task_id}}"),
        ("technical_tasks", "technical_task_events"),
        _cols(
            "audit_reference=audit profile_key=test:Technical.profileName "
            "asset_name=asset target_network=network status:Technical.taskStatus "
            "requested_by.full_name=requested_by created_at:time finished_at:time "
            "stop_reason=reason"
        ),
    ),
    Section(
        "test_stops",
        "audits",
        _stops,
        (f"{_A}/technical/stops", f"{_O}/technical/stops"),
        ("emergency_stops",),
        _cols(
            "audit_reference=audit scope:Technical.stopScope reason "
            "created_by.full_name=by created_at=when:time lifted_at:time"
        ),
    ),
    Section(
        "findings",
        "results",
        _findings,
        (f"{_A}/technical/findings",),
        ("technical_findings", "technical_finding_evidence"),
        _cols(
            "audit_reference=audit title external_title=details target asset_name=asset "
            "severity:Technical.severity status:Technical.findingStatus cve "
            "recommendation first_seen_at:time last_seen_at:time"
        ),
    ),
    Section(
        "vulnerabilities",
        "results",
        _vulnerabilities,
        (
            f"{_A}/vulnerabilities",
            f"{_A}/vulnerabilities/{{match_id}}",
            f"{_A}/vulnerabilities/{{match_id}}/cvss-context",
            f"{_A}/vulnerabilities/{{match_id}}/remediation/lifecycle",
            f"{_A}/vulnerabilities/{{match_id}}/documents/{{document_id}}/download",
        ),
        (
            "vulnerability_matches",
            "vulnerability_match_events",
            "vulnerability_match_findings",
            "vulnerabilities",
            "cvss_context_assessments",
            "vulnerability_documents",
            "risk_assessments",
            "remediations",
            "remediation_events",
            "vulnerability_retests",
        ),
        _cols(
            "audit_reference=audit cve_id=cve asset_name=asset product version "
            "status:Vuln.status risk_level:Vuln.riskLevel cvss_base_score=cvss "
            "kev_listed:bool remediation_steps.measure=measure "
            "remediation_steps.due_date=due_date:date documents=files:files"
        ),
    ),
    Section(
        "vulnerability_exceptions",
        "results",
        _exceptions,
        (f"{_A}/vulnerabilities/exceptions",),
        ("vulnerability_exceptions",),
        _cols(
            "audit_reference=audit cve_id=cve asset_name=asset "
            "kind=type:Vuln.exceptionKindLabel status:Vuln.exceptionStatus reason "
            "responsible_name=owner expires_on:date"
        ),
    ),
    Section(
        "contestations",
        "results",
        _contestations,
        (
            f"{_A}/contestations",
            f"{_A}/contestations/{{contestation_id}}",
            f"{_A}/contestations/{{contestation_id}}/files/{{file_id}}/download",
        ),
        (
            "finding_contestations",
            "contestation_events",
            "contestation_documents",
        ),
        _cols(
            "audit_reference=audit label=number target_label=about "
            "grounds:Contestations.grounds status:Contestations.statuses statement "
            "response decision_note=decision files:files"
        ),
    ),
    Section(
        "risk_registers",
        "results",
        _risk_registers,
        (f"{_A}/risk-register",),
        ("risk_registers", "risk_methodology_versions", "risk_methodologies"),
        _cols(
            "audit_reference=audit status:Risks.registerStatuses shared_at:time "
            "methodology_name=methodology methodology_version.number=version"
        ),
    ),
    Section(
        "risks",
        "results",
        _risks,
        (f"{_A}/risks/{{risk_id}}",),
        (
            "audit_risks",
            "risk_ratings",
            "risk_acceptances",
            "risk_client_updates",
            "risk_sources",
        ),
        _cols(
            "audit_reference=audit label=number title inherent.level=inherent:Risks.levels "
            "residual.level=residual:Risks.levels treatment:Risks.treatments "
            "status:Risks.statuses owner.full_name=owner due_date:date "
            "treatment_plan=measure"
        ),
    ),
    Section(
        "reports",
        "results",
        _reports,
        (
            f"{_A}/reports",
            f"{_A}/reports/{{report_id}}/versions",
            f"{_A}/reports/{{report_id}}/versions/{{version_id}}",
            f"{_A}/reports/{{report_id}}/versions/{{version_id}}/render",
            f"{_A}/reports/{{report_id}}/versions/{{version_id}}/signed-copy",
        ),
        (
            "reports",
            "report_versions",
            "report_version_events",
            "report_item_decisions",
            "report_signatures",
            "report_signature_events",
        ),
        _cols(
            "audit_reference=audit report_kind=type:Reports.kind number=version "
            "status:Reports.status language published_at:time "
            "approved_by.full_name=approved_by files:files"
        ),
    ),
    Section(
        "compliance",
        "results",
        _compliance,
        (f"{_O}/compliance/overview",),
        ("compliance_assessments",),
        _cols(
            "audit_reference=audit framework framework_version=version control_id=control "
            "title:title status:Reports.compliance assessed_at:time recommendation"
        ),
    ),
    Section(
        "control_lists",
        "followed",
        _control_lists,
        (f"{_O}/compliance/lists", f"{_O}/compliance/catalogs/{{catalog_id}}/export"),
        (
            "compliance_catalogs",
            "compliance_catalog_controls",
            "compliance_catalog_events",
            "control_list_offers",
        ),
        _cols(
            "name framework version language publisher controls imported_at:time "
            "archive_path=file:path"
        ),
    ),
    Section(
        "client_risks",
        "followed",
        _client_risks,
        (f"{_O}/client-risks", f"{_O}/client-risks/{{entry_id}}"),
        (
            "client_risks",
            "client_risk_assessments",
            "client_risk_events",
            "client_risk_shares",
            "client_risk_updates",
        ),
        _cols(
            "label=number title level:Risks.levels status:ClientRisks.statuses "
            "owner.full_name=owner due_date:date treatment_plan=measure"
        ),
    ),
    Section(
        "client_fixes",
        "followed",
        _client_fixes,
        (
            f"{_O}/client-fixes",
            f"{_O}/client-fixes/{{entry_id}}",
            f"{_O}/client-fixes/{{entry_id}}/files/{{file_id}}/download",
        ),
        (
            "client_fixes",
            "client_fix_occurrences",
            "client_fix_events",
            "client_fix_shares",
            "client_fix_updates",
            "client_fix_verifications",
        ),
        _cols(
            "label=number title target asset severity:Technical.severity "
            "status:ClientFixes.statuses owner.full_name=owner due_date:date "
            "plan=measure files:files"
        ),
    ),
    Section(
        "library",
        "followed",
        _library,
        (
            f"{_O}/library/documents",
            "/library/documents/{document_id}",
            "/library/documents/{document_id}/history",
            "/library/documents/{document_id}/versions/{version_id}/download",
        ),
        ("library_documents", "library_document_versions", "library_events"),
        _cols(
            "reference title doc_type=type:Documents.types status:Documents.statuses "
            "classification:Documents.classifications owner.full_name=owner "
            "review_date:date expiry_date:date versions=files:files"
        ),
    ),
    Section(
        "audit_history",
        "history",
        _audit_history,
        (f"{_A}/history",),
        ("audit_events",),
        _cols(
            "audit_reference=audit occurred_at=when:time action "
            "outcome:Dashboard.outcomes actor_email=by"
        ),
    ),
    Section(
        "audit_log",
        "history",
        _audit_log,
        (f"{_O}/audit-events",),
        ("audit_events",),
        _cols(
            "occurred_at=when:time action outcome:Dashboard.outcomes actor_email=by "
            "target_type=about ip_address"
        ),
    ),
)

# --- left out, with the reason --------------------------------------------------------

PERSONAL = "belongs to one person's account, not to the organisation"
PUBLIC = "public reference data, the same for everyone"
COMPUTED = "computed from data that is in the export"
CHOICES = "choices offered by a form, or a check of what may be done now"
FIRM = "the audit firm's page; a client is not shown it"
PLATFORM = "a platform administrator's page"
TECHNICAL = "how the platform works, no client data"
SECRET = "holds secrets or their digests; never leaves the platform"  # noqa: S105
SAME = "another way to the same data"
SELF = "the export itself"

# Whole groups: every address below them.
PREFIXES_LEFT_OUT: dict[str, str] = {
    "/admin/": PLATFORM,
    "/auth/": PERSONAL,
    "/health/": TECHNICAL,
}

ROUTES_LEFT_OUT: dict[str, str] = {
    "/users/me": PERSONAL,
    "/users/me/security": PERSONAL,
    "/users/me/keys": PERSONAL,
    "/users/me/security/events": PERSONAL,
    "/users/me/identities": PERSONAL,
    "/users/me/sessions": PERSONAL,
    "/users/me/personal-data": PERSONAL,
    "/organizations/{org_id}/members/{user_id}/open-work": SAME,
    "/organizations/{org_id}/people/{user_id}/removal": PERSONAL,
    "/notifications": PERSONAL,
    "/notifications/email-delivery": PERSONAL,
    "/notifications/preferences": PERSONAL,
    "/notifications/unread-count": PERSONAL,
    "/organizations/{org_id}/audit-events/filters": CHOICES,
    "/calendar": SAME,
    "/calendar/filters": CHOICES,
    "/tasks/mine": SAME,
    "/technical/tasks": SAME,
    "/technical/profiles": TECHNICAL,
    "/dashboards/{kind}": COMPUTED,
    "/reports/dashboard": FIRM,
    "/questionnaire-templates": FIRM,
    "/questionnaire-templates/{template_id}": FIRM,
    "/questionnaire-templates/{template_id}/history": FIRM,
    "/questionnaire-templates/{template_id}/versions/{version_id}": FIRM,
    "/risk-methodologies": FIRM,
    "/risk-methodologies/{methodology_id}": FIRM,
    "/risk-methodologies/{methodology_id}/history": FIRM,
    "/risk-methodologies/{methodology_id}/versions/{version_id}": FIRM,
    "/compliance/catalog": PUBLIC,
    "/compliance/catalogs": SAME,
    "/compliance/catalogs/{catalog_id}": SAME,
    "/compliance/mappings": PUBLIC,
    "/vulnerabilities": PUBLIC,
    "/vulnerabilities/{cve_id}": PUBLIC,
    "/vulnerabilities/risk-model/validation": TECHNICAL,
    "/vulnerabilities/sync/status": TECHNICAL,
    "/organizations": SAME,
    f"{_O}/data-export": SELF,
    f"{_O}/data-export/{{export_id}}/parts/{{number}}": SELF,
    f"{_O}/dashboard": COMPUTED,
    f"{_O}/clients": FIRM,
    f"{_O}/client-fixes/record": SAME,
    f"{_O}/client-risks/record": SAME,
    f"{_O}/library/shareable-audits": CHOICES,
    f"{_O}/library/pending-approvals": COMPUTED,
    f"{_O}/retention": FIRM,
    f"{_O}/retention/lists/{{list_id}}": FIRM,
    f"{_O}/retention/lists/{{list_id}}/record": FIRM,
    f"{_O}/assets/permissions": CHOICES,
    f"{_O}/assets/{{asset_id}}": SAME,
    f"{_O}/ownership/documents": CHOICES,
    f"{_O}/agents/{{agent_id}}": SAME,
    f"{_O}/vulnerability-dashboard": COMPUTED,
    f"{_O}/signing/profiles": FIRM,
    f"{_A}/active-testing-eligibility": CHOICES,
    f"{_A}/client-contacts": FIRM,
    f"{_A}/conversations/subjects": CHOICES,
    f"{_A}/questionnaire-versions": FIRM,
    f"{_A}/questionnaires/linked": FIRM,
    f"{_A}/questionnaires/control-counts": FIRM,
    f"{_A}/risk-methodology-versions": FIRM,
    f"{_A}/risk-register/history": FIRM,
    f"{_A}/risk-register/suggestions": FIRM,
    f"{_A}/risk-register/before-completion": FIRM,
    f"{_A}/risks/{{risk_id}}/history": FIRM,
    f"{_A}/client-fixes": FIRM,
    f"{_A}/client-fixes/before-completion": FIRM,
    f"{_A}/client-fixes/{{entry_id}}/files/{{file_id}}/download": FIRM,
    f"{_A}/client-risks": FIRM,
    f"{_A}/documents/reusable": CHOICES,
    f"{_A}/documents/links": SAME,
    f"{_A}/documents/{{share_id}}/download": SAME,
    f"{_A}/technical/eligibility": CHOICES,
    f"{_A}/technical/inventory-collections": SAME,
    f"{_A}/technical/evidence": FIRM,
    f"{_A}/technical/evidence/{{evidence_id}}/raw": FIRM,
    f"{_A}/vulnerabilities/queue": FIRM,
    f"{_A}/vulnerabilities/dashboard": COMPUTED,
    f"{_A}/vulnerabilities/{{match_id}}/risk-preview": FIRM,
    f"{_A}/compliance": FIRM,
    f"{_A}/compliance/framework": FIRM,
    f"{_A}/compliance/control": FIRM,
    f"{_A}/compliance/sources": FIRM,
    f"{_A}/compliance/before-completion": FIRM,
    f"{_A}/compliance/assessments": FIRM,
    f"{_A}/reports/{{report_id}}": SAME,
    f"{_A}/reports/{{report_id}}/versions/{{version_id}}/items": FIRM,
    f"{_A}/reports/{{report_id}}/versions/{{version_id}}/verify": COMPUTED,
    f"{_A}/reports/{{report_id}}/versions/{{version_id}}/render-jobs/{{job_id}}": FIRM,
    f"{_A}/reports/{{report_id}}/versions/{{version_id}}/render-jobs/{{job_id}}/download": FIRM,
    f"{_A}/reports/{{report_id}}/versions/{{version_id}}/snapshot": FIRM,
}


TABLES_LEFT_OUT: dict[str, str] = {
    "agent_log_receipts": TECHNICAL,
    "agent_request_nonces": SECRET,
    "audit_control_lists": FIRM,
    "audit_event_organizations": SAME,  # decides which events the audit log holds
    "audit_task_events": FIRM,
    "compliance_assessment_sources": FIRM,
    "compliance_mappings": PUBLIC,
    "data_export_events": SELF,
    "data_export_parts": SELF,
    "data_exports": SELF,
    "db_integrity_baselines": TECHNICAL,
    "email_suppressions": PERSONAL,
    "feed_sync_runs": TECHNICAL,
    "mfa_recovery_codes": SECRET,
    "storage_keys": SECRET,
    "stored_file_checks": TECHNICAL,
    "user_key_challenges": SECRET,
    "user_keys": SECRET,
    "notification_preferences": PERSONAL,
    "notifications": PERSONAL,
    "membership_departures": COMPUTED,
    "person_removal_events": PERSONAL,
    "person_removals": PERSONAL,
    "platform_admin_grants": PERSONAL,
    "provider_client_links": PLATFORM,
    "questionnaire_control_links": FIRM,
    "questionnaire_events": FIRM,
    "questionnaire_template_events": FIRM,
    "questionnaire_templates": FIRM,
    "relationship_endings": PLATFORM,
    "report_render_job_events": TECHNICAL,
    "report_render_jobs": TECHNICAL,
    "report_signer_profiles": FIRM,
    "report_signing_policies": PLATFORM,
    "retention_events": FIRM,
    "risk_events": FIRM,
    "risk_methodology_events": FIRM,
    "risk_models": TECHNICAL,
    "security_log_state": TECHNICAL,
    "sso_attempts": SECRET,
    "technical_evidence": FIRM,
    "trusted_list_services": PUBLIC,
    "trusted_list_snapshots": PUBLIC,
    "user_sessions": SECRET,
    "user_tokens": SECRET,
    "email_changes": SECRET,
    "vulnerability_cpe_ranges": PUBLIC,
    "vulnerability_cvss_metrics": PUBLIC,
    "vulnerability_epss_scores": PUBLIC,
    "vulnerability_history": PUBLIC,
}


__all__ = ["SECTIONS", "Column", "FileRef", "Section", "Source", "clean"]
