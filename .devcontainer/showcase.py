"""The presentation audits of the demonstration (docs/DEMO.md): invented people and data.

Runs inside the "api" container (.devcontainer/showcase.sh). Everything goes through the
API, with the same rules as for real work: scope and authorization approved by the client,
four eyes on reports and risks, the antivirus on every file. Only the invented colleagues
are written directly, because nobody can read their invitation; their passwords are random
and are not kept. The accounts of the demonstration are used by name, never signed in.
"""

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import secrets
import struct
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, date, datetime, timedelta

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_password
from app.db.session import get_sessionmaker
from app.models import Audit, Membership, Organization, User

if not get_settings().is_dev_like:
    sys.exit("Only for the demonstration (development or test).")

BASE = os.environ.get("SHOWCASE_BASE", "http://127.0.0.1:8000")
ORIGIN = get_settings().allowed_origins[0]
FIRST = "Audit de securitate NIS2 și ISO 27001"
SECOND = "Evaluarea portalului pentru clienți"
LOADING = f"{SECOND} (se încarcă)"  # gets its own title when everything is loaded
LEAD = "elena.dumitrescu@provider.example.com"  # does the work of the presentation
SQL = get_sessionmaker()


def day(offset: int = 0) -> str:
    return (date.today() + timedelta(days=offset)).isoformat()


def at(offset: int, hour: int) -> str:
    d = datetime.now(UTC) + timedelta(days=offset)
    return d.replace(hour=hour, minute=0, second=0, microsecond=0).isoformat()


def say(text: str) -> None:
    print(f"  {text}", flush=True)


def pdf(title: str, *lines: str) -> bytes:
    """A small, valid one-page PDF. Base fonts have no Romanian letters: plain text only."""
    text = f"BT /F1 16 Tf 60 780 Td ({title}) Tj /F1 11 Tf"
    for line in ("Document inventat pentru demonstratie.", "", *lines):
        text += f" 0 -22 Td ({line}) Tj"
    stream = (text + " ET").encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R"
        b" /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    table = b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + (
        b"xref\n0 6\n0000000000 65535 f \n%strailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
        % (table, len(out))
    )


def totp(secret: str) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at_ = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at_ : at_ + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class Person:
    def __init__(self, email: str, name: str, org: Organization, role: Role) -> None:
        password = f"Show-{secrets.token_urlsafe(24)}-9"
        with SQL() as db:
            user = db.query(User).filter_by(email=email).one_or_none()
            if user is None:
                user = User(email=email, full_name=name, password_hash=hash_password(password))
                db.add(user)
                db.flush()
                db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
            else:  # an earlier run stopped half-way: these accounts belong to this script
                user.password_hash, user.mfa_enabled = hash_password(password), False
                user.mfa_secret_encrypted = user.mfa_last_used_step = None
            db.commit()
            self.id, self.name = str(user.id), name
        self.jar = http.cookiejar.CookieJar()
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.post("auth/login", email=email, password=password)
        secret = self.post("auth/mfa/enroll/start")["secret"]
        self.post("auth/mfa/enroll/confirm", code=totp(secret))

    def send(self, method: str, path: str, data: bytes | None, kind: str):  # type: ignore[no-untyped-def]
        for _ in range(12):
            csrf = next((c.value for c in self.jar if c.name == "ca_csrf"), None) or ""
            headers = {"content-type": kind, "origin": ORIGIN, "x-csrf-token": csrf}
            request = urllib.request.Request(  # noqa: S310
                f"{BASE}/api/v1/{path}", data=data, method=method, headers=headers
            )
            try:
                with self.http.open(request, timeout=120) as answer:
                    body = answer.read()
                for cookie in self.jar:  # this script talks to the API inside its container
                    cookie.secure = False
                return json.loads(body) if body else {}
            except urllib.error.HTTPError as error:
                if error.code != 429:
                    said = error.read().decode()[:600]
                    raise SystemExit(f"{self.name}: {method} {path}: {error.code} {said}") from None
                time.sleep(int(error.headers.get("Retry-After", "10")) + 1)
        raise SystemExit(f"{method} {path}: too many requests")

    def get(self, path: str):  # type: ignore[no-untyped-def]
        return self.send("GET", path, None, "application/json")

    def call(self, method: str, path: str, body: dict):  # type: ignore[no-untyped-def,type-arg]
        return self.send(method, path, json.dumps(body).encode(), "application/json")

    def post(self, path: str, **body):  # type: ignore[no-untyped-def]
        return self.call("POST", path, body)

    def upload(self, path: str, name: str, content: bytes, **fields: str):  # type: ignore[no-untyped-def]
        mark = secrets.token_hex(12)
        parts = [
            f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
            for k, v in fields.items()
        ]
        parts.append(
            f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/pdf\r\n\r\n".encode()
            + content
            + b"\r\n"
        )
        data = b"".join(parts) + f"--{mark}--\r\n".encode()
        return self.send("POST", path, data, f"multipart/form-data; boundary={mark}")


def wait(what: str, ready, minutes: int = 12):  # type: ignore[no-untyped-def]
    end = time.time() + minutes * 60
    while time.time() < end:
        value = ready()
        if value:
            return value
        time.sleep(3)
    raise SystemExit(f"Nu s-a terminat la timp: {what}")


with SQL() as db:
    if db.query(Audit).filter_by(title=SECOND).first() is not None:
        print("Auditurile de prezentare există deja; nu s-a schimbat nimic.")
        sys.exit(0)
    provider = db.query(Organization).filter_by(slug="cyberaudit-provider").one()
    client_org = db.query(Organization).filter_by(slug="acme-industries").one()
    known = {
        who: str(db.query(User).filter_by(email=email).one().id)
        for who, email in (
            ("andrei", "lead.auditor@provider.example.com"),
            ("maria", "client.admin@acme.example.com"),
            ("ion", "client.user@acme.example.com"),
        )
    }
    # An earlier run that stopped half-way left these open. Only its own are cancelled.
    left = [
        str(x.id)
        for x in db.query(Audit).join(User, Audit.created_by_user_id == User.id)
        if x.title in (FIRST, LOADING)
        and x.created_by_user_id == db.query(User.id).filter_by(email=LEAD).scalar()
        and x.status.value not in ("COMPLETED", "CANCELLED")
    ]
P, C = str(provider.id), str(client_org.id)

say("echipa și clientul")
elena = Person(LEAD, "Elena Dumitrescu", provider, Role.LEAD_AUDITOR)
vlad = Person("vlad.stanciu@provider.example.com", "Vlad Stanciu", provider, Role.AUDITOR)
ioana = Person("ioana.marinescu@provider.example.com", "Ioana Marinescu", provider, Role.AUDITOR)
radu = Person("radu.stan@acme.example.com", "Radu Stan", client_org, Role.CLIENT_ADMIN)
for half in left:
    for e in elena.get(f"audits/{half}/calendar"):
        if e["status"].upper() != "CANCELLED":
            elena.post(
                f"audits/{half}/calendar/{e['id']}/cancel",
                version=e["version"],
                reason="Încărcare întreruptă.",
            )
    elena.post(f"audits/{half}/transitions", to_status="CANCELLED", reason="Încărcare întreruptă.")


def asset(name: str, kind: str, criticality: str, **more: str) -> str:
    found = [
        a for a in radu.get(f"organizations/{C}/assets?limit=100")["items"] if a["name"] == name
    ]
    if found:
        return str(found[0]["id"])
    body = {
        "name": name,
        "asset_type": kind,
        "environment": "production",
        "criticality": criticality,
    }
    return str(radu.post(f"organizations/{C}/assets", **body, **more)["id"])


def software(asset_id: str, vendor: str, product: str, version: str, cpe: str) -> None:
    path = f"organizations/{C}/assets/{asset_id}/software"
    if not any(s["product"] == product for s in radu.get(path)):
        radu.post(
            path,
            vendor=vendor,
            product=product,
            version=version,
            source="client_document",
            cpe=f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*",
            evidence_note="Inventarul serverelor, date inventate",
        )


web = asset(
    "portal.acme.example.com",
    "web_application",
    "critical",
    hostname="portal.acme.example.com",
    operating_system="Debian 12",
    owner_name="Radu Stan",
)
erp = asset(
    "srv-erp-01", "server", "critical", ip_address="10.20.0.15", operating_system="Ubuntu 22.04"
)
old = asset("srv-arhiva", "server", "medium", ip_address="10.20.0.40", operating_system="Linux")
fw = asset("fw-sediu", "network_device", "high", ip_address="10.20.0.1")
software(web, "Apache", "HTTP Server", "2.4.49", "apache:http_server")
software(erp, "Apache", "Log4j", "2.14.1", "apache:log4j")
software(old, "F5", "nginx", "0.7.64", "f5:nginx")


def audit(
    title: str, start: int, end: int, objectives: str, frameworks: list[str], assets: list[str]
) -> str:
    """An audit led by the auditor of the demonstration, up to the start of the work."""
    a = elena.post(
        "audits",
        provider_organization_id=P,
        client_organization_id=C,
        title=title,
        description="Date inventate, pentru prezentare.",
        lead_auditor_id=elena.id,
        start_date=day(start),
        end_date=day(end),
    )["id"]
    base = f"audits/{a}"
    for one in assets:
        radu.call("PATCH", f"organizations/{C}/assets/{one}", {"audit_id": a})
    # Elena stays in the team as an auditor; nobody may add themselves.
    elena.call("PATCH", base, {"lead_auditor_id": known["andrei"]})
    scope = elena.post(
        f"{base}/scope/versions",
        objectives=objectives,
        systems=["Portal pentru clienți", "Server ERP", "Server de arhivă"],
        networks=["10.20.0.0/24"],
        domains=["portal.acme.example.com"],
        exclusions=["10.20.0.200/32"],
        frameworks=frameworks,
        methodology="Interviuri, analiză de documente și analiză tehnică, după OWASP WSTG.",
    )["id"]
    elena.post(f"{base}/scope/versions/{scope}/submit")
    radu.post(f"{base}/scope/versions/{scope}/approve", note="De acord cu domeniul propus.")
    z = elena.post(
        f"{base}/authorizations",
        client_signatory_name="Maria Ionescu",
        client_signatory_title="Director general",
        provider_responsible_user_id=known["andrei"],
        issued_on=day(min(start, 0)),
        valid_from=day(min(start, 0)),
        valid_until=day(60),
        operational_restrictions="Fără teste care pot opri serviciile. Numai între 20:00 și 06:00.",
        asset_ids=assets,
    )["id"]
    elena.upload(
        f"{base}/authorizations/{z}/documents",
        "autorizare-semnata.pdf",
        pdf("Autorizare de testare", "ACME Industries SRL", "Semnata de Maria Ionescu"),
    )

    def scanned() -> bool:
        mine = next(x for x in elena.get(f"{base}/authorizations") if x["id"] == z)
        found = {d["scan_status"].lower() for d in mine["documents"]}
        if found & {"infected"}:
            raise SystemExit("Antivirusul a respins documentul inventat")
        return found == {"clean"}

    wait("verificarea antivirus (la prima pornire își descarcă semnăturile)", scanned)
    elena.post(f"{base}/authorizations/{z}/submit")
    radu.post(f"{base}/authorizations/{z}/approve")
    for status in ("PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"):
        elena.post(f"{base}/transitions", to_status=status)
    elena.post(
        f"{base}/team",
        user_id=vlad.id,
        role="technical_specialist",
        domains=["web_applications", "vulnerability_management"],
        responsibilities="Analiza tehnică",
    )
    elena.post(
        f"{base}/team", user_id=ioana.id, role="reviewer", responsibilities="Revizie independentă"
    )
    return str(a)


def task(
    base: str, title: str, who: str, priority: str, due: int, *steps: str, client: bool = False
) -> None:
    t = elena.post(
        f"{base}/tasks",
        title=title,
        assignee_user_id=who,
        priority=priority,
        due_date=day(due),
        client_visible=client,
    )
    for status in steps:
        note = "Așteptăm documentele de la client." if status == "WAITING_CLIENT" else None
        t = elena.post(
            f"{base}/tasks/{t['id']}/transition", version=t["version"], status=status, note=note
        )


def meeting(base: str, kind: str, title: str, offset: int, hour: int, place: str) -> None:
    elena.post(
        f"{base}/calendar",
        kind=kind,
        title=title,
        location=place,
        starts_at=at(offset, hour),
        ends_at=at(offset, hour + 1),
        timezone="Europe/Bucharest",
        visibility="engagement",
        remind_minutes=60,
        attendee_ids=[known["andrei"], known["maria"], radu.id],
    )


def request(base: str, kind: str, title: str, text: str, due: int, who: str) -> dict:  # type: ignore[type-arg]
    return elena.post(  # type: ignore[no-any-return]
        f"{base}/requests",
        kind=kind,
        title=title,
        description=text,
        due_date=day(due),
        assignee_user_id=who,
    )


def answer_request(base: str, r: dict, file: str, content: bytes, text: str) -> dict:  # type: ignore[type-arg]
    path = f"{base}/requests/{r['id']}"
    radu.upload(f"{path}/files", file, content)
    wait(
        f"verificarea fișierului {file}",
        lambda: all(f["scan_status"].lower() == "clean" for f in radu.get(path)["files"]),
    )
    return radu.post(f"{path}/respond", version=radu.get(path)["version"], text=text)  # type: ignore[no-any-return]


def accept_request(base: str, r: dict) -> None:  # type: ignore[type-arg]
    path = f"{base}/requests/{r['id']}"
    now = elena.post(f"{path}/review", version=r["version"])
    elena.post(
        f"{path}/decide", version=now["version"], accept=True, note="Documentul este complet."
    )


def conversation(
    base: str, subject: str, subject_id: str, title: str, *messages: tuple[Person, str]
) -> None:
    c = messages[0][0].post(
        f"{base}/conversations", subject_type=subject, subject_id=subject_id, title=title
    )
    for who, text in messages:
        who.post(f"{base}/conversations/{c['id']}/messages", body=text)


# --- the audit at work, with something to do for every account ---------------------------
say("auditul în lucru")
template = elena.post(
    f"organizations/{P}/questionnaire-templates", name="Controale de bază NIS2", from_starter=True
)
v = template["versions"][0]
v = elena.get(f"questionnaire-templates/{template['id']}/versions/{v['id']}")
elena.post(
    f"questionnaire-templates/{template['id']}/versions/{v['id']}/publish", revision=v["revision"]
)
TEMPLATE = v["id"]
B = audit(
    LOADING,
    -5,
    25,
    "Evaluarea securității portalului prin care clienții își văd comenzile.",
    ["iso_27001", "owasp_top10"],
    [asset("api.acme.example.com", "api", "high", hostname="api.acme.example.com")],
)
b = f"audits/{B}"
meeting(b, "opening_meeting", "Ședința de deschidere", 1, 8, "Online")
meeting(b, "technical_meeting", "Discuție tehnică despre portal", 4, 11, "Online")
task(b, "Pregătește planul de testare", known["andrei"], "high", 2, "IN_PROGRESS")
task(b, "Verifică drepturile de acces din portal", vlad.id, "medium", 6)
task(b, "Cere schema rețelei", known["andrei"], "medium", 4, "WAITING_CLIENT", client=True)
request(
    b, "document", "Schema rețelei", "O schemă simplă, cu serverele portalului.", 5, known["maria"]
)
r = request(
    b,
    "clarification",
    "Cine administrează portalul?",
    "Numele firmei sau al echipei și programul de lucru.",
    5,
    radu.id,
)
radu.post(
    f"{b}/requests/{r['id']}/respond",
    version=r["version"],
    text="Echipa internă, de luni până vineri, 8-17.",
)
q = elena.post(
    f"{b}/questionnaires",
    template_version_id=TEMPLATE,
    due_date=day(10),
    assignee_user_id=known["maria"],
    instructions="Numai pentru portal.",
    send=True,
)
radu.call("PUT", f"{b}/questionnaires/{q['id']}/answers/access_policy", {"value": "yes"})
conversation(
    b,
    "audit",
    B,
    "Accesul pentru testare",
    (
        elena,
        "Avem nevoie de două conturi de test în portal, unul obișnuit și unul de administrator.",
    ),
    (radu, "Le pregătim până mâine."),
)

# --- the finished audit ----------------------------------------------------------------
say("auditul terminat: domeniu, autorizare, echipă")
A = audit(
    FIRST,
    -40,
    5,
    "Evaluarea măsurilor de securitate cerute de NIS2 și a controalelor ISO 27001.",
    ["iso_27001", "nis2"],
    [web, erp, old, fw],
)
a = f"audits/{A}"
meeting(a, "results_meeting", "Prezentarea rezultatelor", 3, 9, "Sediul ACME, sala 2")
meeting(a, "remediation_deadline", "Verificarea remedierilor", 20, 9, "Online")
task(a, "Verifică inventarul serverelor", vlad.id, "high", 1, "IN_PROGRESS", "DONE")
task(a, "Interviu cu responsabilul IT", elena.id, "medium", 1, "IN_PROGRESS", "DONE")
task(a, "Analizează procedura de acces", elena.id, "medium", 2, "IN_PROGRESS", "DONE", client=True)

say("documente și întrebări către client")
r = request(
    a,
    "document",
    "Procedura de control al accesului",
    "Versiunea aprobată, cu data ultimei revizuiri.",
    7,
    radu.id,
)
accept_request(
    a,
    answer_request(
        a,
        r,
        "procedura-acces.pdf",
        pdf("Procedura de control al accesului", "Versiunea 3.1"),
        "Procedura în vigoare, revizuită anul acesta.",
    ),
)
r = request(
    a,
    "evidence",
    "Dovada testului de restaurare",
    "Raportul ultimului test de restaurare a copiilor.",
    7,
    radu.id,
)
accept_request(
    a,
    answer_request(
        a,
        r,
        "test-restaurare.pdf",
        pdf("Test de restaurare", "Durata: 6 ore", "Rezultat: partial"),
        "Ultimul test a durat 6 ore; o bază de date nu a putut fi restaurată.",
    ),
)

say("chestionarul")
q = elena.post(
    f"{a}/questionnaires",
    template_version_id=TEMPLATE,
    due_date=day(7),
    assignee_user_id=radu.id,
    instructions="Răspundeți împreună cu echipa IT.",
    send=True,
)
qp = f"{a}/questionnaires/{q['id']}"
for key, value in {
    "access_policy": "yes",
    "access_review_frequency": "yearly",
    "privileged_accounts": 14,
    "mfa_scope": ["remote", "email"],
    "mfa_exceptions": "Conturile de administrator ale serverului ERP folosesc numai parolă.",
    "backup_exists": "yes",
    "backup_last_restore_test": day(-90),
    "incident_plan": "no",
    "incident_notes": "Planul de răspuns la incidente este în lucru.",
}.items():
    radu.call("PUT", f"{qp}/answers/{key}", {"value": value})
radu.upload(
    f"{qp}/answers/access_policy_doc/files",
    "procedura-acces.pdf",
    pdf("Procedura de control al accesului"),
)
wait(
    "verificarea fișierului din chestionar",
    lambda: all(
        f["scan_status"].lower() == "clean" for x in radu.get(qp)["answers"] for f in x["files"]
    ),
)
radu.post(f"{qp}/submit", version=radu.get(qp)["version"])
for x in elena.get(qp)["answers"]:
    if x["visible"] and x["answered"]:
        elena.post(
            f"{qp}/answers/{x['question_key']}/review", version=x["version"], decision="ACCEPTED"
        )
elena.post(f"{qp}/complete", version=elena.get(qp)["version"])

say("problemele tehnice")
vlad.post(f"{a}/vulnerabilities/correlate")
found = {m["cve_id"]: m["id"] for m in vlad.get(f"{a}/vulnerabilities?limit=100")["items"]}
missing = {"CVE-2021-41773", "CVE-2021-44228", "CVE-2010-2263"} - set(found)
if missing:
    raise SystemExit(f"Lipsesc din catalogul importat: {sorted(missing)}")
apache, log4j, windows = (
    f"{a}/vulnerabilities/{found[c]}" for c in ("CVE-2021-41773", "CVE-2021-44228", "CVE-2010-2263")
)
for path, note, fix, due in (
    (
        apache,
        "Versiunea 2.4.49 confirmată în inventarul primit de la client.",
        "Actualizați Apache HTTP Server la 2.4.51 sau mai nou.",
        7,
    ),
    (
        log4j,
        "Biblioteca Log4j 2.14.1 este folosită de serverul ERP.",
        "Actualizați Log4j la 2.17.1 sau mai nou. Până atunci blocați accesul serverului la internet.",
        14,
    ),
):
    vlad.post(f"{path}/decision", status="CONFIRMED", note=note)
    vlad.post(f"{path}/assessments")
    elena.post(f"{path}/remediation", recommendation=fix, due_date=day(due), owner_name="Radu Stan")
for cve, match in found.items():
    if cve not in ("CVE-2021-41773", "CVE-2021-44228"):
        vlad.post(
            f"{a}/vulnerabilities/{match}/decision",
            status="FALSE_POSITIVE",
            note="Nu se aplică: serverul rulează Linux, iar modulul afectat nu este folosit.",
        )
radu.post(
    f"{apache}/remediation/plan",
    measure="Actualizare în fereastra de mentenanță.",
    owner_user_id=radu.id,
    due_date=day(3),
)
radu.post(f"{apache}/remediation/progress", status="IN_PROGRESS", note="Actualizarea este testată.")
radu.post(f"{apache}/remediation/progress", status="DECLARED_FIXED", note="Actualizat la 2.4.62.")
proof = vlad.upload(
    f"{apache}/documents",
    "retestare-apache.pdf",
    pdf("Retestare", "Apache HTTP Server 2.4.62"),
    description="Versiunea după actualizare",
)
wait(
    "verificarea dovezii",
    lambda: all(d["scan_status"].lower() == "clean" for d in vlad.get(apache)["documents"]),
)
vlad.post(
    f"{apache}/retests",
    result="FIXED",
    method="document_review",
    document_ids=[proof["id"]],
    note="Serverul rulează acum versiunea 2.4.62; problema nu mai este prezentă.",
)
radu.post(
    f"{log4j}/remediation/plan",
    measure="Actualizarea aplicației ERP împreună cu furnizorul.",
    owner_user_id=radu.id,
    due_date=day(12),
)
radu.post(
    f"{log4j}/remediation/progress",
    status="IN_PROGRESS",
    note="Furnizorul a confirmat livrarea. Accesul la internet este blocat.",
)
conversation(
    a,
    "vulnerability",
    found["CVE-2021-44228"],
    "Actualizarea serverului ERP",
    (radu, "Furnizorul ne cere două săptămâni pentru actualizare. Este în regulă?"),
    (elena, "Da, dacă accesul serverului la internet rămâne blocat până atunci."),
    (radu, "Este blocat de ieri în firewall."),
)

say("conformitatea")
for framework, control, status, why, advice in (
    (
        "iso_27001",
        "A.5.15",
        "COMPLIANT",
        "Procedura de control al accesului există și este revizuită.",
        None,
    ),
    (
        "iso_27001",
        "A.5.18",
        "PARTIALLY_COMPLIANT",
        "Drepturile privilegiate sunt revizuite numai o dată pe an.",
        "Revizuiți-le în fiecare trimestru.",
    ),
    (
        "iso_27001",
        "A.5.24",
        "NON_COMPLIANT",
        "Nu există un plan de răspuns la incidente aprobat.",
        "Aprobați un plan și exersați-l anual.",
    ),
    (
        "iso_27001",
        "A.8.5",
        "NON_COMPLIANT",
        "Administratorii serverului ERP se autentifică numai cu parolă.",
        "Impuneți autentificarea multifactor.",
    ),
    (
        "iso_27001",
        "A.8.8",
        "PARTIALLY_COMPLIANT",
        "Actualizările critice se aplică cu întârziere.",
        "Stabiliți termene pentru fiecare nivel de severitate.",
    ),
    (
        "iso_27001",
        "A.8.13",
        "PARTIALLY_COMPLIANT",
        "Copiile există, dar ultima restaurare a reușit doar parțial.",
        "Testați restaurarea în fiecare trimestru.",
    ),
    (
        "nis2",
        "Art. 21(2)(b)",
        "NON_COMPLIANT",
        "Gestionarea incidentelor nu este documentată.",
        "Aprobați procedura de gestionare și raportare.",
    ),
    (
        "nis2",
        "Art. 21(2)(c)",
        "PARTIALLY_COMPLIANT",
        "Continuitatea este planificată, dar insuficient testată.",
        "Extindeți testele de restaurare.",
    ),
    ("nis2", "Art. 21(2)(i)", "COMPLIANT", "Controlul accesului este documentat și aplicat.", None),
    (
        "nis2",
        "Art. 21(2)(j)",
        "PARTIALLY_COMPLIANT",
        "Autentificarea multifactor lipsește pentru administratori.",
        "Extindeți-o la toate conturile privilegiate.",
    ),
):
    elena.post(
        f"{a}/compliance/assessments",
        framework=framework,
        control_id=control,
        status=status,
        justification=why,
        recommendation=advice,
        observations=[
            {
                "method": "interview",
                "observed_on": day(-3),
                "who": "Radu Stan, responsabil IT",
                "text": why,
            }
        ],
    )

say("registrul de riscuri")
method = elena.post(
    f"organizations/{P}/risk-methodologies", name="Metodologie 5 x 5", from_starter=True
)
mv = method["versions"][0]
mv = elena.get(f"risk-methodologies/{method['id']}/versions/{mv['id']}")
elena.post(
    f"risk-methodologies/{method['id']}/versions/{mv['id']}/publish", revision=mv["revision"]
)
register = elena.post(f"{a}/risk-register", methodology_version_id=mv["id"])
for (
    title,
    threat,
    weak,
    effect,
    kinds,
    assets_,
    before,
    after,
    treatment,
    plan,
    controls,
    steps,
) in (
    (
        "Oprirea producției din cauza unui atac ransomware",
        "Grupări de criminalitate informatică",
        "Copiile nu pot fi restaurate complet",
        "Producție oprită câteva zile",
        ["operational", "financial"],
        [erp],
        (4, 5),
        (2, 4),
        "mitigate",
        "Copii izolate de rețea și test de restaurare trimestrial.",
        [("iso_27001", "A.8.13")],
        ("TREATMENT_PLANNED", "IN_TREATMENT"),
    ),
    (
        "Acces neautorizat cu un cont de administrator",
        "Parole furate prin phishing",
        "Lipsa autentificării multifactor",
        "Modificarea datelor din ERP",
        ["operational", "personal_data"],
        [erp],
        (4, 4),
        (2, 3),
        "mitigate",
        "Autentificare multifactor pentru toți administratorii.",
        [("iso_27001", "A.8.5")],
        ("TREATMENT_PLANNED",),
    ),
    (
        "Raportarea întârziată a unui incident către autorități",
        "Incident nedetectat sau neraportat",
        "Nu există un plan de răspuns aprobat",
        "Amenzi și pierderea încrederii",
        ["legal", "reputational"],
        [],
        (3, 4),
        (2, 2),
        "mitigate",
        "Plan de răspuns aprobat, cu responsabili și termene.",
        [("nis2", "Art. 21(2)(b)")],
        ("TREATMENT_PLANNED",),
    ),
    (
        "Serverul vechi de arhivă nu mai primește actualizări",
        "Exploatarea unei probleme cunoscute",
        "Programe ieșite din suport",
        "Pierderea documentelor arhivate",
        ["operational"],
        [old],
        (4, 4),
        None,
        "accept",
        "Serverul se retrage la anul; accesul este numai din rețeaua internă.",
        [],
        (),
    ),
):
    k = elena.post(
        f"{a}/risks",
        title=title,
        threat=threat,
        vulnerability=weak,
        consequence=effect,
        categories=kinds,
        asset_ids=assets_,
        treatment=treatment,
        treatment_plan=plan,
        owner_user_id=radu.id,
        due_date=day(30),
        control_refs=[{"framework": f, "control_id": c} for f, c in controls],
    )
    rp = f"{a}/risks/{k['id']}"
    k = elena.post(
        f"{rp}/ratings",
        version=k["version"],
        kind="inherent",
        likelihood=before[0],
        impact=before[1],
        rationale="Estimat cu echipa clientului, după interviuri.",
    )
    if k["status"] == "IDENTIFIED":
        k = elena.post(f"{rp}/status", version=k["version"], status="ASSESSED")
    for status in steps:
        k = elena.post(f"{rp}/status", version=k["version"], status=status)
    if after:
        k = elena.post(
            f"{rp}/ratings",
            version=k["version"],
            kind="residual",
            likelihood=after[0],
            impact=after[1],
            rationale="După aplicarea planului de tratare.",
        )
accepted = k["id"]
elena.post(f"{a}/risk-register/share", version=elena.get(f"{a}/risk-register")["version"])
k = radu.get(f"{a}/risks/{accepted}")
radu.post(
    f"{a}/risks/{accepted}/acceptance",
    version=k["version"],
    review_until=day(180),
    justification="Costul înlocuirii imediate este mai mare decât pierderea posibilă.",
)
ioana.post(
    f"{a}/risks/{accepted}/acceptance/decision",
    decision="approve",
    note="Acceptat până la retragerea serverului.",
)

say("rapoartele: revizie, aprobare independentă, semnătură de test, publicare")
for status in ("EVIDENCE_COLLECTION", "REVIEW"):
    elena.post(f"{a}/transitions", to_status=status)
for kind in ("executive", "technical"):
    rb = f"{a}/reports/{elena.post(f'{a}/reports', kind=kind)['id']}"
    vp = f"{rb}/versions/{elena.post(f'{rb}/versions', language='ro')['id']}"
    elena.call(
        "PATCH",
        vp,
        {
            "executive_summary": "ACME Industries are o bază bună: accesul este controlat și copiile există. Trei lucruri cer atenție acum: "
            "autentificarea multifactor pentru administratori, planul de răspuns la incidente și actualizarea serverului ERP.",
            "auditor_conclusion": "Măsurile sunt parțial potrivite cerințelor NIS2. O problemă critică a fost remediată și verificată în timpul "
            "auditului; a doua este în lucru, cu termen stabilit.",
            "recommendations": "1. Autentificare multifactor pentru toți administratorii. 2. Plan de răspuns la incidente aprobat de conducere. "
            "3. Actualizarea Log4j. 4. Test de restaurare în fiecare trimestru.",
            "limitations_note": "Raport de prezentare, cu date inventate. Nu descrie o organizație reală.",
        },
    )
    elena.post(f"{vp}/transition", action="submit")
    for item in elena.get(f"{vp}/items"):
        if item["decision"] is None:
            elena.post(
                f"{vp}/decisions",
                item_type=item["item_type"],
                item_id=item["id"],
                decision="CONFIRM" if item["category"] == "confirmed" else "INSUFFICIENT_EVIDENCE",
                justification="Verificat pe baza dovezilor din dosar.",
            )
    elena.post(f"{vp}/transition", action="complete_review")
    ioana.post(f"{vp}/transition", action="approve", note="Revizuit independent.")

    def approved(path: str = vp) -> dict | None:  # type: ignore[type-arg]
        seen = elena.get(path)
        return seen if seen["status"] == "APPROVED" else None

    done = wait("crearea raportului PDF", approved)
    elena.post(f"{vp}/signature", document_sha256=done["artifact_pdf_sha256"])
    wait("semnătura de test", lambda path=vp: elena.get(path)["status"] == "SIGNED", 3)
    elena.post(f"{vp}/transition", action="publish")
elena.call("PATCH", b, {"title": SECOND})
ioana.post(f"{a}/transitions", to_status="COMPLETED")

print("Gata: un audit terminat, cu rapoarte publicate, și unul în lucru.")
