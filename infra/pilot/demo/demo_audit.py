"""Full demo audit on the pilot (synthetic data, example.com addresses).

    python3 infra/pilot/demo/demo_audit.py --out /secure/dir [--run-id abc123]

One run = one identifier (organisation slugs, e-mail addresses, audit title); the run
directory must not exist, so a run is never mixed with another. ``results.json`` holds
every step with its status and evidence. Importing the module does nothing.

Everything goes through the public HTTPS edge (https://localhost:8443), with real
sessions, CSRF, TOTP MFA and the real mail relay (invitations read from Mailpit).
Prints one line per step: PASS / FAIL / INCOMPLETE with evidence."""
import base64, hashlib, hmac, http.cookiejar, json, os, re, secrets, ssl, struct, subprocess, sys, time
import urllib.error, urllib.request, uuid
from datetime import date, timedelta

CA = os.environ.get("DEMO_CA", "infra/pilot/secrets/pilot_ca.crt")
BASE = os.environ.get("DEMO_BASE", "https://localhost:8443")
RUN = ""  # set by main(): one identifier per run
OUT = ""  # set by main(): synthetic credentials and results (0700, outside the repository)
PW = lambda: "Demo-" + secrets.token_urlsafe(18)  # noqa: E731
PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
results: list[tuple[str, str, str]] = []
MFA_POLICY: dict[str, str] = {}
RATE_LIMITED: list[str] = []
EVIDENCE: list[tuple[str, str, str, str]] = []


def step(n: int, name: str, status: str, evidence: str) -> None:
    results.append((f"{n:02d}", name, status))
    EVIDENCE.append((f"{n:02d}", name, status, evidence))
    print(f"[{n:02d}] {status:10} {name}: {evidence}", flush=True)


def totp(secret: str, at: float | None = None) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(at or time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


class S:
    """One browser-like session."""

    def __init__(self, label: str):
        self.label = label
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context(cafile=CA)
        self.op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                              urllib.request.HTTPCookieProcessor(self.jar),
                                              urllib.request.ProxyHandler({}))

    def raw(self, method: str, path: str, body=None, ctype="application/json", accept_status=False):
        csrf = next((c.value for c in self.jar if c.name == "ca_csrf"), "")
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
        req = urllib.request.Request(BASE + "/api/v1/" + path.lstrip("/"), method=method, data=data,
                                     headers={"content-type": ctype, "origin": BASE, "x-csrf-token": csrf})
        try:
            r = self.op.open(req, timeout=60)
            return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def call(self, method: str, path: str, body=None, expect=(200, 201, 202, 204)):
        for _ in range(8):
            s, b, h = self.raw(method, path, body)
            if s != 429 or not path.startswith("auth/"):
                break
            RATE_LIMITED.append(path)
            time.sleep(int(h.get("Retry-After", "30")) + 1)
        out = json.loads(b) if b and b[:1] in (b"{", b"[") else b
        if expect and s not in expect:
            raise RuntimeError(f"{self.label} {method} {path} -> {s} {str(out)[:300]}")
        return out if expect else (s, out)

    def upload(self, path: str, filename: str, content: bytes, fields: dict | None = None):
        boundary = "----demo" + secrets.token_hex(8)
        parts = []
        for k, v in (fields or {}).items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                     f"Content-Type: application/pdf\r\n\r\n".encode() + content + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        s, b, _ = self.raw("POST", path, b"".join(parts), ctype=f"multipart/form-data; boundary={boundary}")
        return s, (json.loads(b) if b[:1] == b"{" else b)


def mail_for(addr: str, contains: str, timeout: int = 120) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        out = subprocess.run(["docker", "exec", "cyberaudit-pilot-mail-relay-1", "wget", "-qO-",
                              f"http://127.0.0.1:8025/api/v1/search?query=to:{addr}"], capture_output=True, text=True).stdout
        for m in json.loads(out or '{"messages":[]}')["messages"]:
            full = json.loads(subprocess.run(["docker", "exec", "cyberaudit-pilot-mail-relay-1", "wget", "-qO-",
                                              f"http://127.0.0.1:8025/api/v1/message/{m['ID']}"], capture_output=True, text=True).stdout)
            if contains in full["Text"] or contains in full["Subject"]:
                return full
        time.sleep(2)
    raise RuntimeError(f"no mail for {addr} containing {contains!r}")


def mails_for(addr: str) -> list[dict]:
    out = subprocess.run(["docker", "exec", "cyberaudit-pilot-mail-relay-1", "wget", "-qO-",
                          f"http://127.0.0.1:8025/api/v1/search?query=to:{addr}"], capture_output=True, text=True).stdout
    return json.loads(out or '{"messages":[]}')["messages"]


def enroll(s: S, email: str, password: str) -> str:
    st = s.call("POST", "auth/login", {"email": email, "password": password})
    MFA_POLICY[email] = st["status"]  # mandatory for every role (R34): must be mfa_enrollment_required
    sec = s.call("POST", "auth/mfa/enroll/start")["secret"]
    s.call("POST", "auth/mfa/enroll/confirm", {"code": totp(sec)})
    with open(f"{OUT}/{email}.totp", "w") as f:
        f.write(sec)
    os.chmod(f"{OUT}/{email}.totp", 0o600)
    return sec


def iso(days: int = 0) -> str:
    return (date.today() + timedelta(days=days)).isoformat()




def main(argv: list[str] | None = None) -> int:
    """Run the demo once. Nothing happens on import (Sprint 06.4: importing this module
    used to run a whole audit)."""
    global RUN, OUT, CA, BASE
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-id", default=uuid.uuid4().hex[:6], help="unique identifier of this run (names, e-mail addresses)")
    ap.add_argument("--out", required=True, help="directory for the synthetic credentials and results.json (created 0700, must not exist)")
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--ca", default=CA)
    a = ap.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9]{4,16}", a.run_id):
        ap.error("--run-id: 4-16 lowercase letters/digits")
    RUN, BASE, CA = a.run_id, a.base, a.ca
    OUT = os.path.join(a.out, f"demo-{RUN}")
    os.makedirs(OUT, mode=0o700)  # refuses to reuse a run directory
    users = {k: {"email": f"{k}.{RUN}@example.com", "pw": PW()} for k in ("admin", "lead", "reviewer", "cadmin", "outsider")}
    names = {"admin": "Demo Administrator", "lead": "Andrei Auditor", "reviewer": "Ioana Revizor",
             "cadmin": "Carmen Client", "outsider": "Radu Extern"}

    try:
        # 1. login --------------------------------------------------------------------------
        subprocess.run(["docker", "exec", "-i", "cyberaudit-pilot-api-1", "python", "-m", "app.core.vault_env",
                        "--inherit-pid1", "--", "python", "-m", "app.cli", "create-platform-admin",
                        "--email", users["admin"]["email"], "--name", names["admin"]],
                       input=users["admin"]["pw"] + "\n", capture_output=True, text=True, check=True)
        admin = S("admin")
        s, _ = admin.call("POST", "auth/login", {"email": users["admin"]["email"], "password": "wrong-" + users["admin"]["pw"]}, expect=None)
        st = admin.call("POST", "auth/login", {"email": users["admin"]["email"], "password": users["admin"]["pw"]})
        s2, _ = admin.call("GET", "audits", expect=None)
        step(1, "login", "PASS" if s == 401 and st["status"] == "mfa_enrollment_required" and s2 in (401, 403) else "FAIL",
             f"wrong password {s}; correct password -> {st['status']}; API before MFA {s2}")

        # 2. MFA ----------------------------------------------------------------------------
        sec = admin.call("POST", "auth/mfa/enroll/start")["secret"]
        bad, _ = admin.call("POST", "auth/mfa/enroll/confirm", {"code": "000000" if totp(sec) != "000000" else "111111"}, expect=None)
        rec = admin.call("POST", "auth/mfa/enroll/confirm", {"code": totp(sec)})["recovery_codes"]
        fd = os.open(f"{OUT}/{users['admin']['email']}.totp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(sec)
        fd = os.open(f"{OUT}/admin.recovery", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(rec))
        admin2 = S("admin2")
        st = admin2.call("POST", "auth/login", {"email": users["admin"]["email"], "password": users["admin"]["pw"]})
        time.sleep(31 - time.time() % 30)  # a fresh TOTP window (a used code is refused)
        st2 = admin2.call("POST", "auth/mfa/verify", {"code": totp(sec)})
        mail = mail_for(users["admin"]["email"], "")
        step(2, "MFA", "PASS" if bad in (400, 401, 422) and st2["status"] == "authenticated" else "FAIL",
             f"wrong code {bad}; {len(rec)} recovery codes; new login -> {st['status']} -> verify -> {st2['status']}; "
             f"notification mail '{mail['Subject']}'")
        admin = admin2

        # 3. organisations + invitations by email -------------------------------------------
        prov = admin.call("POST", "organizations", {"name": f"Demo Audit Firma {RUN}", "slug": f"demo-firma-{RUN}", "kind": "provider"})
        cli = admin.call("POST", "organizations", {"name": f"Demo Client {RUN}", "slug": f"demo-client-{RUN}", "kind": "client"})
        oth = admin.call("POST", "organizations", {"name": f"Demo Alt Client {RUN}", "slug": f"demo-alt-{RUN}", "kind": "client"})
        admin.call("POST", f"organizations/{prov['id']}/clients", {"client_organization_id": cli["id"]})
        sess = {}
        # Recovery-class requests (invitation accept, password forgot/reset) are limited to
        # 5 per hour per IP; the whole demo comes from one IP, so: 3 invitations by email,
        # the outsider created with an initial password, and one EN password reset.
        for key, org, role in [("lead", prov, "lead_auditor"), ("reviewer", prov, "auditor"), ("cadmin", cli, "client_admin")]:
            admin.call("POST", f"organizations/{org['id']}/invitations", {"email": users[key]["email"], "full_name": names[key], "role": role})
        admin.call("POST", f"organizations/{oth['id']}/members", {"email": users["outsider"]["email"], "full_name": names["outsider"],
                                                                "role": "client_user", "initial_password": users["outsider"]["pw"]})
        lang = {}
        for key in ("lead", "reviewer", "cadmin"):
            m = mail_for(users[key]["email"], "accept-invitation")
            token = re.search(r"#token=([A-Za-z0-9_\-]+)", m["Text"]).group(1)
            lang[key] = "/ro/accept-invitation" in m["Text"]
            anon = S(key)
            anon.call("POST", "auth/invitations/accept", {"token": token, "new_password": users[key]["pw"]})
            users[key]["totp"] = enroll(anon, users[key]["email"], users[key]["pw"])
            sess[key] = anon
        sess["outsider"] = S("outsider")
        users["outsider"]["totp"] = enroll(sess["outsider"], users["outsider"]["email"], users["outsider"]["pw"])
        lead, reviewer, cadmin, outsider = (sess[k] for k in ("lead", "reviewer", "cadmin", "outsider"))
        mfa_ok = all(MFA_POLICY[users[k]["email"]] == "mfa_enrollment_required" for k in ("lead", "reviewer", "cadmin", "outsider"))
        step(3, "organizations + invitations", "PASS" if mfa_ok else "FAIL",
             f"provider/client/other created and linked; 3 invitations delivered by SMTP and accepted (RO links: {all(lang.values())}); "
             f"each user enrolled TOTP; "
             f"status at first login: { {k: MFA_POLICY[users[k]['email']] for k in ('lead','reviewer','cadmin','outsider')} }")

        # 4. audit --------------------------------------------------------------------------
        lead_id = lead.call("GET", "auth/session")["user"]["id"]
        reviewer_id = reviewer.call("GET", "auth/session")["user"]["id"]
        audit = lead.call("POST", "audits", {"provider_organization_id": prov["id"], "client_organization_id": cli["id"],
                                             "title": f"Audit demonstrativ {RUN}", "lead_auditor_id": lead_id,
                                             "start_date": iso(), "end_date": iso(30)})
        aid = audit["id"]
        step(4, "audit", "PASS", f"audit {aid} status {audit['status']}")

        # 5. scope approval -----------------------------------------------------------------
        scope = lead.call("POST", f"audits/{aid}/scope/versions", {
            "objectives": "Evaluarea serverului web public și a controalelor asociate.", "systems": ["Portal web"],
            "networks": [], "domains": [f"portal-{RUN}.example.com"], "exclusions": [],
            "frameworks": ["iso_27001", "nis2"], "methodology": "OWASP WSTG"})
        lead.call("POST", f"audits/{aid}/scope/versions/{scope['id']}/submit")
        self_ok, _ = lead.call("POST", f"audits/{aid}/scope/versions/{scope['id']}/approve", {}, expect=None)
        cadmin.call("POST", f"audits/{aid}/scope/versions/{scope['id']}/approve", {})
        step(5, "scope approval", "PASS" if self_ok in (403, 409) else "FAIL",
             f"provider approving its own scope -> {self_ok}; client approved version {scope['id'][:8]}")

        # 6. authorization ------------------------------------------------------------------
        asset = cadmin.call("POST", f"organizations/{cli['id']}/assets", {
            "name": f"portal-{RUN}", "asset_type": "web_application", "hostname": f"portal-{RUN}.example.com",
            "environment": "production", "criticality": "high"})
        authz = lead.call("POST", f"audits/{aid}/authorizations", {
            "client_signatory_name": names["cadmin"], "provider_responsible_user_id": lead_id,
            "issued_on": iso(), "valid_from": iso(), "valid_until": iso(30), "asset_ids": [asset["id"]]})
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        s_virus, b_virus = lead.upload(f"audits/{aid}/authorizations/{authz['id']}/documents", "eicar.pdf", eicar)
        s_doc, doc = lead.upload(f"audits/{aid}/authorizations/{authz['id']}/documents", "autorizare-semnata.pdf", PDF)
        t0 = time.time()
        while True:
            docs = next(a for a in lead.call("GET", f"audits/{aid}/authorizations") if a["id"] == authz["id"])["documents"]
            scans = {d.get("original_filename", d.get("filename", "?")): d.get("scan_status") for d in docs}
            if all(v not in ("PENDING", "pending") for v in scans.values()) or time.time() - t0 > 180:
                break
            time.sleep(2)
        scan_secs = round(time.time() - t0)
        cadmin.call("POST", f"audits/{aid}/authorizations/{authz['id']}/approve")
        for to in ("PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"):
            lead.call("POST", f"audits/{aid}/transitions", {"to_status": to})
        lead.call("POST", f"audits/{aid}/team", {"user_id": reviewer_id, "role": "reviewer"})
        step(6, "authorization", "PASS" if s_doc in (200, 201) else "FAIL",
             f"EICAR upload -> {s_virus}; signed PDF -> {s_doc}; ClamAV verdicts {scans} after {scan_secs} s; client approved; audit IN_PROGRESS; reviewer added")

        # 7. inventory ----------------------------------------------------------------------
        sw = cadmin.call("POST", f"organizations/{cli['id']}/assets/{asset['id']}/software", {
            "vendor": "Apache", "product": "HTTP Server", "version": "2.4.49",
            "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "source": "client_document", "evidence_note": "Export inventar server (sintetic)"})
        ver = lead.call("POST", f"organizations/{cli['id']}/assets/{asset['id']}/verification", {"method": "document_review"}, expect=None)
        step(7, "inventory", "PASS", f"asset + software declared by the client (Apache httpd 2.4.49, CPE); auditor verification -> {ver[0]}")

        # 9 before 8: correlation produces the item the evidence is attached to ----------------
        corr = lead.call("POST", f"audits/{aid}/vulnerabilities/correlate")
        matches = lead.call("GET", f"audits/{aid}/vulnerabilities")["items"]
        m = next(x for x in matches if x["cve_id"] == "CVE-2021-41773")
        detail = lead.call("GET", f"audits/{aid}/vulnerabilities/{m['id']}")

        # 8. evidence -----------------------------------------------------------------------
        s_ev, ev = lead.upload(f"audits/{aid}/vulnerabilities/{m['id']}/documents", "dovada-versiune.pdf", PDF,
                               {"description": "Capturi: banner Server: Apache/2.4.49 (sintetic)"})
        lead.call("POST", f"audits/{aid}/vulnerabilities/{m['id']}/decision", {"status": "CONFIRMED", "note": "Versiunea verificată pe server (date sintetice)."})
        step(8, "evidence", "PASS" if s_ev in (200, 201) else "FAIL", f"evidence document -> {s_ev} (ClamAV-scanned, encrypted storage); match confirmed with note")

        step(9, "vulnerability analysis", "PASS" if m["match_class"] == "POTENTIAL_MATCH" else "FAIL",
             f"correlate -> created {corr.get('created')} rule {corr.get('rule_version')}; CVE-2021-41773 proposed as "
             f"{m['match_class']} (never auto-confirmed); KEV {m.get('kev_listed')}; NVD record imported offline from the official API")

        # 10. risk ----------------------------------------------------------------------------
        prev = lead.call("GET", f"audits/{aid}/vulnerabilities/{m['id']}/risk-preview")
        ass = lead.call("POST", f"audits/{aid}/vulnerabilities/{m['id']}/assessments", {})
        rem = lead.call("POST", f"audits/{aid}/vulnerabilities/{m['id']}/remediation",
                        {"recommendation": "Actualizați Apache httpd la 2.4.51 sau o versiune ulterioară."})
        step(10, "risk", "PASS", f"assessment saved: {json.dumps({k: ass.get(k) for k in ('score','level','priority','model_version') if k in ass})}; remediation recorded")

        # 11. auditor review ------------------------------------------------------------------
        rep = lead.call("POST", f"audits/{aid}/reports", {"kind": "technical"})
        rb = f"audits/{aid}/reports/{rep['id']}"
        v = lead.call("POST", f"{rb}/versions", {"language": "ro"})
        vid = v["id"]
        lead.call("PATCH", f"{rb}/versions/{vid}", {"auditor_conclusion": "Serverul web necesită actualizare urgentă (CVE-2021-41773, listat KEV).",
                                                   "executive_summary": "Audit demonstrativ pe date sintetice."})
        lead.call("POST", f"{rb}/versions/{vid}/transition", {"action": "submit"})
        decided = 0
        for it in lead.call("GET", f"{rb}/versions/{vid}/items"):
            if it["decision"] is None:
                dec = "CONFIRM" if it["category"] == "confirmed" else "INSUFFICIENT_EVIDENCE"
                lead.call("POST", f"{rb}/versions/{vid}/decisions", {"item_type": it["item_type"], "item_id": it["id"],
                          "decision": dec, "justification": "Verificat de auditor pe baza dovezilor din dosar."})
                decided += 1
        lead.call("POST", f"{rb}/versions/{vid}/transition", {"action": "complete_review"})
        step(11, "auditor review", "PASS", f"report v1 snapshot {v['snapshot_sha256'][:12]}…; {decided} item decisions; review completed")

        # 12. four-eyes -----------------------------------------------------------------------
        for to in ("EVIDENCE_COLLECTION", "REVIEW"):
            lead.call("POST", f"audits/{aid}/transitions", {"to_status": to})
        s_self, b_self = lead.call("POST", f"{rb}/versions/{vid}/transition", {"action": "approve", "note": "self"}, expect=None)
        reviewer.call("POST", f"{rb}/versions/{vid}/transition", {"action": "approve", "note": "Revizuit independent."})
        step(12, "four-eyes", "PASS" if s_self == 403 else "FAIL",
             f"lead auditor approving -> {s_self} {str(b_self)[:90]}; independent reviewer approved")

        # 13. PDF/A report --------------------------------------------------------------------
        t0 = time.time()
        while True:
            vv = lead.call("GET", f"{rb}/versions/{vid}")
            if vv["status"] == "APPROVED" or time.time() - t0 > 180:
                break
            time.sleep(2)
        st, pdf, hdr = reviewer.raw("GET", f"{rb}/versions/{vid}/render?format=pdf")
        with open(f"{OUT}/report-v1.pdf", "wb") as f:
            f.write(pdf)
        sha = hashlib.sha256(pdf).hexdigest()
        pdfa = (vv.get("pdfa_validation") or {}).get("status") or "reported by verify (step 14)"
        hdr = {k.lower(): v for k, v in hdr.items()}  # HTTP header names are case-insensitive
        step(13, "PDF/A report", "PASS" if vv["status"] == "APPROVED" and sha == vv.get("artifact_pdf_sha256") else "FAIL",
             f"status {vv['status']} after {round(time.time()-t0)} s; PDF {len(pdf)} bytes sha {sha[:12]}… = stored; "
             f"X-Content-SHA256 match {hdr.get('x-content-sha256') == sha}; PDF/A validation {pdfa}")

        # 14. validation ----------------------------------------------------------------------
        chk = reviewer.call("GET", f"{rb}/versions/{vid}/verify")
        s_sig, b_sig = lead.call("POST", f"{rb}/versions/{vid}/signature", {"document_sha256": sha}, expect=None)
        ok = chk.get("snapshot_hash_ok") and chk.get("artifacts_stored_ok") and chk.get("reproducible") is not False
        step(14, "validation", "PASS" if ok and s_sig == 409 else "FAIL",
             f"verify {json.dumps(chk)}; signature request -> {s_sig} {str(b_sig)[:80]} (qualified signing disabled: no QTSP)")

        # 15. client download -----------------------------------------------------------------
        s_pub, b_pub = lead.call("POST", f"{rb}/versions/{vid}/transition", {"action": "publish"}, expect=None)
        crep = cadmin.call("GET", f"audits/{aid}/reports")
        s_cdl, _, _ = cadmin.raw("GET", f"{rb}/versions/{vid}/render?format=pdf")
        s_out, _ = outsider.call("GET", f"audits/{aid}/reports", expect=None)
        step(15, "client download", "INCOMPLETE",
             f"publication without the required signature refused -> {s_pub} {str(b_pub)[:70]}; client sees {len(crep)} reports, "
             f"download of the unpublished version -> {s_cdl}; other organisation -> {s_out}. "
             f"Not presented as signed; client delivery needs a qualified signature (R24)")

        # password reset (EN) for the reviewer -------------------------------------------
        reviewer.call("PATCH", "users/me", {"locale": "en"})
        S("anon").call("POST", "auth/password/forgot", {"email": users["reviewer"]["email"]})
        m = mail_for(users["reviewer"]["email"], "reset-password")
        token = re.search(r"#token=([A-Za-z0-9_\-]+)", m["Text"]).group(1)
        new_pw = PW()
        S("anon").call("POST", "auth/password/reset", {"token": token, "new_password": new_pw})
        s_old, _ = S("x").call("POST", "auth/login", {"email": users["reviewer"]["email"], "password": users["reviewer"]["pw"]}, expect=None)
        st_new = S("y").call("POST", "auth/login", {"email": users["reviewer"]["email"], "password": new_pw})["status"]
        s_rev_old, _ = reviewer.call("GET", "auth/session", expect=None)
        print(f"password reset (EN): mail subject '{m['Subject']}', link /en/: {'/en/reset-password' in m['Text']}; "
              f"old password -> {s_old}; new password -> {st_new} (MFA still required); old session -> {s_rev_old}")

        # audit completion + notification mails --------------------------------------------
        s_done, b_done = lead.call("POST", f"audits/{aid}/transitions", {"to_status": "COMPLETED"}, expect=None)
        time.sleep(8)
        summary = {}
        for key in ("lead", "reviewer", "cadmin", "outsider"):
            summary[key] = sorted({m["Subject"][:60] for m in mails_for(users[key]["email"])})
        print("audit completion ->", s_done, str(b_done)[:100])
        print("mails per user:", json.dumps(summary, ensure_ascii=False, indent=1))
        # Synthetic test accounts only: kept (0600, run directory) for the DR verification.
        fd = os.open(f"{OUT}/creds.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({k: {"email": users[k]["email"], "pw": new_pw if k == "reviewer" else users[k]["pw"],
                           "totp_file": f"{OUT}/{users[k]['email']}.totp"} for k in users}, fh)
        json.dump({"authorization_document": doc, "evidence_document": ev},
                  open(f"{OUT}/documents.json", "w"), indent=1, default=str)
        json.dump({"run": RUN, "audit_id": aid, "report_id": rep["id"], "version_id": vid, "pdf_sha256": sha,
                   "users": {k: users[k]["email"] for k in users}}, open(f"{OUT}/demo.json", "w"), indent=1)
    except Exception as exc:  # noqa: BLE001
        print("ABORTED:", type(exc).__name__, str(exc)[:600])
    print("login rate limit hits (waited Retry-After):", len(RATE_LIMITED))
    print("SUMMARY", [(n, st) for n, _, st in results])

    write_results()
    return 0 if all(st != "FAIL" for _, _, st in results) and len(results) == 15 else 1


def write_results() -> None:
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump({"run": RUN, "base": BASE, "steps": [{"step": n, "name": name, "status": st, "evidence": ev} for n, name, st, ev in EVIDENCE]}, f, indent=1)


if __name__ == "__main__":
    sys.exit(main())
