"""CI only (test.sh): what the accounts of the demonstration see after showcase.sh."""

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import struct
import time
import urllib.request

BASE = os.environ.get("DEMO_BASE", "http://localhost:3000")
ORIGIN = os.environ.get("DEMO_ORIGIN", "http://localhost:3000")
COMPLETE, OPEN = "Audit de securitate NIS2 și ISO 27001", "Evaluarea portalului pentru clienți"


def account(email: str):  # type: ignore[no-untyped-def]
    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def call(path: str, body: dict | None = None, raw: bool = False):  # type: ignore[no-untyped-def,type-arg]
        csrf = next((c.value for c in jar if c.name == "ca_csrf"), None) or ""
        data = None if body is None else json.dumps(body).encode()
        headers = {"content-type": "application/json", "origin": ORIGIN, "x-csrf-token": csrf}
        request = urllib.request.Request(f"{BASE}/api/v1/{path}", data=data, headers=headers)
        with client.open(request, timeout=60) as answer:
            content = answer.read()
        for cookie in jar:  # the browser reaches the demonstration over https
            cookie.secure = False
        return content if raw else json.loads(content)

    call("auth/login", {"email": email, "password": os.environ["DEMO_PASSWORD"]})
    secret = call("auth/mfa/enroll/start", {})["secret"]
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    code = (struct.unpack(">I", digest[at : at + 4])[0] & 0x7FFFFFFF) % 1_000_000
    call("auth/mfa/enroll/confirm", {"code": f"{code:06d}"})
    return call


for who in ("lead.auditor@provider.example.com", "client.admin@acme.example.com"):
    call = account(who)
    audits = call("audits")["items"]
    assert {a["title"]: a["status"] for a in audits} == {
        COMPLETE: "REVIEW",
        OPEN: "IN_PROGRESS",
    }, audits
    ids = {a["title"]: a["id"] for a in audits}
    assert len(call(f"audits/{ids[COMPLETE]}/risk-register")["risks"]) == 4
    assert len(call(f"audits/{ids[OPEN]}/requests")["items"]) == 2
    reports = call(f"audits/{ids[COMPLETE]}/reports")
    if who.startswith("client"):
        assert reports == [], reports  # approved, but not signed: not for the client yet
    else:
        assert {r["kind"] for r in reports} == {"executive", "technical"}, reports
    for report in reports:
        base = f"audits/{ids[COMPLETE]}/reports/{report['id']}/versions"
        (version,) = call(base)
        assert version["status"] == "APPROVED", version
        content = call(f"{base}/{version['id']}/render?format=pdf", raw=True)
        assert content.startswith(b"%PDF"), content[:80]
    print(f"{who}: sees both audits, the risks and {len(reports)} approved reports")
