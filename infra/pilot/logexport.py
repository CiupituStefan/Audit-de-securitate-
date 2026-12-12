#!/usr/bin/env python3
"""CYBERAUDIT PRO pilot - export of centralised logs with integrity evidence (R10).

Run on the bastion by an individual administrator (Vault login with TOTP):

  logexport.py export  --user infra-alice --as audit --query '{service="vault"}' \
                       --since 2026-12-12T00:00:00Z --until 2026-12-12T12:00:00Z --out DIR
  logexport.py archive --user infra-alice --tenant tech --since ... --until ... \
                       --match 'text' --out DIR
  logexport.py verify  DIR

Delivery is at-least-once (a collector crash re-sends the events after its last
checkpoint), so an export de-duplicates on event_id, the SHA-256 the collector
computes from (container, Docker timestamp, raw line): a re-delivered event has the
same id. The export writes events.jsonl (sorted by ts, event_id) and MANIFEST.json
(query, window, counts, duplicates removed, SHA-256 of events.jsonl); `verify`
recomputes the hash and checks ordering and uniqueness.

`archive` reads the same events from the WORM archive (S3 Object Lock, COMPLIANCE),
the tamper-proof copy, so the two exports can be compared (`compare A B`).
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import json
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import vaultctl as v  # noqa: E402

GATEWAY = "https://172.31.253.20:3101"
ARCHIVE = "https://archive-storage:8333"
ARCHIVE_PROXY_IP = "172.31.252.10"  # archive-proxy on the archive link network


def _resolve_archive() -> None:
    """The archive certificate names archive-storage (as seen from the containers); the
    bastion has no DNS for it, so that one name is resolved to the proxy address and the
    certificate is verified against it normally."""
    import socket
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kw):
        return real(ARCHIVE_PROXY_IP if host == "archive-storage" else host, *args, **kw)
    socket.getaddrinfo = getaddrinfo
PAGE = 5000


def _ts(s: str) -> int:
    return int(dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1e9)


def _opener():
    ctx = ssl.create_default_context(cafile=str(v.CA_CERT))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))


def _loki(user: str, password: str, params: dict) -> dict:
    req = urllib.request.Request(GATEWAY + "/loki/api/v1/query_range?" + urllib.parse.urlencode(params))
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
    with _opener().open(req, timeout=120) as r:
        return json.loads(r.read())


def _write(out: Path, events: dict[str, dict], meta: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    rows = sorted(events.values(), key=lambda e: (e.get("ts", ""), e["event_id"]))
    data = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in rows).encode()
    (out / "events.jsonl").write_bytes(data)
    meta.update({"events": len(rows), "sha256": hashlib.sha256(data).hexdigest(),
                 "exported_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    (out / "MANIFEST.json").write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")
    print(json.dumps(meta, sort_keys=True))


def cmd_export(a: argparse.Namespace) -> None:
    tok = v.admin_token(a.user)
    password = v.api("GET", "cyberaudit/data/logs/gateway", token=tok)["data"]["data"][f"{a.as_}_password"]
    start, end = _ts(a.since), _ts(a.until)
    events: dict[str, dict] = {}
    received = 0
    cursor = start
    while cursor < end:
        d = _loki(a.as_, password, {"query": a.query, "start": cursor, "end": end,
                                    "limit": PAGE, "direction": "forward"})
        values = [(int(ts), line) for s in d["data"]["result"] for ts, line in s["values"]]
        if not values:
            break
        received += len(values)
        for _ts_ns, line in values:
            e = json.loads(line)
            events.setdefault(e["event_id"], e)
        last = max(t for t, _ in values)
        # Next page starts at the last timestamp (inclusive): events sharing it are
        # received twice and de-duplicated on event_id, none is skipped.
        if len(values) < PAGE:
            break
        cursor = last if last > cursor else cursor + 1
    _write(Path(a.out), events, {"source": "loki", "tenant_user": a.as_, "query": a.query,
                                 "since": a.since, "until": a.until, "received": received,
                                 "duplicates_removed": received - len(events)})


def cmd_archive(a: argparse.Namespace) -> None:
    import boto3
    from botocore.config import Config

    _resolve_archive()
    tok = v.admin_token(a.user)
    keys = v.api("GET", "cyberaudit/data/archive/reader", token=tok)["data"]["data"]
    s3 = boto3.client("s3", endpoint_url=ARCHIVE, region_name="us-east-1", verify=str(v.CA_CERT),
                      aws_access_key_id=keys["access_key"], aws_secret_access_key=keys["secret_key"],
                      config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                                    proxies={}))
    since = dt.datetime.fromisoformat(a.since.replace("Z", "+00:00"))
    until = dt.datetime.fromisoformat(a.until.replace("Z", "+00:00"))
    events: dict[str, dict] = {}
    received = objects = 0
    overwritten: list[str] = []
    day = since.date()
    while day <= until.date():
        prefix = f"{a.tenant}/{day:%Y/%m/%d}/"
        versions: dict[str, list[dict]] = {}
        for page in s3.get_paginator("list_object_versions").paginate(Bucket="cyberaudit-archive-logs", Prefix=prefix):
            for ver in page.get("Versions", []):
                versions.setdefault(ver["Key"], []).append(ver)
        for key, vers in sorted(versions.items()):
            # The first version written is the one under COMPLIANCE retention; any later
            # version is an overwrite, reported (and ignored) as a tampering indicator.
            vers.sort(key=lambda x: x["LastModified"])
            if len(vers) > 1:
                overwritten.append(key)
            body = s3.get_object(Bucket="cyberaudit-archive-logs", Key=key, VersionId=vers[0]["VersionId"])["Body"].read()
            objects += 1
            for line in gzip.decompress(body).splitlines():
                e = json.loads(line)
                ts = dt.datetime.strptime(e["ts"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
                if not since <= ts < until or (a.match and a.match not in line.decode()):
                    continue
                received += 1
                e.pop("tenant", None)
                events.setdefault(e["event_id"], e)
        day += dt.timedelta(days=1)
    _write(Path(a.out), events, {"source": "worm-archive", "tenant": a.tenant, "match": a.match,
                                 "since": a.since, "until": a.until, "objects": objects,
                                 "overwritten_objects": overwritten, "received": received,
                                 "duplicates_removed": received - len(events)})


def cmd_verify(a: argparse.Namespace) -> None:
    out = Path(a.dir)
    meta = json.loads((out / "MANIFEST.json").read_text())
    data = (out / "events.jsonl").read_bytes()
    ok = hashlib.sha256(data).hexdigest() == meta["sha256"]
    rows = [json.loads(x) for x in data.splitlines()]
    ids = [r["event_id"] for r in rows]
    ok &= len(ids) == len(set(ids)) == meta["events"]
    ok &= rows == sorted(rows, key=lambda e: (e.get("ts", ""), e["event_id"]))
    print(json.dumps({"dir": str(out), "events": len(rows), "integrity": "ok" if ok else "FAILED"}))
    sys.exit(0 if ok else 1)


def cmd_compare(a: argparse.Namespace) -> None:
    sets = []
    for d in (a.a, a.b):
        sets.append({json.loads(x)["event_id"] for x in (Path(d) / "events.jsonl").read_bytes().splitlines()})
    print(json.dumps({"only_in_first": len(sets[0] - sets[1]), "only_in_second": len(sets[1] - sets[0]),
                      "common": len(sets[0] & sets[1])}))
    sys.exit(0 if sets[0] == sets[1] else 1)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--user", required=True)
    e.add_argument("--as", dest="as_", choices=["ops", "audit"], required=True)
    e.add_argument("--query", required=True)
    e.add_argument("--since", required=True)
    e.add_argument("--until", required=True)
    e.add_argument("--out", required=True)
    r = sub.add_parser("archive")
    r.add_argument("--user", required=True)
    r.add_argument("--tenant", choices=["tech", "audit"], required=True)
    r.add_argument("--match")
    r.add_argument("--since", required=True)
    r.add_argument("--until", required=True)
    r.add_argument("--out", required=True)
    vf = sub.add_parser("verify")
    vf.add_argument("dir")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    a = p.parse_args()
    {"export": cmd_export, "archive": cmd_archive, "verify": cmd_verify, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    main()
