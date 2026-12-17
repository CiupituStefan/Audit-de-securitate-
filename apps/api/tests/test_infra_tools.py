"""Sprint 06.6: unit tests for the infrastructure tools that make security decisions.

* ``infra/archive-replica/replicate.py``: the replication ledger hash chain
  (tampering, a forged or duplicate object, quarantine). The full replicator runs
  against two real S3 Object Lock stores in ``infra/archive-replica/replica_test.sh``.
* ``infra/pilot/dr-site/multihost_check.py``: the Vault quorum evaluation per host
  and site.
* ``infra/release/manifest_refs.py``: the deploy gate reads image references from a
  release manifest, and anything but a digest pin must stay visible as a tag.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load(rel: str, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


replicate = _load("infra/archive-replica/replicate.py", "ca_replicate")
multihost = _load("infra/pilot/dr-site/multihost_check.py", "ca_multihost_check")


class _Body:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def read(self, *_: Any) -> bytes:
        raw, self.raw = self.raw, b""
        return raw


class FakeS3:
    """Versioned object store (enough for the ledger: put, get, list)."""

    def __init__(self) -> None:
        self.objects: list[dict[str, Any]] = []

    def put_object(self, **kw: Any) -> dict[str, str]:
        key, body = kw["Key"], kw["Body"]
        vid = f"v{len(self.objects) + 1}"
        self.objects.append({"Key": key, "VersionId": vid, "Body": body, "Size": len(body)})
        return {"VersionId": vid}

    def get_object(self, **kw: Any) -> dict[str, Any]:
        o = next(
            o for o in self.objects if o["Key"] == kw["Key"] and o["VersionId"] == kw["VersionId"]
        )
        return {"Body": _Body(o["Body"])}

    def versions(self) -> list[dict[str, Any]]:
        return [
            {"Key": o["Key"], "VersionId": o["VersionId"], "Size": o["Size"]} for o in self.objects
        ]


BUCKET = "cyberaudit-archive-backups"
NOW = dt.datetime(2026, 12, 17, tzinfo=dt.UTC)


def _entry(i: int) -> dict[str, Any]:
    return {
        "key": f"backups/set-{i}/db.enc",
        "src_version": f"s{i}",
        "dst_version": f"d{i}",
        "sha256": hashlib.sha256(str(i).encode()).hexdigest(),
        "size": i,
    }


def _ledger(s3: FakeS3, batches: int = 3) -> None:
    led = replicate.Ledger(BUCKET)
    for b in range(batches):
        led.append(s3, [_entry(b * 10 + j) for j in range(3)], NOW)


def test_ledger_chain_loads_intact() -> None:
    s3 = FakeS3()
    _ledger(s3)
    led = replicate.Ledger.load(s3, BUCKET, s3.versions())
    assert led.problems == [] and led.seq == 3 and len(led.entries) == 9
    assert ("backups/set-0/db.enc", "d0") in led.all_dst


def test_modified_ledger_object_breaks_the_chain() -> None:
    s3 = FakeS3()
    _ledger(s3)
    first = json.loads(s3.objects[0]["Body"])
    first["entries"][0]["sha256"] = "0" * 64  # someone rewrites a recorded hash
    s3.objects[0]["Body"] = json.dumps(first, sort_keys=True, separators=(",", ":")).encode()
    led = replicate.Ledger.load(s3, BUCKET, s3.versions())
    assert any(p.startswith("ledger_broken") for p in led.problems)
    assert led.seq == 1  # nothing after the broken link is trusted


def test_forged_and_unreadable_ledger_objects_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    s3 = FakeS3()
    _ledger(s3, batches=2)
    forged = {"version": 1, "bucket": BUCKET, "seq": 2, "prev_sha256": "f" * 64, "entries": []}
    s3.put_object(
        Bucket=BUCKET, Key="_replica-ledger/000000000002x.json", Body=json.dumps(forged).encode()
    )
    s3.put_object(Bucket=BUCKET, Key="_replica-ledger/000000000003.json", Body=b"not json")
    led = replicate.Ledger.load(s3, BUCKET, s3.versions())
    assert any("two ledger objects with seq 2" in p for p in led.problems)
    assert any("unreadable" in p for p in led.problems)
    # An operator quarantines the injected objects after investigation: chain intact,
    # the quarantine is still reported.
    monkeypatch.setenv(
        "REPLICA_LEDGER_QUARANTINE",
        "_replica-ledger/000000000002x.json,_replica-ledger/000000000003.json",
    )
    led = replicate.Ledger.load(s3, BUCKET, s3.versions())
    assert led.problems == [] and led.seq == 2 and len(led.quarantined) == 2


def test_ledger_of_another_bucket_is_refused() -> None:
    s3 = FakeS3()
    led = replicate.Ledger("cyberaudit-archive-logs")
    led.append(s3, [_entry(1)], NOW)
    loaded = replicate.Ledger.load(s3, BUCKET, s3.versions())
    assert any(p.startswith("ledger_broken") for p in loaded.problems)


def test_skipped_prefixes() -> None:
    assert replicate._skip("_watch/probe") and replicate._skip("_wormtest/x")
    assert replicate._skip("_replica-ledger/000000000001.json")
    assert not replicate._skip("backups/set/db.enc")


def _cluster(*ids: str, tolerance: int = 1, healthy: bool = True) -> dict[str, Any]:
    return {
        "peers": [{"id": i, "voter": True} for i in ids],
        "healthy": healthy,
        "failure_tolerance": tolerance,
        "leader": ids[0],
    }


def test_three_voters_on_one_host_are_not_multi_host() -> None:
    nodes = {i: {"host": "pilot", "site": "site-a"} for i in ("v1", "v2", "v3")}
    r = multihost.evaluate(_cluster("v1", "v2", "v3"), nodes)
    assert r["multi_host_ready"] is False
    assert r["survives_loss_of_host"] == {"pilot": False}


def test_three_hosts_on_three_sites_are_ready() -> None:
    nodes = {f"v{i}": {"host": f"h{i}", "site": f"s{i}"} for i in (1, 2, 3)}
    r = multihost.evaluate(_cluster("v1", "v2", "v3"), nodes)
    assert r["multi_host_ready"] is True and r["quorum"] == 2


def test_majority_on_one_host_or_site_loses_quorum() -> None:
    nodes = {
        "v1": {"host": "h1", "site": "s1"},
        "v2": {"host": "h1", "site": "s1"},
        "v3": {"host": "h2", "site": "s2"},
    }
    r = multihost.evaluate(_cluster("v1", "v2", "v3"), nodes)
    assert r["multi_host_ready"] is False and r["survives_loss_of_host"]["h1"] is False
    # Three hosts but two of them in one site: a site loss still loses the quorum.
    nodes["v2"] = {"host": "h3", "site": "s1"}
    r = multihost.evaluate(_cluster("v1", "v2", "v3"), nodes)
    assert all(r["survives_loss_of_host"].values()) and r["survives_loss_of_site"]["s1"] is False
    assert r["multi_host_ready"] is False


def test_five_voters_two_two_one_survive_any_site() -> None:
    sites = {"v1": "s1", "v2": "s1", "v3": "s2", "v4": "s2", "v5": "s3"}
    nodes = {v: {"host": f"h-{v}", "site": s} for v, s in sites.items()}
    r = multihost.evaluate(_cluster(*sites, tolerance=2), nodes)
    assert r["multi_host_ready"] is True and r["quorum"] == 3


def test_unknown_host_unhealthy_or_no_tolerance_is_not_ready() -> None:
    nodes = {"v1": {"host": "h1", "site": "s1"}, "v2": {"host": "h2", "site": "s2"}}
    r = multihost.evaluate(_cluster("v1", "v2", "v3"), nodes)
    assert any("no host recorded" in p for p in r["problems"])
    nodes["v3"] = {"host": "h3", "site": "s3"}
    assert not multihost.evaluate(_cluster("v1", "v2", "v3", healthy=False), nodes)[
        "multi_host_ready"
    ]
    assert not multihost.evaluate(_cluster("v1", "v2", "v3", tolerance=0), nodes)[
        "multi_host_ready"
    ]
    assert not multihost.evaluate(_cluster("v1", "v2"), nodes)["multi_host_ready"]


def _refs(tmp_path: Path, manifest: Any) -> subprocess.CompletedProcess[str]:
    p = tmp_path / "m.json"
    p.write_text(manifest if isinstance(manifest, str) else json.dumps(manifest))
    return subprocess.run(  # noqa: S603 (fixed interpreter and script path)
        [sys.executable, str(ROOT / "infra/release/manifest_refs.py"), str(p)],
        capture_output=True,
        text=True,
    )


def test_manifest_refs_digest_tag_and_invalid(tmp_path: Path) -> None:
    digest = "sha256:" + "a" * 64
    out = _refs(
        tmp_path,
        {
            "registry": "reg:5443/cyberaudit",
            "images": {
                "pilot-api": {"digest": digest, "image_id": "sha256:" + "b" * 64},
                "pilot-web": {"tag": "latest"},
            },
        },
    )
    assert out.returncode == 0
    lines = dict((ln.split()[0], ln.split()[1:]) for ln in out.stdout.splitlines())
    assert lines["pilot-api"][0] == f"reg:5443/cyberaudit/pilot-api@{digest}"
    assert lines["pilot-web"][0] == "reg:5443/cyberaudit/pilot-web:latest"  # refused by the gate
    assert _refs(tmp_path, {"registry": "r", "images": {}}).returncode == 1
    assert _refs(tmp_path, "{not json").returncode != 0
