"""Verifies the distribution package -> CPE map against public sources (Sprint 05.2).

Run from apps/api (network access needed; about 15 minutes because of the NVD rate limit
for clients without an API key):

    python scripts/verify_distro_cpe_map.py <cache-dir> > verification.json

For every entry of ``app/services/vuln/distro_cpe_map.json`` and every *candidate* below:

1. **NVD CPE dictionary** (services.nvd.nist.gov/rest/json/cpes/2.0): the vendor:product
   must exist with at least one non-deprecated CPE name.
2. **Distribution metadata**: each package name is looked up in Debian's archive
   (api.ftp-master.debian.org madison: suites, versions, *source package*), in Fedora's
   (mdapi.fedoraproject.org, rawhide: version, source package) and in Alpine 3.22's
   APKINDEX (main + community: version, origin). A name found in none of them is reported
   as unverified.
3. **Cross-check CVE -> CPE**: CVEs that the Debian security tracker
   (security-tracker.debian.org/tracker/data/json) lists for the Debian source package are
   looked up in NVD (cves/2.0); the CVE's NVD configurations must name the same
   vendor:product. Up to 10 CVEs from 2009-2024, spread over the package's history, are
   tried (NVD has not analysed many later CVEs); the check stops after 2 matches.

An entry or candidate is ``verified`` only if (1) holds, at least one name is found in (2)
and at least one CVE matches in (3). The script only reports: it never edits the map.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAP = Path(__file__).resolve().parents[1] / "app" / "services" / "vuln" / "distro_cpe_map.json"
NVD = "https://services.nvd.nist.gov/rest/json"
NVD_PAUSE = 6.5  # public rate limit without an API key: 5 requests in a rolling 30 s
UA = {"User-Agent": "cyberaudit-distro-map-verification/1"}

# Candidates for extension: names and the CPE that NVD uses for the upstream project. Each
# one enters the map only if this script reports it verified.
CANDIDATES: list[dict[str, Any]] = [
    {
        "names": ["sqlite3", "libsqlite3-0", "sqlite", "sqlite-libs"],
        "cpe": [["sqlite", "sqlite"]],
        "debian_source": "sqlite3",
    },
    {
        "names": ["libxml2", "libxml2-16"],
        "cpe": [["xmlsoft", "libxml2"]],
        "debian_source": "libxml2",
    },
    {
        "names": ["expat", "libexpat1"],
        "cpe": [["libexpat_project", "libexpat"]],
        "debian_source": "expat",
    },
    {"names": ["tar"], "cpe": [["gnu", "tar"]], "debian_source": "tar"},
    {"names": ["gnupg", "gnupg2", "gpg"], "cpe": [["gnupg", "gnupg"]], "debian_source": "gnupg2"},
    {
        "names": ["libgcrypt20", "libgcrypt"],
        "cpe": [["gnupg", "libgcrypt"]],
        "debian_source": "libgcrypt20",
    },
    {
        "names": ["gnutls", "libgnutls30", "libgnutls30t64"],
        "cpe": [["gnu", "gnutls"]],
        "debian_source": "gnutls28",
    },
    {"names": ["krb5-libs", "libkrb5-3"], "cpe": [["mit", "kerberos_5"]], "debian_source": "krb5"},
    {
        "names": ["polkit", "polkitd", "libpolkit-gobject-1-0"],
        "cpe": [["polkit_project", "polkit"]],
        "debian_source": "policykit-1",
    },
    {
        "names": ["openldap", "libldap2", "libldap-2.5-0"],
        "cpe": [["openldap", "openldap"]],
        "debian_source": "openldap",
    },
    {"names": ["pcre2", "libpcre2-8-0"], "cpe": [["pcre", "pcre2"]], "debian_source": "pcre2"},
    {"names": ["wget"], "cpe": [["gnu", "wget"]], "debian_source": "wget"},
    {"names": ["rsync"], "cpe": [["samba", "rsync"]], "debian_source": "rsync"},
    {"names": ["less"], "cpe": [["gnu", "less"]], "debian_source": "less"},
    {"names": ["perl", "perl-base"], "cpe": [["perl", "perl"]], "debian_source": "perl"},
    {
        "names": ["libtasn1", "libtasn1-6"],
        "cpe": [["gnu", "libtasn1"]],
        "debian_source": "libtasn1-6",
    },
    {
        "names": ["e2fsprogs"],
        "cpe": [["e2fsprogs_project", "e2fsprogs"]],
        "debian_source": "e2fsprogs",
    },
    {"names": ["util-linux"], "cpe": [["kernel", "util-linux"]], "debian_source": "util-linux"},
    {
        "names": ["libpng", "libpng16-16", "libpng16-16t64"],
        "cpe": [["libpng", "libpng"]],
        "debian_source": "libpng1.6",
    },
    {"names": ["dbus", "dbus-daemon"], "cpe": [["freedesktop", "dbus"]], "debian_source": "dbus"},
]

# Debian source packages for the existing entries whose names do not resolve to the source
# that the security tracker uses.
EXISTING_DEBIAN_SOURCE = {
    ("apache", "http_server"): "apache2",
    ("openssl", "openssl"): "openssl",
    ("f5", "nginx"): "nginx",
    ("nginx", "nginx"): "nginx",
    ("openbsd", "openssh"): "openssh",
    ("sudo_project", "sudo"): "sudo",
    ("gnu", "bash"): "bash",
    ("gnu", "glibc"): "glibc",
    ("haxx", "curl"): "curl",
    ("haxx", "libcurl"): "curl",
    ("apache", "log4j"): "apache-log4j2",
    ("samba", "samba"): "samba",
    ("isc", "bind"): "bind9",
    ("postgresql", "postgresql"): "postgresql-17",
    ("mariadb", "mariadb"): "mariadb",
    ("git-scm", "git"): "git",
    ("vim", "vim"): "vim",
    ("zlib", "zlib"): "zlib",
    ("tukaani", "xz"): "xz-utils",
    ("systemd_project", "systemd"): "systemd",
}

# Identities added to an existing entry because NVD configurations show them (Sprint 05.2
# finding: NVD files nginx CVEs from 2024 under f5:nginx_open_source, e.g. CVE-2024-35200
# and CVE-2024-34161). They are kept only if the cross-check confirms them.
EXTRA_IDENTITIES = {"nginx": [["f5", "nginx_open_source"]]}
EXISTING_DEBIAN_SOURCE_EXTRA = {("f5", "nginx_open_source"): "nginx"}

_last_nvd = 0.0
_cache_dir: Path | None = None
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.22/{repo}/x86_64/APKINDEX.tar.gz"


def get(url: str, *, nvd: bool = False, retries: int = 4) -> Any:
    """GET a JSON document. NVD answers are cached on disk (keyed by URL) so that a rerun
    does not pay the rate limit again; the cache directory is part of the evidence."""
    if nvd and _cache_dir is not None:
        key = _cache_dir / "nvd" / (hashlib.sha256(url.encode()).hexdigest() + ".json")
        if key.exists():
            return json.loads(key.read_text(encoding="utf-8"))
        data = _get(url, nvd=True, retries=retries)
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text(json.dumps(data), encoding="utf-8")
        return data
    return _get(url, nvd=nvd, retries=retries)


def _get(url: str, *, nvd: bool = False, retries: int = 4) -> Any:
    global _last_nvd
    for attempt in range(retries):
        if nvd:
            wait = NVD_PAUSE - (time.monotonic() - _last_nvd)
            if wait > 0:
                time.sleep(wait)
            _last_nvd = time.monotonic()
        try:
            req = urllib.request.Request(url, headers=UA)  # noqa: S310 - fixed https hosts
            with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 404):  # mdapi answers 400 for an unknown package name
                return None
            if attempt == retries - 1:
                raise
            time.sleep(15 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError):
            if attempt == retries - 1:
                raise
            time.sleep(15 * (attempt + 1))
    return None


def nvd_cpe(vendor: str, product: str) -> dict[str, Any]:
    q = urllib.parse.quote(f"cpe:2.3:a:{vendor}:{product}")
    data = get(f"{NVD}/cpes/2.0?cpeMatchString={q}&resultsPerPage=50", nvd=True) or {}
    products = data.get("products", [])
    total = data.get("totalResults", 0)
    live = sorted(p["cpe"]["cpeName"] for p in products if not p["cpe"].get("deprecated"))
    pages = 1
    if not live and total > 50:
        # Old names are often deprecated: look at the newest page as well.
        last = (
            get(
                f"{NVD}/cpes/2.0?cpeMatchString={q}&resultsPerPage=50"
                f"&startIndex={max(total - 50, 0)}",
                nvd=True,
            )
            or {}
        )
        products += last.get("products", [])
        live = sorted(p["cpe"]["cpeName"] for p in products if not p["cpe"].get("deprecated"))
        pages = 2
    return {
        "query": f"cpe:2.3:a:{vendor}:{product}",
        "total_results": total,
        "pages_checked": pages,
        "sample_non_deprecated": live[:3],
        "deprecated_in_pages_checked": sum(1 for p in products if p["cpe"].get("deprecated")),
        "nvd_timestamp": data.get("timestamp"),
    }


def debian_name(name: str) -> dict[str, Any] | None:
    data = get(
        f"https://api.ftp-master.debian.org/madison?package={urllib.parse.quote(name)}&f=json"
    )
    if not data or not data[0]:
        return None
    suites: dict[str, Any] = {}
    sources = set()
    for suite, versions in data[0].get(name, {}).items():
        if suite not in ("stable", "oldstable", "testing", "unstable"):
            continue
        for version, info in versions.items():
            suites[suite] = {"version": version, "source": info["source"]}
            sources.add(info["source"])
    return {"suites": suites, "sources": sorted(sources)} if suites else None


def fedora_name(name: str) -> dict[str, Any] | None:
    data = get(f"https://mdapi.fedoraproject.org/rawhide/pkg/{urllib.parse.quote(name)}")
    if not data:
        return None
    return {
        "version": f"{data.get('epoch', '0')}:{data.get('version')}-{data.get('release')}",
        "source": data.get("basename"),
    }


def alpine_index(cache: Path) -> dict[str, dict[str, str]]:
    """Alpine 3.22 main + community APKINDEX: package -> version and origin (source)."""
    index: dict[str, dict[str, str]] = {}
    for repo in ("main", "community"):
        path = cache / f"alpine-{repo}-APKINDEX.tar.gz"
        if not path.exists():
            req = urllib.request.Request(ALPINE.format(repo=repo), headers=UA)  # noqa: S310
            with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
                path.write_bytes(resp.read())
        with tarfile.open(fileobj=io.BytesIO(path.read_bytes()), mode="r:gz") as tar:
            member = tar.extractfile("APKINDEX")
            assert member is not None
            text = member.read().decode("utf-8")
        for block in text.split("\n\n"):
            fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            if "P" in fields:
                index[fields["P"]] = {
                    "version": fields.get("V", ""),
                    "source": fields.get("o", ""),
                    "repo": repo,
                }
    return index


def tracker(cache: Path) -> dict[str, Any]:
    path = cache / "debian-security-tracker.json"
    if not path.exists():
        req = urllib.request.Request(
            "https://security-tracker.debian.org/tracker/data/json", headers=UA
        )
        with urllib.request.urlopen(req, timeout=600) as resp:  # noqa: S310
            path.write_bytes(resp.read())
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def cross_check(source: str, vendor: str, product: str, trk: dict[str, Any]) -> dict[str, Any]:
    cves = [c for c in trk.get(source, {}) if re.fullmatch(r"CVE-(2009|201\d|202[0-4])-\d+", c)]
    cves.sort(key=lambda c: (int(c.split("-")[1]), int(c.split("-")[2])), reverse=True)
    # Up to 10 CVEs spread evenly over the source package's history (newest first): NVD
    # has not analysed many recent CVEs, and some products changed CPE over time.
    if len(cves) > 10:
        step = len(cves) / 10
        cves = [cves[int(i * step)] for i in range(10)]
    needle = f"cpe:2.3:a:{vendor}:{product}:"
    tried = []
    for cve in cves:
        data = get(f"{NVD}/cves/2.0?cveId={cve}", nvd=True) or {}
        vulns = data.get("vulnerabilities", [])
        criteria: list[str] = []
        for v in vulns:
            for conf in v["cve"].get("configurations", []):
                for node in conf.get("nodes", []):
                    criteria += [m["criteria"] for m in node.get("cpeMatch", [])]
        tried.append(
            {
                "cve": cve,
                "nvd_has_configurations": bool(criteria),
                "matches": any(c.startswith(needle) for c in criteria),
                "nvd_vendor_products": sorted({":".join(c.split(":")[3:5]) for c in criteria})[:6],
            }
        )
        if sum(t["matches"] for t in tried) >= 2:
            break
    return {
        "debian_source": source,
        "tracker_cves_sampled": len(cves),
        "tried": tried,
        "matched": sum(t["matches"] for t in tried),
    }


def verify(
    entry: dict[str, Any], source: str | None, trk: dict[str, Any], apk: dict[str, Any]
) -> dict[str, Any]:
    names = {
        n: {"debian": debian_name(n), "fedora": fedora_name(n), "alpine": apk.get(n)}
        for n in entry["names"]
    }
    cpes = []
    for vendor, product in entry["cpe"]:
        src = (
            source
            or EXISTING_DEBIAN_SOURCE.get((vendor, product))
            or EXISTING_DEBIAN_SOURCE_EXTRA.get((vendor, product))
        )
        item = {"cpe": [vendor, product], "nvd_dictionary": nvd_cpe(vendor, product)}
        item["cross_check"] = (
            cross_check(src, vendor, product, trk) if src else {"debian_source": None, "matched": 0}
        )
        item["verified"] = bool(
            item["nvd_dictionary"]["sample_non_deprecated"] and item["cross_check"]["matched"]
        )
        cpes.append(item)
    found = [n for n, r in names.items() if r["debian"] or r["fedora"] or r["alpine"]]
    return {
        "names": names,
        "names_found": found,
        "names_unverified": [n for n in entry["names"] if n not in found],
        "cpes": cpes,
        "verified": bool(found) and all(c["verified"] for c in cpes),
        "any_cpe_verified": bool(found) and any(c["verified"] for c in cpes),
    }


def main() -> None:
    global _cache_dir
    cache = Path(sys.argv[1])
    cache.mkdir(parents=True, exist_ok=True)
    _cache_dir = cache
    trk = tracker(cache)
    apk = alpine_index(cache)
    current = json.loads(MAP.read_text(encoding="utf-8"))
    out: dict[str, Any] = {
        "verified_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "map_version": current["version"],
        "sources": {
            "nvd_cpe": f"{NVD}/cpes/2.0",
            "nvd_cve": f"{NVD}/cves/2.0",
            "debian_archive": "https://api.ftp-master.debian.org/madison",
            "fedora": "https://mdapi.fedoraproject.org/rawhide/pkg/",
            "alpine": ALPINE.format(repo="{main,community}"),
            "debian_security_tracker": "https://security-tracker.debian.org/tracker/data/json",
        },
        "existing": [],
        "candidates": [],
    }
    for entry in current["entries"]:
        entry = {**entry, "cpe": entry["cpe"] + EXTRA_IDENTITIES.get(entry["names"][0], [])}
        out["existing"].append({"entry": entry["names"][0], **verify(entry, None, trk, apk)})
        print(f"existing {entry['names'][0]}: {out['existing'][-1]['verified']}", file=sys.stderr)
    for cand in CANDIDATES:
        out["candidates"].append(
            {
                "entry": cand["names"][0],
                "proposed": cand,
                **verify(cand, cand["debian_source"], trk, apk),
            }
        )
        print(f"candidate {cand['names'][0]}: {out['candidates'][-1]['verified']}", file=sys.stderr)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
