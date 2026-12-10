"""Builds app/services/vuln/distro_cpe_map.json (``distro-cpe-map/2``) from the report of
``scripts/verify_distro_cpe_map.py`` (Sprint 05.2). Run from apps/api:

    python scripts/build_distro_cpe_map.py verification.json > app/services/vuln/distro_cpe_map.json

Only what the verification reported is kept:

* an identity (vendor:product) stays only if it is in the NVD CPE dictionary *and* at least
  one CVE of the Debian source package names it in NVD;
* a package name stays only if it was found in Debian, Fedora or Alpine package metadata;
* an entry with no verified identity or no verified name is left out (and listed in
  ``verification.excluded`` with the reason) — its packages are then simply not correlated.

Version rules and limits below are written by hand from the distributions' versioning
schemes and the matching rule ``cpe-version-rule/2``; they do not change matching.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

MAP = Path(__file__).resolve().parents[1] / "app" / "services" / "vuln" / "distro_cpe_map.json"

GENERIC_RULE = (
    "cpe-version-rule/2: upstream part of the distribution version (epoch, Debian/RPM "
    "revision and +/~ suffixes removed) is compared with NVD ranges; inside a range -> "
    "VERSION_AMBIGUOUS (the distribution may have backported the fix), outside every range "
    "-> NOT_AFFECTED with medium confidence, not comparable -> VERSION_AMBIGUOUS."
)
GENERIC_LIMIT = (
    "Distribution backports are not known to the platform: an upstream version inside a "
    "vulnerable range needs the distribution security tracker (DSA/RHSA/ALSA) to decide."
)
SPECIFIC: dict[str, dict[str, list[str]]] = {
    "openssl": {
        "rules": [
            "OpenSSL 1.x letter releases (1.1.1w) are not numeric: VERSION_AMBIGUOUS. "
            "3.x versions (3.5.4) are numeric and compared."
        ],
        "limits": [],
    },
    "nginx": {
        "rules": [
            "Two identities (checked 2026-12-10): f5:nginx (NVD moved the old "
            "nginx:nginx CVEs there; nginx:nginx is deprecated in the CPE dictionary) "
            "and f5:nginx_open_source (CVEs from 2024, e.g. CVE-2024-31079; added in "
            "distro-cpe-map/2)."
        ],
        "limits": [],
    },
    "openssh": {
        "rules": [
            "Portable releases carry a pN suffix (upstream 9.2p1): such a version "
            "is not comparable, so every in-scope CVE is VERSION_AMBIGUOUS (checked: "
            "upstream_version('1:9.2p1-2+deb12u7') = '9.2p1', numeric() = None)."
        ],
        "limits": [],
    },
    "postgresql": {
        "rules": [],
        "limits": [
            "Debian's 'postgresql' is a metapackage whose version is that of "
            "postgresql-common (e.g. 17+278), not the server's: results for it are "
            "at best the major version and need review; versioned server packages "
            "(postgresql-17) are not mapped."
        ],
    },
    "glibc": {
        "rules": [],
        "limits": [
            "Distributions ship glibc release branches with many backports: most "
            "matches are VERSION_AMBIGUOUS by design."
        ],
    },
    "bind9": {"rules": [], "limits": ["Debian prefixes the epoch 1: (removed by the rule)."]},
    "curl": {
        "rules": ["Two identities: haxx:curl (tool) and haxx:libcurl (library)."],
        "limits": [],
    },
    "apache-log4j2": {
        "rules": [],
        "limits": [
            "Only distribution packages are seen; log4j copies bundled inside "
            "applications (jar files) are not inventoried."
        ],
    },
    "sqlite3": {"rules": [], "limits": ["Bundled SQLite copies inside applications are not seen."]},
    "zlib": {"rules": [], "limits": ["Bundled zlib copies inside applications are not seen."]},
    "xz-utils": {
        "rules": [],
        "limits": ["CVE-2024-3094 concerns upstream release tarballs 5.6.0/5.6.1 only."],
    },
}


def main() -> None:
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    current = json.loads(MAP.read_text(encoding="utf-8"))
    old_by_first = {e["names"][0]: e for e in current["entries"]}
    verified_on = report["verified_at"][:10]
    entries: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []

    def build(item: dict[str, Any], basis: str, added_in: str) -> None:
        cpes = [c for c in item["cpes"] if c["verified"]]
        names = item["names_found"]
        first = item["entry"]
        if not cpes or not names:
            excluded.append(
                {
                    "entry": first,
                    "reason": "no verified CPE" if not cpes else "no package name found",
                    "unverified_cpes": [
                        ":".join(c["cpe"]) for c in item["cpes"] if not c["verified"]
                    ],
                }
            )
            return
        dropped_cpes = [":".join(c["cpe"]) for c in item["cpes"] if not c["verified"]]
        packages = {
            n: sorted(k for k in ("debian", "fedora", "alpine") if item["names"][n][k])
            for n in names
        }
        spec = SPECIFIC.get(first, {"rules": [], "limits": []})
        limits = [GENERIC_LIMIT, *spec["limits"]]
        if item["names_unverified"]:
            limits.append(
                "Names not found in Debian, Fedora or Alpine metadata were removed: "
                + ", ".join(item["names_unverified"])
            )
        if dropped_cpes:
            limits.append(
                "Identities not confirmed by the cross-check were removed: "
                + ", ".join(dropped_cpes)
            )
        entries.append(
            {
                "names": names,
                "cpe": [c["cpe"] for c in cpes],
                "basis": basis,
                "provenance": {
                    "status": "verified",
                    "verified_at": verified_on,
                    "added_in": added_in,
                    "nvd_cpe_dictionary": {
                        ":".join(c["cpe"]): {
                            "total_results": c["nvd_dictionary"]["total_results"],
                            "sample": c["nvd_dictionary"]["sample_non_deprecated"][0],
                        }
                        for c in cpes
                    },
                    "distribution_packages": packages,
                    "cve_cross_check": {
                        ":".join(c["cpe"]): {
                            "debian_source": c["cross_check"]["debian_source"],
                            "matched": [
                                t["cve"] for t in c["cross_check"]["tried"] if t["matches"]
                            ],
                            "tried": [t["cve"] for t in c["cross_check"]["tried"]],
                        }
                        for c in cpes
                    },
                },
                "version_rules": [GENERIC_RULE, *spec["rules"]],
                "limits": limits,
            }
        )

    basis_update = {
        "nginx": "nginx open source (Debian/Fedora/Alpine nginx packages)",
    }
    for item in report["existing"]:
        basis = basis_update.get(item["entry"], old_by_first[item["entry"]]["basis"])
        build(item, basis, "distro-cpe-map/1")
    for item in report["candidates"]:
        build(
            item, f"Sprint 05.2 extension ({item['proposed']['debian_source']})", "distro-cpe-map/2"
        )

    out = {
        "version": "distro-cpe-map/2",
        "description": (
            "Mapping from Linux distribution package names to the CPE vendor:product used by "
            "NVD. Every entry was checked against public sources by "
            "scripts/verify_distro_cpe_map.py (NVD CPE dictionary; Debian, Fedora and Alpine "
            "package metadata; CVE cross-check Debian security tracker -> NVD configuration). "
            "Identities proposed for a collected package remain declarations "
            "(cpe_verified=false) until an auditor verifies them on the asset. A package "
            "absent from this list is not correlated automatically (never NOT_AFFECTED)."
        ),
        "verification": {
            "procedure": "scripts/verify_distro_cpe_map.py",
            "verified_at": verified_on,
            "sources": report["sources"],
            "entries_verified": len(entries),
            "excluded": excluded,
        },
        "entries": entries,
    }
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
