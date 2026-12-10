"""Distribution package -> CPE map: provenance and the meaning of "no mapping" (Sprint 05.2).

* every entry carries its sources, verification date, version rules and known limits;
* the map file only contains entries that the verification procedure
  (``scripts/verify_distro_cpe_map.py``) reported verified;
* a package with no mapping is *not correlated*: it never becomes NOT_AFFECTED, and a
  look-alike name is never matched (no fuzzy matching).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.vuln import DISTRO_CPE_MAP_VERSION, MatchClass, SoftwareSource
from app.models.vulnerability import AssetSoftware, VulnerabilityMatch
from app.services.vuln import distro_map, workflow
from app.services.vuln.matching import RangeView, SoftwareView, classify
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_vuln_inventory import _package, batches, consent, run, setup, software  # noqa: F401
from tests.test_vuln_workflow import ingest as ingest_feeds

MAP = json.loads(
    (Path(__file__).resolve().parents[1] / "app/services/vuln/distro_cpe_map.json").read_text(
        encoding="utf-8"
    )
)
ENTRIES: list[dict[str, Any]] = MAP["entries"]
APACHE_RANGE = RangeView(
    criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
    vendor="apache",
    product="http_server",
    version="*",
    update="*",
    vulnerable=True,
    has_conditions=False,
    start_incl="2.4.0",
    end_excl="2.4.55",
)


def test_map_version_and_size() -> None:
    assert MAP["version"] == DISTRO_CPE_MAP_VERSION == distro_map.map_version()
    assert MAP["version"] == "distro-cpe-map/2"
    assert MAP["verification"]["procedure"] == "scripts/verify_distro_cpe_map.py"
    assert len(ENTRIES) == MAP["verification"]["entries_verified"]


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e["names"][0])
def test_every_entry_has_provenance(entry: dict[str, Any]) -> None:
    prov = entry["provenance"]
    assert prov["status"] == "verified"
    assert prov["verified_at"] == MAP["verification"]["verified_at"]
    assert prov["added_in"] in ("distro-cpe-map/1", "distro-cpe-map/2")
    # (1) the vendor:product exists in the NVD CPE dictionary;
    for vendor, product in entry["cpe"]:
        nvd = prov["nvd_cpe_dictionary"][f"{vendor}:{product}"]
        assert nvd["total_results"] > 0 and nvd["sample"].startswith(
            f"cpe:2.3:a:{vendor}:{product}:"
        )
    # (2) every name was found in at least one distribution's package metadata;
    assert set(prov["distribution_packages"]) == set(entry["names"])
    for found in prov["distribution_packages"].values():
        assert set(found) <= {"debian", "fedora", "alpine"} and found
    # (3) for every identity, at least one CVE of the Debian source package names it in NVD.
    assert set(prov["cve_cross_check"]) == {f"{v}:{p}" for v, p in entry["cpe"]}
    for check in prov["cve_cross_check"].values():
        assert check["matched"] and set(check["matched"]) <= set(check["tried"])
    assert entry["version_rules"] and entry["limits"]


def test_stale_identity_removed_and_new_one_kept() -> None:
    # nginx:nginx is deprecated in the NVD dictionary and named by no CVE configuration;
    # f5:nginx_open_source is what NVD uses for nginx CVEs from 2024.
    assert distro_map.identities("nginx") == [("f5", "nginx"), ("f5", "nginx_open_source")]
    assert distro_map.identities("libssl1.1") == []  # in no current distribution metadata


def test_cpe_identities_are_unique_names_and_not_fuzzy() -> None:
    names = [n for e in ENTRIES for n in e["names"]]
    assert len(names) == len(set(names))
    assert distro_map.identities("apache2") == [("apache", "http_server")]
    assert distro_map.identities("apache2-custom-build") == []
    assert distro_map.identities("libsqlite3-0") == [("sqlite", "sqlite")]


def test_unmapped_package_is_not_correlated_and_never_not_affected() -> None:
    # A distribution package without a mapping and with a look-alike name.
    unmapped = SoftwareView(
        vendor="debian",
        product="apache2-custom-build",
        version="2.4.99-1",  # would be "outside the range" if it were (wrongly) compared
        cpe_vendor=None,
        cpe_product=None,
        cpe_verified=False,
        source=SoftwareSource.AGENT_COLLECTED,
        package_manager="dpkg",
    )
    assert classify(unmapped, [APACHE_RANGE]) is None  # no decision at all
    # The same version through the map *is* compared (NOT_AFFECTED with medium confidence).
    mapped = SoftwareView(
        vendor="debian",
        product="apache2",
        version="2.4.99-1",
        cpe_vendor="apache",
        cpe_product="http_server",
        cpe_verified=False,
        source=SoftwareSource.AGENT_COLLECTED,
        package_manager="dpkg",
    )
    decision = classify(mapped, [APACHE_RANGE])
    assert decision is not None and decision.match_class == MatchClass.NOT_AFFECTED


def test_unmapped_collected_package_gets_no_match_row(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    ingest_feeds(db)  # CVE-2021-41773: apache http_server 2.4.49
    run(
        eng,
        ready,
        agent,
        batches(
            [
                _package("apache2", "2.4.49-1", source_package="apache2"),
                _package("apache2-custom-build", "2.4.49-1", source_package="custom"),
            ]
        ),
    )
    r = eng.lead.post(f"/audits/{ready.audit_id}/vulnerabilities/correlate")
    assert r.status_code == 200, r.text
    items = software(eng.lead, eng.client.id, ready.asset["id"])
    custom = items["apache2-custom-build@2.4.49-1"]
    assert custom["cpe"] is None and custom["evidence"]["mapping"]["status"] == "unmapped"
    matched_software = {
        str(m.software_id) for m in db.scalars(select(VulnerabilityMatch)) if m.software_id
    }
    assert custom["id"] not in matched_software  # neither a match nor NOT_AFFECTED
    row = db.get(AssetSoftware, custom["id"])
    assert row is not None and workflow._identities(row) == []  # never matched by name
    apache = items["apache2@2.4.49-1"]
    assert apache["id"] in matched_software
