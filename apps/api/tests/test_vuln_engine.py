"""Sprint 05 §17 C/D — correlation rule and risk engine (pure functions, real NVD data)."""

from __future__ import annotations

import importlib.util
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from app.core.vuln import MatchClass, RemediationPriority, RiskLevel, SoftwareSource
from app.services.vuln.matching import (
    RangeView,
    SoftwareView,
    classify,
    compare,
    numeric,
)
from app.services.vuln.model_v1 import RISK_MODEL_V1
from app.services.vuln.nvd import parse_item, split_cpe
from app.services.vuln.risk import RiskInputs, compute, validate_config
from tests.vuln_helpers import load


def _ranges(fixture: str) -> list[RangeView]:
    parsed = parse_item(load(fixture)["vulnerabilities"][0])
    out = []
    for r in parsed.cpe_ranges:
        parts = split_cpe(r.criteria) or []
        out.append(
            RangeView(
                criteria=r.criteria,
                vendor=r.vendor,
                product=r.product,
                version=r.version,
                update=parts[6],
                vulnerable=r.vulnerable,
                has_conditions=r.has_conditions,
                start_incl=r.version_start_including,
                start_excl=r.version_start_excluding,
                end_incl=r.version_end_including,
                end_excl=r.version_end_excluding,
            )
        )
    return out


HTTPD = _ranges("nvd_cve_2021_41773.json")
LOG4J = _ranges("nvd_cve_2021_44228.json")


def sw(**kw: object) -> SoftwareView:
    base: dict[str, object] = {
        "vendor": "Apache",
        "product": "HTTP Server",
        "version": "2.4.49",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "cpe_verified": True,
        "source": SoftwareSource.AUDITOR_VERIFIED,
    }
    base.update(kw)
    return SoftwareView(**base)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- matching


def test_version_helpers_are_conservative() -> None:
    assert numeric("2.4.49") == (2, 4, 49)
    assert numeric("2.4.49-ubuntu1") is None and numeric("v2.4") is None and numeric("") is None
    assert compare((2, 4), (2, 4, 50)) is None  # incomplete: depends on the missing part
    assert compare((2, 4, 49), (2, 4)) == 1
    assert compare((2, 4, 0), (2, 4)) == 0


def test_verified_cpe_and_version_in_range_is_confirmed_match() -> None:
    d = classify(sw(), HTTPD)
    assert d is not None and d.match_class == MatchClass.CONFIRMED_MATCH and d.confidence == "high"
    assert any(e["outcome"] == "affected" for e in d.evaluations)


def test_declared_cpe_is_only_potential() -> None:
    d = classify(sw(cpe_verified=False), HTTPD)
    assert d is not None and d.match_class == MatchClass.POTENTIAL_MATCH


def test_client_declared_version_is_only_potential() -> None:
    d = classify(sw(source=SoftwareSource.CLIENT_DECLARED), HTTPD)
    assert d is not None and d.match_class == MatchClass.POTENTIAL_MATCH


def test_scanner_banner_is_only_potential() -> None:
    d = classify(sw(source=SoftwareSource.SCANNER_BANNER), HTTPD)
    assert d is not None and d.match_class == MatchClass.POTENTIAL_MATCH


def test_incomplete_version_is_ambiguous() -> None:
    d = classify(sw(version="2.4"), HTTPD)
    assert d is not None and d.match_class == MatchClass.VERSION_AMBIGUOUS


def test_distribution_suffix_is_ambiguous_not_confirmed() -> None:
    d = classify(sw(version="2.4.49-1ubuntu1"), HTTPD)
    assert d is not None and d.match_class == MatchClass.VERSION_AMBIGUOUS


def test_other_precise_version_is_not_affected() -> None:
    d = classify(sw(version="2.4.50"), HTTPD)
    assert d is not None and d.match_class == MatchClass.NOT_AFFECTED


def test_missing_version_is_insufficient_evidence() -> None:
    d = classify(sw(version=None), HTTPD)
    assert d is not None and d.match_class == MatchClass.INSUFFICIENT_EVIDENCE


def test_similar_name_is_never_a_match() -> None:
    # "httpd" resembles "http_server" but is not the same CPE product.
    assert classify(sw(cpe_vendor=None, cpe_product=None, product="httpd"), HTTPD) is None
    assert classify(sw(cpe_vendor="apache", cpe_product="http_server2"), HTTPD) is None
    assert classify(sw(cpe_vendor=None, cpe_product=None, vendor=None), HTTPD) is None


def test_exact_vendor_product_without_cpe_is_potential() -> None:
    d = classify(sw(cpe_vendor=None, cpe_product=None, cpe_verified=False), HTTPD)
    assert d is not None and d.match_class == MatchClass.POTENTIAL_MATCH
    assert d.method == "vendor_product_exact"


def test_log4j_ranges_inside_and_outside() -> None:
    log4j = sw(vendor="apache", product="log4j", cpe_vendor="apache", cpe_product="log4j")
    inside = classify(replace(log4j, version="2.14.1"), LOG4J)
    assert inside is not None and inside.match_class == MatchClass.CONFIRMED_MATCH
    outside = classify(replace(log4j, version="2.17.1"), LOG4J)
    assert outside is not None and outside.match_class == MatchClass.NOT_AFFECTED
    # "2.0-beta9" style pre-releases are never compared numerically.
    beta = classify(replace(log4j, version="2.0-beta9"), LOG4J)
    assert beta is not None and beta.match_class == MatchClass.VERSION_AMBIGUOUS


def test_conditional_configuration_requires_review() -> None:
    # Real CVE-2021-44228 configuration: Siemens firmware vulnerable only on given hardware.
    fw = sw(
        vendor="siemens",
        product="x",
        cpe_vendor="siemens",
        cpe_product="6bk1602-0aa12-0tp0_firmware",
        version="2.6.0",
    )
    d = classify(fw, LOG4J)
    assert d is not None and d.match_class == MatchClass.REQUIRES_REVIEW


# --------------------------------------------------------------------------- risk engine


def inputs(**kw: object) -> RiskInputs:
    base: dict[str, object] = {
        "cve_id": "CVE-2021-41773",
        "cvss_version": "3.1",
        "cvss_base_score": "7.5",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_validation": "valid",
        "epss_score": "0.05",
        "epss_date": "2026-12-09",
        "kev_listed": False,
        "kev_known": True,
        "kev_due_date": None,
        "exposure": "internal",
        "criticality": "medium",
        "impacts": {"operational": "medium"},
        "compensating_control_exception": None,
        "risk_accepted_exception": None,
        "match_class": "CONFIRMED_MATCH",
        "match_confidence": "high",
        "evidence_age_days": 3,
        "epss_age_days": 1,
        "kev_age_days": 1,
        "fix_reference": "unknown",
        "assessed_on": "2026-12-10",
    }
    base.update(kw)
    return RiskInputs(**base)  # type: ignore[arg-type]


def run(**kw: object):  # type: ignore[no-untyped-def]
    return compute(inputs(**kw), RISK_MODEL_V1, 1)


def test_baseline_equals_cvss_when_all_factors_neutral() -> None:
    r = run()
    assert r.score == Decimal("7.5") and r.level == RiskLevel.HIGH and r.confidence == "high"
    assert r.priority == RemediationPriority.P2 and r.missing == []


def test_kev_raises_threat_and_floor() -> None:
    r = run(kev_listed=True, kev_due_date="2026-12-20")
    assert r.score == Decimal("10.0") and r.level == RiskLevel.CRITICAL
    assert r.priority == RemediationPriority.P1 and r.suggested_due_date == "2026-12-20"
    low = run(
        kev_listed=True,
        cvss_base_score="2.0",
        exposure="isolated",
        criticality="low",
        impacts={"operational": "low"},
    )
    assert low.level == RiskLevel.HIGH  # KEV floor
    assert any(j["code"] == "risk.kev_floor" for j in low.justification)


def test_epss_missing_is_recorded_not_zeroed() -> None:
    r = run(epss_score=None)
    assert "epss" in r.missing and r.score == Decimal("7.5")
    assert any(j["code"] == "risk.epss_missing" for j in r.justification)


def test_epss_band() -> None:
    assert run(epss_score="0.6").score == Decimal("9.8")  # 7.5 * 1.3 = 9.75 -> 9.8


def test_cvss_missing_is_unknown_without_score() -> None:
    r = run(cvss_base_score=None, cvss_validation="missing", cvss_version=None)
    assert r.level == RiskLevel.UNKNOWN and r.score is None and "cvss" in r.missing
    invalid = run(cvss_validation="invalid_vector")
    assert invalid.level == RiskLevel.UNKNOWN and invalid.score is None


def test_critical_asset_and_internet_exposure() -> None:
    r = run(criticality="critical", exposure="internet_facing")
    # 7.5 * 1.2 * 1.3 = 11.7 -> capped at 10.0
    assert r.score == Decimal("10.0") and r.level == RiskLevel.CRITICAL
    iso = run(exposure="isolated", criticality="low", impacts={"operational": "low"})
    assert iso.score == Decimal("4.8") and iso.level == RiskLevel.MEDIUM  # 7.5*0.8*0.8


def test_compensating_control_lowers_risk_acceptance_does_not() -> None:
    assert run(compensating_control_exception="x").score == Decimal("6.0")
    accepted = run(risk_accepted_exception="y")
    assert accepted.score == Decimal("7.5")
    assert any(j["code"] == "risk.risk_accepted" for j in accepted.justification)


def test_stale_data_and_low_confidence() -> None:
    stale = run(evidence_age_days=400, epss_age_days=30)
    assert stale.confidence == "low"
    assert {"risk.evidence_stale", "risk.feed_stale"} <= {j["code"] for j in stale.justification}
    weak = run(match_confidence="low")
    assert weak.confidence == "low" and weak.score == Decimal("7.5")


def test_v2_only_and_mismatch_lower_confidence() -> None:
    assert run(cvss_version="2.0").confidence == "medium"
    assert run(cvss_validation="score_mismatch").confidence == "medium"


def test_insufficient_context_gives_insufficient_data() -> None:
    r = run(exposure="unknown", impacts={}, epss_score=None, kev_known=False)
    assert r.level == RiskLevel.INSUFFICIENT_DATA and r.score is None
    assert r.provisional_score == Decimal("7.5")
    assert r.priority == RemediationPriority.UNSET


def test_reproducible() -> None:
    a, b = run(), run()
    assert a.inputs_sha256 == b.inputs_sha256 and a.score == b.score and a.factors == b.factors
    assert run(epss_score="0.06").inputs_sha256 != a.inputs_sha256


def test_model_validation() -> None:
    assert validate_config(RISK_MODEL_V1) == []
    bad = {**RISK_MODEL_V1, "compensating_control": 9}
    assert "compensating_control:factor_out_of_range" in validate_config(bad)
    assert validate_config({"engine": "x"}) == ["config:missing_keys"]


def test_migration_seed_is_identical_to_model_v1() -> None:
    path = next(Path(__file__).parents[1].glob("alembic/versions/*_0005_*.py"))
    spec = importlib.util.spec_from_file_location("m0005", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.RISK_MODEL_V1 == RISK_MODEL_V1


@pytest.mark.parametrize(
    "score,level",
    [("9.0", "CRITICAL"), ("7.0", "HIGH"), ("4.0", "MEDIUM"), ("0.1", "LOW"), ("0.0", "NONE")],
)
def test_thresholds(score: str, level: str) -> None:
    assert run(cvss_base_score=score).level == RiskLevel(level)


# The worked examples of docs/RISK_SCORING_METHODOLOGY.md §3, checked literally.
def test_documented_examples() -> None:
    a = run(
        cvss_base_score="9.8",
        kev_listed=True,
        epss_score="0.944",
        exposure="internet_facing",
        criticality="high",
        impacts={"operational": "high"},
    )
    assert (a.score, a.level, a.priority) == (
        Decimal("10.0"),
        RiskLevel.CRITICAL,
        RemediationPriority.P1,
    )
    b = run(
        cvss_base_score="9.8",
        kev_listed=True,
        epss_score=None,
        exposure="unknown",
        criticality="unknown",
        impacts={},
    )
    assert b.level == RiskLevel.INSUFFICIENT_DATA and b.score is None
    assert b.provisional_score == Decimal("10.0") and b.priority == RemediationPriority.UNSET
    c = run(cvss_base_score=None, cvss_validation="missing", cvss_version=None)
    assert c.level == RiskLevel.UNKNOWN and c.score is None
    d = run(
        cvss_base_score="5.3",
        epss_score="0.02",
        exposure="internal",
        criticality="low",
        impacts={"operational": "low"},
    )
    assert (d.score, d.level) == (Decimal("4.2"), RiskLevel.MEDIUM)
    e = run(
        cvss_base_score="5.0",
        kev_listed=True,
        exposure="isolated",
        criticality="low",
        impacts={"operational": "low"},
    )
    assert (e.score, e.level) == (Decimal("4.8"), RiskLevel.HIGH)
