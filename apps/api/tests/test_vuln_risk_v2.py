"""Sprint 05.1 — methodological validation, risk model v2, CVSS v3.1 temporal /
environmental (internal calculation) and compensating-control verification.

The scenario set ``app/services/vuln/risk_scenarios.json`` is the reviewed reference:
every scenario's expected v1 and v2 results are re-computed here.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import re
from dataclasses import fields
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from cvss import CVSS3
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models.vulnerability import CvssContextAssessment, RiskAssessment, RiskModel
from app.services.vuln import cvss_context, risk_validation
from app.services.vuln.model_v1 import RISK_MODEL_V1
from app.services.vuln.model_v2 import RISK_MODEL_V2
from app.services.vuln.risk import RiskInputs, compute, validate_config
from tests import cvss3_spec
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_vuln_workflow import Env, confirm, env, exc_body  # noqa: F401

SCENARIOS = risk_validation.scenario_set()


def _inputs(data: dict[str, Any]) -> RiskInputs:
    names = {f.name for f in fields(RiskInputs)}
    return RiskInputs(**{k: v for k, v in data.items() if k in names})


# ---------------------------------------------------------------------------
# Model versions
# ---------------------------------------------------------------------------


def test_migration_seed_is_identical_to_model_v2() -> None:
    path = next(Path(__file__).parents[1].glob("alembic/versions/*_0006_*.py"))
    spec = importlib.util.spec_from_file_location("m0006", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.RISK_MODEL_V2 == RISK_MODEL_V2
    assert validate_config(RISK_MODEL_V2) == []


def test_v2_keeps_every_v1_weight_and_threshold() -> None:
    flags = {
        "engine",
        "compensating_control_requires_verification",
        "epss_stale_not_used",
        "require_organisational_context",
        "provisional_unless_confirmed",
    }
    assert {k: v for k, v in RISK_MODEL_V2.items() if k not in flags} == {
        k: v for k, v in RISK_MODEL_V1.items() if k != "engine"
    }
    assert RISK_MODEL_V2["engine"] == "cyberaudit-risk/2"


def test_seeded_models_v1_active_v2_inactive_and_immutable(db: Session) -> None:
    rows = {m.version: m for m in db.scalars(select(RiskModel))}
    assert rows[1].is_active is True and rows[1].config["engine"] == "cyberaudit-risk/1"
    assert rows[2].is_active is False and rows[2].config == RISK_MODEL_V2
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE risk_models SET config = '{}'::jsonb WHERE version = 2"))
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM risk_models WHERE version = 2"))


# ---------------------------------------------------------------------------
# Scenario set (methodological validation)
# ---------------------------------------------------------------------------


def test_scenario_set_is_versioned_and_complete() -> None:
    assert SCENARIOS["version"] == "risk-scenarios/1"
    ids = [s["id"] for s in SCENARIOS["scenarios"]]
    assert ids == [f"S{i:02d}" for i in range(1, 14)]
    for s in SCENARIOS["scenarios"]:
        assert s["justification"] and s["factors"] is not None
        assert set(s["expected"]) == {"cyberaudit-risk/1", "cyberaudit-risk/2"}


# Digest of every scenario's id, inputs, factors and expected results as reviewed in Sprint
# 05.1. The Sprint 05.2 translation must not move any of them.
SCENARIO_VALUES_SHA256 = "6ffec09c1fc9e911920a7826704bcbad92ec89ec95dc67cca5c52ad86b5973a0"


def test_scenario_values_unchanged_by_translation() -> None:
    canon = json.dumps(
        [[s["id"], s["inputs"], s["factors"], s["expected"]] for s in SCENARIOS["scenarios"]],
        sort_keys=True,
        separators=(",", ":"),
    )
    assert hashlib.sha256(canon.encode()).hexdigest() == SCENARIO_VALUES_SHA256


@pytest.mark.parametrize("scenario", SCENARIOS["scenarios"], ids=lambda s: s["id"])
def test_scenario_text_in_both_languages(scenario: dict[str, Any]) -> None:
    for key in ("title", "justification", "missing_information"):
        assert set(scenario[key]) == {"en", "ro"}, key
        assert (scenario[key]["en"] and scenario[key]["ro"]) or key == "missing_information"
    assert scenario["title"]["ro"] != scenario["title"]["en"]
    assert len(scenario["missing_information"]["ro"]) == len(scenario["missing_information"]["en"])
    # Same numbers, same codes and the same levels in both languages.
    pattern = r"\d+(?:\.\d+)?|[A-Z][A-Z_]{2,}\d?|P[1-4]|v[12]"
    en = re.findall(pattern, scenario["justification"]["en"])
    ro = re.findall(pattern, scenario["justification"]["ro"])
    assert sorted(en) == sorted(ro)


@pytest.mark.parametrize("scenario", SCENARIOS["scenarios"], ids=lambda s: s["id"])
def test_scenario_expected_results(scenario: dict[str, Any]) -> None:
    for engine, config, version in (
        ("cyberaudit-risk/1", RISK_MODEL_V1, 1),
        ("cyberaudit-risk/2", RISK_MODEL_V2, 2),
    ):
        inputs = risk_validation._inputs_for(engine, scenario["inputs"])
        assert risk_validation.result_view(inputs, config, version) == scenario["expected"][engine]


def test_scenarios_document_the_v1_distortions_v2_corrects() -> None:
    by_id = {s["id"]: s["expected"] for s in SCENARIOS["scenarios"]}
    v1, v2 = "cyberaudit-risk/1", "cyberaudit-risk/2"
    # S04 / S07 / S13: unconfirmed matches -> v1 suggests a priority, v2 is provisional.
    for sid in ("S04", "S07", "S13"):
        assert by_id[sid][v1]["priority"] != "UNSET"
        assert by_id[sid][v2]["provisional"] is True and by_id[sid][v2]["priority"] == "UNSET"
    # S08: no organisational context -> no organisational score in v2.
    assert by_id["S08"][v1]["level"] == "HIGH"
    assert by_id["S08"][v2]["level"] == "INSUFFICIENT_DATA" and by_id["S08"][v2]["score"] is None
    # S09 / S10: only a verified control reduces the risk in v2.
    assert by_id["S09"][v1]["score"] == "6.0" and by_id["S09"][v2]["score"] == "7.5"
    assert by_id["S10"][v1]["score"] == by_id["S10"][v2]["score"] == "6.0"
    # S11: stale EPSS is not used by v2.
    assert by_id["S11"][v1]["score"] == "9.8" and by_id["S11"][v2]["score"] == "7.5"
    assert "epss" in by_id["S11"][v2]["missing"]
    # S12: missing CVSS is never 0.
    assert by_id["S12"][v1]["level"] == by_id["S12"][v2]["level"] == "UNKNOWN"
    # S01 / S02: the cap is reported by v2.
    assert by_id["S01"][v2]["saturated"] is True and by_id["S01"][v1]["saturated"] is False


def test_reproducible_and_v1_hash_unchanged() -> None:
    s = SCENARIOS["scenarios"][0]["inputs"]
    v1_inputs = risk_validation._inputs_for("cyberaudit-risk/1", s)
    a = compute(_inputs(v1_inputs), RISK_MODEL_V1, 1)
    b = compute(_inputs(v1_inputs), RISK_MODEL_V1, 1)
    assert a.inputs_sha256 == b.inputs_sha256 and a.score == b.score
    # The v2-only fields are absent from the stored v1 inputs (hash unchanged).
    assert "match_status" not in _inputs(v1_inputs).as_dict()
    assert "compensating_control_verified" not in _inputs(v1_inputs).as_dict()


def test_validation_endpoint(eng: Engagement) -> None:  # noqa: F811
    r = eng.client_user.get("/vulnerabilities/risk-model/validation")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["activity"] == "methodological_validation" and data["calibrated"] is False
    assert data["all_match"] is True and len(data["scenarios"]) == 13
    assert {m["version"] for m in data["models"]} >= {1, 2}
    assert data["scenarios"][0]["results"]["2"]["matches"] is True
    assert "risk.limit.not_calibrated" in data["limits"]


# ---------------------------------------------------------------------------
# Activation of v2 (no retroactive recomputation)
# ---------------------------------------------------------------------------


def test_activating_v2_keeps_history(env: Env, privileged: Any, db: Session) -> None:  # noqa: F811
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    first = env.e.lead.post(f"{env.base}/{mid}/assessments", json={}).json()
    assert first["engine_version"] == "cyberaudit-risk/1+model1"
    admin = privileged(None, None, platform_admin=True)
    assert env.e.lead.post("/admin/risk-models/2/activate").status_code in (401, 403)
    r = admin.post("/admin/risk-models/2/activate")
    assert r.status_code == 200 and r.json()["is_active"] is True
    second = env.e.lead.post(f"{env.base}/{mid}/assessments", json={}).json()
    assert second["engine_version"] == "cyberaudit-risk/2+model2"
    assert second["inputs"]["match_status"] in ("CONFIRMED", "RISK_ASSESSED")
    old = db.get(RiskAssessment, first["id"])
    assert old is not None and old.engine_version == "cyberaudit-risk/1+model1"
    assert old.inputs_sha256 == first["inputs_sha256"]  # never recomputed
    # v1 can be re-activated; v2 assessments stay v2.
    assert admin.post("/admin/risk-models/1/activate").status_code == 200
    assert db.get(RiskAssessment, second["id"]).engine_version == "cyberaudit-risk/2+model2"  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Compensating control verification
# ---------------------------------------------------------------------------


def test_control_counts_in_v2_only_after_auditor_verification(
    env: Env,
    privileged: Any,
    db: Session,  # noqa: F811
) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    exc = env.e.client_admin.post(f"{env.base}/{mid}/exceptions", json=exc_body()).json()
    second = privileged(env.e.client, Role.CLIENT_ADMIN)
    r = second.post(
        f"{env.base}/exceptions/{exc['id']}/decision",
        json={"approve": True, "note": "Approved by the second admin."},
    )
    assert r.status_code == 200
    admin = privileged(None, None, platform_admin=True)
    assert admin.post("/admin/risk-models/2/activate").status_code == 200

    def comp_factor() -> dict[str, Any]:
        p = env.e.lead.get(f"{env.base}/{mid}/risk-preview").json()
        return next(f for f in p["factors"] if f["name"] == "compensating_control")

    assert comp_factor() == {"name": "compensating_control", "factor": "1", "verified": False}
    path = f"{env.base}/exceptions/{exc['id']}/control-verification"
    note = {"note": "WAF rules checked in blocking mode on the console."}
    # The client cannot verify its own control.
    assert env.e.client_admin.post(path, json=note).status_code == 403
    assert env.e.lead.post(path, json={"note": "short"}).status_code == 422
    r = env.e.lead.post(path, json=note)
    assert r.status_code == 200, r.text
    assert r.json()["control_verified_by_user_id"] == str(env.e.lead.user.id)
    assert comp_factor() == {"name": "compensating_control", "factor": "0.8", "verified": True}


# ---------------------------------------------------------------------------
# CVSS v3.1 temporal / environmental (internal calculation)
# ---------------------------------------------------------------------------

# Fixed regression vectors: values from the specification-derived reference.
FIXED = [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:R",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:F/RL:T/RC:C/CR:H/IR:H/AR:L/MAV:A",
    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N/E:H/MS:C/MC:H/MI:H/MA:H",
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N/CR:L/MC:N/MI:N/MA:N",
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:L/E:U/RL:O/RC:U/MPR:N/MUI:N/MS:U",
]


@pytest.mark.parametrize("vector", FIXED)
def test_library_matches_the_specification_formulas(vector: str) -> None:
    lib = tuple(Decimal(str(x)) for x in CVSS3(vector).scores())
    assert lib == cvss3_spec.scores(vector)


def test_library_matches_specification_on_random_vectors() -> None:
    rnd = random.Random(20261210)
    base = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN"}
    base |= {"I": "HLN", "A": "HLN"}
    extra = {**cvss_context.TEMPORAL, **cvss_context.ENVIRONMENTAL}
    for _ in range(5000):
        parts = [f"{k}:{rnd.choice(v)}" for k, v in base.items()]
        parts += [f"{k}:{rnd.choice(v)}" for k, v in extra.items() if rnd.random() < 0.6]
        vector = "/".join(["CVSS:3.1", *parts])
        lib = tuple(Decimal(str(x)) for x in CVSS3(vector).scores())
        assert lib == cvss3_spec.scores(vector), vector


def test_calculate_validates_and_never_changes_the_base() -> None:
    base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    r = cvss_context.calculate("3.1", base, {"E": "U", "RL": "O", "RC": "R", "CR": "X"})
    assert r.base_vector == base and r.base_score_computed == Decimal("9.8")
    assert r.full_vector == base + "/E:U/RL:O/RC:R"
    # 9.8 * 0.91 * 0.95 * 0.96 = 8.13 -> Roundup 8.2 (spec §7.2); same as the reference.
    assert r.temporal_score == Decimal("8.2") == cvss3_spec.scores(r.full_vector)[1]
    assert r.environmental_score is None
    assert r.label == "calculated_internally_not_nvd"
    env_only = cvss_context.calculate("3.1", base, {"MAV": "L", "CR": "L"})
    assert env_only.temporal_score is None and env_only.environmental_score is not None
    for version, vector, metrics, code in (
        ("3.0", base.replace("3.1", "3.0"), {"E": "U"}, "cvss_version_not_supported"),
        ("4.0", "CVSS:4.0/AV:N", {"E": "U"}, "cvss_version_not_supported"),
        ("3.1", base, {"E": "Z"}, "invalid_metric_value"),
        ("3.1", base, {"XX": "H"}, "unknown_metric"),
        ("3.1", base, {"E": "X"}, "no_supplemental_metrics"),
        ("3.1", base + "/E:U", {"RL": "O"}, "invalid_base_vector"),
        ("3.1", "CVSS:3.1/AV:N/AC:L", {"E": "U"}, "invalid_base_vector"),
    ):
        with pytest.raises(cvss_context.ContextError) as exc:
            cvss_context.calculate(version, vector, metrics)
        assert exc.value.code == code


def test_cvss_context_endpoint_is_labelled_append_only_and_provider_only(
    env: Env,
    db: Session,  # noqa: F811
) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    path = f"{env.base}/{mid}/cvss-context"
    body = {
        "metrics": {"E": "H", "RL": "O", "RC": "C", "CR": "H", "MAV": "N"},
        "justification": "Official fix available; data on this host is confidential.",
    }
    assert env.e.client_admin.post(path, json=body).status_code == 403
    r = env.e.lead.post(path, json={**body, "metrics": {"E": "Q"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "vuln.invalid_cvss_vector"
    r = env.e.lead.post(path, json=body)
    assert r.status_code == 201, r.text
    row = r.json()
    assert row["official"] is False and row["label"] == "calculated_internally_not_nvd"
    assert row["base_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert row["base_score_published"] == "9.8" and row["base_score_computed"] == "9.8"
    assert row["temporal_score"] == "9.4"  # 9.8 * 0.95 = 9.31 -> Roundup 9.4 (spec §7.2)
    expected = cvss3_spec.scores(row["full_vector"])
    assert Decimal(row["environmental_score"]) == expected[2]
    # The NVD record itself is unchanged.
    m = env.e.lead.get(f"{env.base}/{mid}").json()
    assert m["cvss_base_score"] == "9.8"
    # The client sees a match (and its context scores) only once it is confirmed.
    assert env.e.client_admin.get(path).status_code == 404
    confirm(env, mid)
    listed = env.e.client_admin.get(path)
    assert listed.status_code == 200 and len(listed.json()) == 1
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("UPDATE cvss_context_assessments SET temporal_score = 1 WHERE id = :i"),
            {"i": row["id"]},
        )
    assert db.get(CvssContextAssessment, row["id"]).temporal_score == Decimal("9.4")  # type: ignore[union-attr]
