"""Methodological validation of the risk models (Sprint 05.1).

This is **methodological validation**, not statistical calibration: there is no dataset of
observed incidents to fit or test the weights against, and the models are not called
"calibrated" anywhere. A versioned scenario set (``risk_scenarios.json``) states, for
typical and edge cases, the inputs, the result a reviewer expects for each model version
and why. The engine is re-run on every scenario against the stored model rows; any
difference is shown (and fails ``tests/test_vuln_risk_v2.py``).
"""

from __future__ import annotations

import json
from dataclasses import fields
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.models.vulnerability import RiskModel
from app.services.vuln.risk import RiskInputs, compute

_PATH = Path(__file__).with_name("risk_scenarios.json")
LIMITS = (
    "risk.limit.not_calibrated",
    "risk.limit.weights_expert_judgement",
    "risk.limit.client_declared_context",
    "risk.limit.cap_saturation",
    "risk.limit.epss_is_probability",
    "risk.limit.no_chaining",
)


@lru_cache(maxsize=1)
def scenario_set() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(_PATH.read_text(encoding="utf-8"))
    return data


def result_view(inputs: dict[str, Any], config: dict[str, Any], version: int) -> dict[str, Any]:
    names = {f.name for f in fields(RiskInputs)}
    ri = RiskInputs(**{k: v for k, v in inputs.items() if k in names})
    r = compute(ri, config, version)
    return {
        "level": r.level.value,
        "score": None if r.score is None else str(r.score),
        "provisional_score": None if r.provisional_score is None else str(r.provisional_score),
        "confidence": r.confidence,
        "priority": r.priority.value,
        "provisional": r.provisional,
        "saturated": r.saturated,
        "missing": r.missing,
        "codes": [j["code"] for j in r.justification],
    }


def _inputs_for(engine: str, inputs: dict[str, Any]) -> dict[str, Any]:
    if engine == "cyberaudit-risk/1":
        # v1 never receives the v2-only inputs.
        return {
            k: v
            for k, v in inputs.items()
            if k not in ("compensating_control_verified", "match_status")
        }
    return inputs


def run(models: list[RiskModel]) -> dict[str, Any]:
    data = scenario_set()
    out_models = [
        {
            "version": m.version,
            "engine": m.config.get("engine"),
            "name": m.name,
            "is_active": m.is_active,
        }
        for m in models
    ]
    scenarios = []
    all_match = True
    for s in data["scenarios"]:
        results: dict[str, Any] = {}
        for m in models:
            engine = str(m.config.get("engine"))
            actual = result_view(_inputs_for(engine, s["inputs"]), m.config, m.version)
            expected = s["expected"].get(engine)
            # Expected values exist for the reviewed engines only (v1 and v2 as seeded).
            matches = expected == actual if expected is not None else None
            if matches is False:
                all_match = False
            results[str(m.version)] = {
                "engine": engine,
                "expected": expected,
                "actual": actual,
                "matches": matches,
            }
        scenarios.append(
            {
                "id": s["id"],
                "title": s["title"],
                "inputs": s["inputs"],
                "justification": s["justification"],
                "factors": s["factors"],
                "missing_information": s["missing_information"],
                "results": results,
            }
        )
    return {
        "scenario_set": data["version"],
        "activity": "methodological_validation",
        "calibrated": False,
        "all_match": all_match,
        "models": out_models,
        "scenarios": scenarios,
        "limits": list(LIMITS),
    }
