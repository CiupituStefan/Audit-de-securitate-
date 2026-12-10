"""Risk model v1 — the default configuration seeded by migration 0005.

This is an internal CYBERAUDIT PRO model, NOT an international standard. It is documented
in docs/RISK_SCORING_METHODOLOGY.md; any change is a new version (risk_models rows are
immutable) created by a platform administrator. Migration 0005 contains a literal copy of
this dictionary; tests/test_vuln_engine.py checks that the two stay identical.
"""

from __future__ import annotations

from typing import Any

RISK_MODEL_V1: dict[str, Any] = {
    "engine": "cyberaudit-risk/1",
    # Threat multiplier — the highest applicable entry wins (KEV, then EPSS bands).
    "threat": {
        "kev": 1.5,
        "epss_bands": [
            {"min": 0.5, "factor": 1.3},
            {"min": 0.1, "factor": 1.15},
        ],
        "default": 1.0,
    },
    "exposure": {
        "internet_facing": 1.2,
        "internal": 1.0,
        "isolated": 0.8,
        "unknown": 1.0,
    },
    # Applied to the highest known value among criticality and the impact fields.
    "asset_impact": {
        "low": 0.8,
        "medium": 1.0,
        "high": 1.15,
        "critical": 1.3,
        "unknown": 1.0,
    },
    # An ACTIVE, approved compensating-control exception.
    "compensating_control": 0.8,
    "max_score": 10.0,
    "thresholds": [
        {"level": "CRITICAL", "min": 9.0},
        {"level": "HIGH", "min": 7.0},
        {"level": "MEDIUM", "min": 4.0},
        {"level": "LOW", "min": 0.1},
    ],
    # A CVE in CISA KEV is never rated below this level.
    "kev_floor": "HIGH",
    # Above this many missing context factors the result is INSUFFICIENT_DATA.
    "max_missing_context": 2,
    "stale_evidence_days": 180,
    "stale_feed_days": {"epss": 7, "kev": 7, "nvd": 30},
    "priority": {
        "P1": {"levels": ["CRITICAL"], "or_kev": True, "due_days": 15},
        "P2": {"levels": ["HIGH"], "due_days": 30},
        "P3": {"levels": ["MEDIUM"], "due_days": 90},
        "P4": {"levels": ["LOW", "NONE"], "due_days": 180},
    },
}
