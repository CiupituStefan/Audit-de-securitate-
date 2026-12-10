"""Builds app/services/vuln/risk_scenarios.json. Run from apps/api:

    python scripts/build_risk_scenarios.py > app/services/vuln/risk_scenarios.json

Inputs and justifications are written by hand; the results are computed by the engine for
v1 and v2 and were then reviewed by hand against the justification text.
tests/test_vuln_risk_v2.py fails if the engine stops producing them."""

import json
import sys
from dataclasses import fields

sys.path.insert(0, ".")
from app.services.vuln.model_v1 import RISK_MODEL_V1
from app.services.vuln.model_v2 import RISK_MODEL_V2
from app.services.vuln.risk import RiskInputs, compute

BASE = {
    "cve_id": "CVE-2099-0001",
    "cvss_version": "3.1",
    "cvss_base_score": "7.5",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "cvss_validation": "valid",
    "epss_score": "0.02",
    "epss_date": "2026-12-09",
    "kev_listed": False,
    "kev_known": True,
    "kev_due_date": None,
    "exposure": "internal",
    "criticality": "medium",
    "impacts": {
        "operational": "medium",
        "financial": "unknown",
        "availability": "unknown",
        "data_sensitivity": "unknown",
        "confidentiality": "unknown",
        "integrity": "unknown",
        "continuity": "unknown",
    },
    "compensating_control_exception": None,
    "risk_accepted_exception": None,
    "match_class": "POTENTIAL_MATCH",
    "match_confidence": "medium",
    "evidence_age_days": 10,
    "epss_age_days": 1,
    "kev_age_days": 1,
    "fix_reference": "unknown",
    "assessed_on": "2026-12-10",
    "compensating_control_verified": None,
    "match_status": "CONFIRMED",
}
UNKNOWN_IMPACTS = {k: "unknown" for k in BASE["impacts"]}
CTRL = "00000000-0000-4000-8000-0000000000c1"

S = [
    (
        "S01",
        "Critical CVE on an internet-facing critical asset",
        {
            "cvss_base_score": "9.8",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "epss_score": "0.62",
            "exposure": "internet_facing",
            "criticality": "critical",
            "impacts": {**UNKNOWN_IMPACTS, "operational": "high", "confidentiality": "critical"},
            "match_class": "CONFIRMED_MATCH",
            "match_confidence": "high",
        },
        "Every factor raises the risk; the product 9.8*1.3*1.2*1.3 = 19.87 is capped at 10. "
        "Expected: CRITICAL, P1. v2 additionally reports that the cap was reached (saturated): "
        "scores at 10 are not ordered among themselves.",
        ["cvss_base", "threat(epss>=0.5)", "exposure", "asset_impact", "cap"],
        [],
    ),
    (
        "S02",
        "KEV-listed CVE on a critical internal asset",
        {"kev_listed": True, "kev_due_date": "2026-12-24", "criticality": "critical"},
        "Known exploitation (CISA KEV) on a critical asset: threat 1.5, impact 1.3 -> 7.5*1.5*1.3 "
        "= 14.6, capped. Expected CRITICAL, P1, due date = the KEV due date when earlier.",
        ["cvss_base", "threat(kev)", "asset_impact", "kev_due_date", "cap"],
        [],
    ),
    (
        "S03",
        "KEV-listed CVE on an isolated low-criticality asset",
        {
            "kev_listed": True,
            "kev_due_date": "2026-12-24",
            "exposure": "isolated",
            "criticality": "low",
            "impacts": {**UNKNOWN_IMPACTS, "operational": "low"},
        },
        "Isolation and low impact lower the product (7.5*1.5*0.8*0.8 = 7.2) but the KEV floor "
        "keeps the level at least HIGH and the priority P1 (or_kev). Expected HIGH, P1.",
        ["threat(kev)", "exposure(isolated)", "asset_impact(low)", "kev_floor"],
        [],
    ),
    (
        "S04",
        "High CVSS without version evidence",
        {
            "cvss_base_score": "9.8",
            "match_class": "INSUFFICIENT_EVIDENCE",
            "match_confidence": "low",
            "match_status": "REQUIRES_REVIEW",
        },
        "The product is known but its version is not: whether the CVE applies is unknown. v1 "
        "still produces a CRITICAL score and a P1 suggestion (only the confidence drops) — a "
        "distortion: the number looks as firm as a confirmed one. v2 keeps the computed value "
        "but marks it provisional, with no priority, until an auditor confirms the match.",
        ["match_confidence", "match_status"],
        ["installed version"],
    ),
    (
        "S05",
        "Medium CVSS with very high EPSS on an internet-facing asset",
        {
            "cvss_base_score": "5.3",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "epss_score": "0.92",
            "exposure": "internet_facing",
        },
        "Likely exploitation raises a medium CVE: 5.3*1.3*1.2*1.0 = 8.27 -> HIGH, P2. Shows "
        "that EPSS moves a medium CVE up without hiding the CVSS value (reported apart).",
        ["cvss_base", "threat(epss>=0.5)", "exposure"],
        [],
    ),
    (
        "S06",
        "High CVSS with a published patch",
        {
            "cvss_base_score": "8.1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "criticality": "high",
            "fix_reference": "patch_reference_published",
        },
        "A published patch does not reduce the risk until it is applied and verified (retest). "
        "fix_reference is informative only (affects_score=false): 8.1*1.0*1.0*1.15 = 9.3 -> "
        "CRITICAL, P1 in both models.",
        ["fix_reference(informative)", "asset_impact(high)"],
        [],
    ),
    (
        "S07",
        "Distribution package with a possible backport",
        {
            "match_class": "VERSION_AMBIGUOUS",
            "match_confidence": "low",
            "match_status": "REQUIRES_REVIEW",
        },
        "Rule cpe-version-rule/2 found the upstream part of the distribution version inside the "
        "vulnerable range; the distribution may have backported the fix. v1 scores it like any "
        "match (HIGH 7.5 with low confidence) and suggests P2 — a distortion. v2: provisional, "
        "no priority, until an auditor checks the distribution security tracker.",
        ["match_class", "match_status"],
        ["distribution security advisory / changelog"],
    ),
    (
        "S08",
        "Unknown exposure and business impact (criticality label only)",
        {"exposure": "unknown", "impacts": UNKNOWN_IMPACTS, "criticality": "medium"},
        "Only the declared criticality label is known. v1 counts two missing context factors "
        "(not above max_missing_context=2) and produces a score: the organisational part of "
        "the result is a default, not knowledge. v2: INSUFFICIENT_DATA, the provisional value "
        "stays visible in the factors.",
        ["exposure(unknown)", "business_impact(unknown)"],
        ["exposure", "business impact"],
    ),
    (
        "S09",
        "Compensating control declared by the client, not verified",
        {"compensating_control_exception": CTRL, "compensating_control_verified": False},
        "The client documented a control and the exception was approved, but nobody verified "
        "the control. v1 applies the 0.8 reduction (7.5 -> 6.0, MEDIUM, P3) — a distortion. "
        "v2 does not reduce the risk (7.5, HIGH, P2) and says why.",
        ["compensating_control(unverified)"],
        ["auditor verification of the control"],
    ),
    (
        "S10",
        "Compensating control verified by an auditor",
        {"compensating_control_exception": CTRL, "compensating_control_verified": True},
        "Verified control: both models apply the documented 0.8 factor (7.5*0.8 = 6.0, MEDIUM, "
        "P3).",
        ["compensating_control(verified)"],
        [],
    ),
    (
        "S11",
        "Outdated EPSS (60 days old, very high)",
        {"epss_score": "0.95", "epss_age_days": 60},
        "v1 still uses the 60-day-old 0.95 (threat 1.3: 7.5*1.3 = 9.75, rounded 9.8, "
        "CRITICAL, P1) and only lowers the confidence. v2 does not use a stale probability: "
        "threat default, EPSS counted as missing (7.5, HIGH, P2). The feed must be "
        "refreshed (offline import available).",
        ["threat", "epss_age"],
        ["current EPSS"],
    ),
    (
        "S12",
        "Missing CVSS",
        {
            "cvss_base_score": None,
            "cvss_vector": None,
            "cvss_version": None,
            "cvss_validation": "missing",
        },
        "No CVSS: no score is invented and the level is UNKNOWN (never 0) in both models.",
        ["cvss_base(missing)"],
        ["CVSS base vector"],
    ),
    (
        "S13",
        "Ambiguous correlation (non-comparable version string)",
        {
            "match_class": "VERSION_AMBIGUOUS",
            "match_confidence": "low",
            "match_status": "REQUIRES_REVIEW",
            "evidence_age_days": 400,
        },
        "Version '2.4.x-custom' cannot be compared and the evidence is 400 days old. v1 gives a "
        "HIGH score with low confidence and a P2 suggestion; v2 marks it provisional with no "
        "priority.",
        ["match_class", "evidence_age"],
        ["comparable version", "recent evidence"],
    ),
]


def run(inputs: dict, config: dict, version: int) -> dict:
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


out = {"version": "risk-scenarios/1", "assessed_on": BASE["assessed_on"], "scenarios": []}
for sid, title, over, why, factors, missing_info in S:
    inputs = {**BASE, **over}
    v1_inputs = {
        k: v
        for k, v in inputs.items()
        if k not in ("compensating_control_verified", "match_status")
    }
    out["scenarios"].append(
        {
            "id": sid,
            "title": title,
            "inputs": inputs,
            "justification": why,
            "factors": factors,
            "missing_information": missing_info,
            "expected": {
                "cyberaudit-risk/1": run(v1_inputs, RISK_MODEL_V1, 1),
                "cyberaudit-risk/2": run(inputs, RISK_MODEL_V2, 2),
            },
        }
    )
print(json.dumps(out, indent=1, ensure_ascii=False))
