"""Independent CVSS v3.0 / v3.1 calculator written from the FIRST specifications
(CVSS v3.1 Specification Document rev. 1, §7 "Formulas" and §7.4 "Metric Values";
CVSS v3.0 Specification §8), used only to cross-check the ``cvss`` package that the
platform uses for temporal and environmental scores.

Deliberately written without looking at the ``cvss`` package's code: weights and
formulas are transcribed from the specification text.

Differences v3.0 / v3.1 that matter here (v3.1 spec, Appendix A):
* Roundup: v3.1 uses the integer-based definition (§Appendix A) to avoid floating point
  artefacts; v3.0 uses ceil(x * 10) / 10.
* Modified Impact, changed scope: v3.1 uses
  7.52 * (MISS - 0.029) - 3.25 * (MISS * 0.9731 - 0.02)^13;
  v3.0 uses 7.52 * (MISS - 0.029) - 3.25 * (MISS - 0.02)^15.
"""

from __future__ import annotations

import math
from decimal import Decimal

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
E = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}
RL = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}
RC = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}
REQ = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}


def roundup(value: float, version: str) -> float:
    if version == "3.0":
        return math.ceil(value * 10) / 10
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse(vector: str) -> tuple[str, dict[str, str]]:
    prefix, *parts = vector.split("/")
    version = prefix.split(":")[1]
    return version, dict(p.split(":") for p in parts)


def scores(vector: str) -> tuple[Decimal, Decimal, Decimal]:
    """(base, temporal, environmental) exactly as the specification defines them."""
    version, m = parse(vector)

    def get(key: str) -> str:
        return m.get(key, "X")

    # Base (§7.1)
    changed = m["S"] == "C"
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (PR_C if changed else PR_U)[m["PR"]]
    exploit = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploit), 10), version)
    else:
        base = roundup(min(impact + exploit, 10), version)

    # Temporal (§7.2)
    t = E[get("E")] * RL[get("RL")] * RC[get("RC")]
    temporal = roundup(base * t, version)

    # Environmental (§7.3): modified metrics default to the base values.
    def mod(key: str) -> str:
        value = get("M" + key)
        return m[key] if value == "X" else value

    m_changed = mod("S") == "C"
    miss = min(
        1
        - (1 - REQ[get("CR")] * CIA[mod("C")])
        * (1 - REQ[get("IR")] * CIA[mod("I")])
        * (1 - REQ[get("AR")] * CIA[mod("A")]),
        0.915,
    )
    if m_changed:
        if version == "3.0":
            m_impact = 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15
        else:
            m_impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    else:
        m_impact = 6.42 * miss
    m_pr = (PR_C if m_changed else PR_U)[mod("PR")]
    m_exploit = 8.22 * AV[mod("AV")] * AC[mod("AC")] * m_pr * UI[mod("UI")]
    if m_impact <= 0:
        env = 0.0
    elif m_changed:
        env = roundup(roundup(min(1.08 * (m_impact + m_exploit), 10), version) * t, version)
    else:
        env = roundup(roundup(min(m_impact + m_exploit, 10), version) * t, version)
    return tuple(Decimal(str(round(x, 1))) for x in (base, temporal, env))  # type: ignore[return-value]
