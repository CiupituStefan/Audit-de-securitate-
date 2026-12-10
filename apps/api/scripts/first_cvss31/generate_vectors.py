"""Vectors for the FIRST CVSS v3.1 comparison (Sprint 05.2). Deterministic (seeded).

Sets:
* ``base_exhaustive``: every one of the 2 592 base-metric combinations;
* ``edge``: hand-picked edge cases (all-max/all-min, scope change, PR with S:C, Not
  Defined values written explicitly, every modified metric overriding its base metric,
  temporal minimum multipliers, Roundup boundaries);
* ``random_full``: random base + temporal + environmental vectors (seed 20261210).
"""

from __future__ import annotations

import itertools
import json
import random

BASE = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "HLN",
    "I": "HLN",
    "A": "HLN",
}
TEMPORAL = {"E": "XUPFH", "RL": "XOTWU", "RC": "XURC"}
ENV = {
    "CR": "XLMH",
    "IR": "XLMH",
    "AR": "XLMH",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MPR": "XNLH",
    "MUI": "XNR",
    "MS": "XUC",
    "MC": "XNLH",
    "MI": "XNLH",
    "MA": "XNLH",
}
SEED = 20261210
RANDOM_COUNT = 20000


def vec(base: dict[str, str], extra: dict[str, str] | None = None) -> str:
    parts = [f"{k}:{base[k]}" for k in BASE]
    for k, v in (extra or {}).items():
        parts.append(f"{k}:{v}")
    return "CVSS:3.1/" + "/".join(parts)


def main() -> None:
    out: list[dict[str, str]] = []
    for combo in itertools.product(*BASE.values()):
        out.append({"set": "base_exhaustive", "vector": vec(dict(zip(BASE, combo, strict=True)))})

    edge: list[str] = [
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
        "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N/MC:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/RL:X/RC:X",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MS:C",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H/MS:U",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/MPR:L/MS:C",
        "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/MPR:H/MS:C",
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L/MAV:N/MAC:L/MPR:N/MUI:N/MS:C/MC:H/MI:H/MA:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MAV:P/MAC:H/MPR:H/MUI:R/MS:U/MC:N/MI:N/MA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:H/AR:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H/MS:C/E:H/RL:U/RC:C",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/CR:X/IR:X/AR:X/MAV:X/MAC:X/MPR:X/MUI:X/MS:X/MC:X/MI:X/MA:X",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N/E:U/RL:O/RC:U/CR:L/MC:L",
        "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N/E:P/RL:W/RC:R",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/E:F/RL:T/RC:R/AR:H/MAV:A",
    ]
    out += [{"set": "edge", "vector": v} for v in edge]

    rng = random.Random(SEED)  # noqa: S311 - reproducible test vectors, not security
    for _ in range(RANDOM_COUNT):
        base = {k: rng.choice(v) for k, v in BASE.items()}
        extra: dict[str, str] = {}
        for group in (TEMPORAL, ENV):
            for k, values in group.items():
                if rng.random() < 0.6:
                    extra[k] = rng.choice(values)
        out.append({"set": "random_full", "vector": vec(base, extra)})
    print(json.dumps({"seed": SEED, "vectors": out}))


if __name__ == "__main__":
    main()
