"""Exact comparison of CYBERAUDIT PRO's CVSS v3.1 scores with FIRST's calculator output.

FIRST's calculator always returns temporal and environmental scores (equal to the base
score when no such metric is defined). CYBERAUDIT PRO returns a temporal score only when a
temporal metric is defined, and an environmental score only when an environmental metric
is defined (otherwise ``None``, i.e. not calculated). Only the values CYBERAUDIT PRO
returns are compared. For vectors with no supplemental metric:

* FIRST's temporal score must equal the base score (all temporal multipliers are 1);
* FIRST's environmental score is **not** always the base score: with S:C, the v3.1
  environmental impact uses 1.08 x ... and the exponent 13 with 0.9731 (§7.3), so it can
  differ from the base score. The product does not report a value there; the ``cvss``
  library's own value is compared instead (``library_env_all_x``), as a separate count.
"""

from __future__ import annotations

import collections
import json
import sys
from decimal import Decimal
from pathlib import Path

TEMPORAL = ("E", "RL", "RC")


def main() -> int:
    vectors = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["vectors"]
    ours = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    first = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
    results = first["results"]
    assert len(vectors) == len(ours) == len(results)
    compared: collections.Counter[str] = collections.Counter()
    diffs = []
    for v, o, f in zip(vectors, ours, results, strict=True):
        if "error" in f:
            diffs.append({"vector": v["vector"], "first_error": f["error"]})
            continue
        for kind in ("base", "temporal", "environmental"):
            mine = o[kind]
            ref = f[kind]
            if mine is None:
                continue
            compared[f"{v['set']}:{kind}"] += 1
            # Both are one-decimal strings; compare the values exactly ("10.0" == "10.0").
            if Decimal(mine) != Decimal(ref) or len(mine.split(".")[-1]) != 1:
                diffs.append({"vector": v["vector"], "kind": kind, "ours": mine, "first": ref})
        if o["temporal"] is None and o["environmental"] is None:
            if f["temporal"] != f["base"]:
                diffs.append({"vector": v["vector"], "kind": "temporal_all_x", "first": f})
            compared[f"{v['set']}:library_env_all_x"] += 1
            if f["environmental"] != f["base"]:
                compared[f"{v['set']}:env_all_x_differs_from_base"] += 1
            if Decimal(o["library_env_all_x"]) != Decimal(f["environmental"]):
                diffs.append(
                    {
                        "vector": v["vector"],
                        "kind": "library_env_all_x",
                        "ours": o["library_env_all_x"],
                        "first": f["environmental"],
                    }
                )
    summary = {
        "first_artefact_sha256": first["artefact_sha256"],
        "node": first["node"],
        "vectors": len(vectors),
        "by_set": dict(collections.Counter(v["set"] for v in vectors)),
        "scores_compared": dict(sorted(compared.items())),
        "scores_compared_total": sum(
            n for k, n in compared.items() if not k.endswith("differs_from_base")
        ),
        "differences": len(diffs),
        "first_differences": diffs[:50],
    }
    print(json.dumps(summary, indent=1))
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
