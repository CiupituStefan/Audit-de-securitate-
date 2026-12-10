"""CYBERAUDIT PRO's scores for the comparison vectors (run from apps/api).

Base scores come from ``app.services.vuln.cvss`` (the function that validates published
NVD scores); Temporal and Environmental scores from ``app.services.vuln.cvss_context``
(the function behind the auditor's context calculation). Explicit ``X`` (Not Defined)
values are passed through unchanged: ``cvss_context`` accepts and drops them.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, ".")
from cvss import CVSS3

from app.services.vuln import cvss, cvss_context

BASE_KEYS = cvss_context.BASE_KEYS


def score(vector: str) -> dict[str, str | None]:
    _, *parts = vector.split("/")
    metrics = dict(p.split(":") for p in parts)
    base_vector = "CVSS:3.1/" + "/".join(f"{k}:{metrics[k]}" for k in BASE_KEYS)
    supplemental = {k: v for k, v in metrics.items() if k not in BASE_KEYS}
    base = str(cvss._compute("3.1", base_vector))
    temporal = environmental = None
    if any(v != "X" for v in supplemental.values()):
        r = cvss_context.calculate("3.1", base_vector, supplemental)
        if r.base_score_computed != cvss._compute("3.1", base_vector):
            raise AssertionError(vector)
        temporal = None if r.temporal_score is None else str(r.temporal_score)
        environmental = None if r.environmental_score is None else str(r.environmental_score)
    # Not produced by the product (it refuses a context calculation with no metric): the
    # library's environmental value with every environmental metric Not Defined, compared
    # separately as a check of the library behind cvss_context.
    library_env_all_x = str(CVSS3(base_vector).scores()[2])
    return {
        "base": base,
        "temporal": temporal,
        "environmental": environmental,
        "library_env_all_x": library_env_all_x,
    }


def main() -> None:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps([score(v["vector"]) for v in data["vectors"]]))


if __name__ == "__main__":
    main()
