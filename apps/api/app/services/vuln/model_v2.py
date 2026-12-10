"""Risk model v2 — ``cyberaudit-risk/2`` (Sprint 05.1), seeded *inactive* by migration
0006. Activation is a platform-administrator decision (``POST /admin/risk-models/2/
activate``); assessments already stored keep the model they were computed with.

v2 keeps every v1 weight, threshold and the formula unchanged — no data exists to
re-weight them (see docs/RISK_SCORING_METHODOLOGY.md, "Methodological validation"). It
only corrects how *uncertain inputs* are handled, each change traced to a validation
scenario in ``app/services/vuln/risk_scenarios.json``:

* ``compensating_control_requires_verification`` — a compensating-control exception
  lowers the score only once an auditor verified the control (scenario S09/S10);
* ``epss_stale_not_used`` — an EPSS score older than ``stale_feed_days.epss`` does not
  raise the threat factor and counts as missing (S11);
* ``require_organisational_context`` — with neither exposure nor business impact
  known, no organisational score is produced: INSUFFICIENT_DATA (S08);
* ``provisional_unless_confirmed`` — a preview for a match an auditor has not
  confirmed is marked provisional, with no priority (S04, S13);
* the result reports when the product was capped at 10 (``saturated``).

Not an international standard. Migration 0006 contains a literal copy of this
dictionary; tests/test_vuln_risk_v2.py checks that the two stay identical.
"""

from __future__ import annotations

import copy
from typing import Any

from app.services.vuln.model_v1 import RISK_MODEL_V1

RISK_MODEL_V2: dict[str, Any] = {
    **copy.deepcopy(RISK_MODEL_V1),
    "engine": "cyberaudit-risk/2",
    "compensating_control_requires_verification": True,
    "epss_stale_not_used": True,
    "require_organisational_context": True,
    "provisional_unless_confirmed": True,
}
