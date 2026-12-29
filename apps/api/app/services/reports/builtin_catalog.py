"""The list of controls committed with the platform.

In its own module, without other services: both the report's snapshot and the lists an
audit can use read it, and each is reached from the other's callers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).with_name("compliance_catalog.json")


def load_catalog() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return data
