"""Words for the values shown in a data export, taken from the web pages' own messages.

    python scripts/build_export_labels.py          # write values.json
    python scripts/build_export_labels.py --check  # fail when it is out of date

The export must say "Aprobat" where the page says "Aprobat": the groups named by the
sections of ``app/services/export/collect.py`` are copied from ``apps/web``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

TARGET = ROOT / "app" / "services" / "export" / "values.json"
MESSAGES = ROOT.parent / "web" / "src" / "messages"
OWN = {
    "Export.eventStatus": {
        "scheduled": {"ro": "Programat", "en": "Scheduled"},
        "cancelled": {"ro": "Anulat", "en": "Cancelled"},
    }
}


def build() -> dict[str, dict[str, dict[str, str]]]:
    from app.services.export.collect import SECTIONS

    web = {
        lang: json.loads((MESSAGES / f"{lang}.json").read_text(encoding="utf-8"))
        for lang in ("ro", "en")
    }

    def group(lang: str, path: str) -> dict[str, Any]:
        node = web[lang]
        for part in path.split("."):
            node = node[part]
        return {k: v for k, v in node.items() if isinstance(v, str)}

    kinds = sorted({c.kind for s in SECTIONS for c in s.columns if c.kind[0].isupper()} - set(OWN))
    out = dict(OWN)
    for kind in kinds:
        ro, en = group("ro", kind), group("en", kind)
        out[kind] = {k: {"ro": ro[k], "en": en[k]} for k in ro}
    return dict(sorted(out.items()))


def main() -> int:
    text = json.dumps(build(), ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        return 0 if TARGET.read_text(encoding="utf-8") == text else 1
    TARGET.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
