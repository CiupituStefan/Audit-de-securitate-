"""The certificates that may sign the EU List of Trusted Lists (LOTL).

They are pinned in the repository, from their authoritative source: the publication in
the Official Journal of the EU (``anchors/manifest.json`` records the ELI, the Cellar
identifier, the SHA-256 of the publication and how the certificates were taken from it).
Each file is checked against its recorded digest when loaded, so a changed file is
refused rather than trusted. A new OJ publication replaces this set: add its
certificates with a new manifest (``docs/OPERATIONS.md``, trusted lists).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

ANCHOR_DIR = Path(__file__).with_name("anchors")


@dataclass(frozen=True)
class LotlAnchors:
    certificates: dict[str, bytes]  # sha256 -> DER
    provenance: dict[str, Any]

    @property
    def reference(self) -> str:
        return str(self.provenance.get("eli", ""))


class AnchorError(Exception):
    pass


def load_anchors(directory: Path = ANCHOR_DIR) -> LotlAnchors:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    certs: dict[str, bytes] = {}
    for item in manifest["certificates"]:
        der = (directory / item["file"]).read_bytes()
        digest = hashlib.sha256(der).hexdigest()
        if digest != item["sha256"]:
            raise AnchorError(f"anchor {item['file']} does not match its recorded digest")
        certs[digest] = der
    if not certs:
        raise AnchorError("no LOTL anchors")
    provenance = {k: v for k, v in manifest.items() if k != "certificates"}
    return LotlAnchors(certificates=certs, provenance=provenance)


@lru_cache(maxsize=1)
def pinned_anchors() -> LotlAnchors:
    return load_anchors()
