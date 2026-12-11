"""Build (or re-check) the official compliance catalogue bundle (Sprint 06.1, R25).

The bundle ``app/services/compliance/official_catalogs.json`` is the global part of the
versioned catalogue: one entry per framework version, with its provenance (publisher,
official URL, SHA-256 of the document that was retrieved, retrieval time), licence and
usage rights, completeness, and whether a control is a requirement of the source
(NORMATIVE), a recommendation, or structure only (INFORMATIVE).

How a catalogue becomes ``VERIFIED``: the official document is downloaded from the URL
recorded in SOURCES; its SHA-256 is recorded; every control identifier and every
English title is searched for in the extracted text (``pdftotext -layout`` for PDF),
and for EU acts the Romanian titles in the official Romanian version. NIS2 Article 21(2)
points have no titles: the exact text of each point is taken from the Official Journal
(English and Romanian). If any check fails the build stops: nothing is written.

ISO/IEC 27001, ISO/IEC 27002 and the CIS Controls are licensed: the bundle carries
their control identifiers only (``text_included = false``), no title and no text, and
they stay ``UNVERIFIED`` because the licensed documents were not retrieved.

Usage (from apps/api, with the source files downloaded into DIR, see
docs/EVIDENCE_MODEL.md, "Compliance catalogues"):

    python infra/compliance/build_official_bundle.py --sources DIR --retrieved-at ISO8601
    python infra/compliance/build_official_bundle.py --sources DIR --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
LEGACY = ROOT / "app/services/reports/compliance_catalog.json"
OUT = ROOT / "app/services/compliance/official_catalogs.json"
BUNDLE_VERSION = "official-catalogs/1"

EU_LICENCE = "© European Union — reuse authorised (Commission Decision 2011/833/EU)"
EU_RIGHTS = (
    "EU legal acts may be reproduced and reused, with acknowledgement of the source. Only "
    "the Official Journal of the European Union (printed or electronic edition) is "
    "authentic; this catalogue is a reference aid, not the legal text."
)
EU_DIRECTIVE_NOTE = (
    "A directive binds the Member States: obligations of entities come from the national "
    "transposing law, which is not loaded here. Assessments need legal interpretation."
)
NOT_LOADED = "Licensed document not retrieved: identifiers only, not checked against it."

SOURCES: dict[str, dict[str, Any]] = {
    "nist_csf": {
        "name": "NIST Cybersecurity Framework (CSF) 2.0",
        "version": "2.0",
        "publisher": "National Institute of Standards and Technology (NIST)",
        "source_url": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf",
        "source_document": "NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0",
        "published_on": "2024-02-26",
        "file": "nist_csf_2_0.pdf",
        "licence": "U.S. Government work (17 U.S.C. 105), not subject to copyright in the US",
        "usage_rights": (
            "NIST publications may be reproduced; NIST asks for attribution. Copyright may "
            "apply outside the United States."
        ),
        "kind": "RECOMMENDATION",
        "completeness": "PARTIAL",
        "completeness_note": "The 22 categories only; functions and subcategories not loaded.",
        "requires_human_interpretation": False,
        "verification_note": "Category identifiers and titles found in the source PDF.",
    },
    "owasp_asvs": {
        "name": "OWASP Application Security Verification Standard",
        "version": "4.0.3",
        "publisher": "OWASP Foundation",
        "source_url": (
            "https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/"
            "OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.pdf"
        ),
        "source_document": "OWASP ASVS 4.0.3 (October 2021), English PDF",
        "published_on": "2021-10",
        "file": "asvs_4_0_3.pdf",
        "licence": "Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0)",
        "usage_rights": "Reuse with attribution; adaptations under the same licence.",
        "kind": "INFORMATIVE",
        "completeness": "PARTIAL",
        "completeness_note": (
            "The 14 chapters only (V1-V14); the verification requirements are not loaded."
        ),
        "requires_human_interpretation": False,
        "verification_note": (
            "Chapter identifiers and titles found in the source PDF. A newer edition "
            "(ASVS 5.0.0, May 2025, different structure) exists and is not loaded."
        ),
    },
    "owasp_top10": {
        "name": "OWASP Top 10",
        "version": "2021",
        "publisher": "OWASP Foundation",
        "source_url": "https://raw.githubusercontent.com/OWASP/Top10/master/2021/docs/en/index.md",
        "source_document": "OWASP Top 10:2021 documentation index (source of owasp.org/Top10)",
        "published_on": "2021-09-24",
        "file": "top10_2021_index.md",
        "licence": "Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0)",
        "usage_rights": "Reuse with attribution; adaptations under the same licence.",
        "kind": "INFORMATIVE",
        "completeness": "COMPLETE",
        "completeness_note": "All ten categories (titles only, not the category pages).",
        "requires_human_interpretation": False,
        "verification_note": (
            "Category titles found in the source index (identifiers as A01-A10 with the "
            "edition). An awareness document, not a standard of requirements. A newer "
            "edition (Top 10:2025) exists and is not loaded."
        ),
        # The index writes "Server Side"; the category page title is "Server-Side".
        "title_aliases": {"A10:2021": "Server Side Request Forgery (SSRF)"},
        "id_in_source": lambda cid: cid.split(":")[0],
    },
    "gdpr": {
        "name": "General Data Protection Regulation — Regulation (EU) 2016/679",
        "version": "OJ L 119, 4.5.2016",
        "publisher": "Publications Office of the European Union (EUR-Lex / Cellar)",
        "source_url": (
            "https://op.europa.eu/o/opportal-service/download-handler?"
            "identifier=3e485e15-11bd-11e6-ba9a-01aa75ed71a1&format=pdf&language=en"
        ),
        "source_document": "Regulation (EU) 2016/679, OJ L 119, 4.5.2016, p. 1-88 (EN; RO)",
        "published_on": "2016-05-04",
        "file": "gdpr_en.pdf",
        "file_ro": "gdpr_ro.pdf",
        "eli": "http://data.europa.eu/eli/reg/2016/679/oj",
        "licence": EU_LICENCE,
        "usage_rights": EU_RIGHTS,
        "kind": "NORMATIVE",
        "completeness": "PARTIAL",
        "completeness_note": "Ten articles relevant to security audits; not the whole act.",
        "requires_human_interpretation": True,
        "verification_note": (
            "Article titles found in the English version; the Romanian titles are those of "
            "the official Romanian version. As consolidated texts may exist, check later "
            "amendments before relying on an article."
        ),
        "id_in_source": None,
    },
    "nis2": {
        "name": "NIS 2 Directive — Directive (EU) 2022/2555",
        "version": "OJ L 333, 27.12.2022",
        "publisher": "Publications Office of the European Union (EUR-Lex / Cellar)",
        "source_url": (
            "https://op.europa.eu/o/opportal-service/download-handler?"
            "identifier=9b84d482-85bd-11ed-9887-01aa75ed71a1&format=pdf&language=en"
        ),
        "source_document": "Directive (EU) 2022/2555, OJ L 333, 27.12.2022, p. 80-152 (EN; RO)",
        "published_on": "2022-12-27",
        "file": "nis2_en.pdf",
        "file_ro": "nis2_ro.pdf",
        "eli": "http://data.europa.eu/eli/dir/2022/2555/oj",
        "licence": EU_LICENCE,
        "usage_rights": EU_RIGHTS,
        "kind": "NORMATIVE",
        "completeness": "PARTIAL",
        "completeness_note": (
            "Article 21(2) points (a)-(j) and Article 23 only. " + EU_DIRECTIVE_NOTE
        ),
        "requires_human_interpretation": True,
        "verification_note": (
            "Article 21(2) points carry the exact text of the Official Journal (EN, RO); "
            "the Article 23 title was found in both versions."
        ),
        "id_in_source": None,
    },
}

LICENSED: dict[str, dict[str, Any]] = {
    "iso_27001": {
        "licence": "Proprietary — © ISO/IEC; not reproduced",
        "publisher": "ISO/IEC",
    },
    "iso_27002": {
        "licence": "Proprietary — © ISO/IEC; not reproduced",
        "publisher": "ISO/IEC",
    },
    "cis_controls": {
        "licence": "Proprietary — © Center for Internet Security; not reproduced",
        "publisher": "Center for Internet Security (CIS)",
    },
}


def _norm(text: str) -> str:
    text = text.replace("­ ", "").replace("­", "")  # soft hyphen at line break
    text = text.replace("\u2010", "-").replace("\u2011", "-").replace("\u2013", "-")
    return re.sub(r"\s+", " ", text).strip()


def _text(path: Path) -> str:
    if path.suffix == ".pdf":
        out = subprocess.run(  # noqa: S603 (fixed tool, local file)
            ["pdftotext", "-layout", str(path), "-"],  # noqa: S607
            capture_output=True,
            check=True,
        )
        return _norm(out.stdout.decode("utf-8"))
    return _norm(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _nis2_points(text: str, lead: str, end: str) -> dict[str, str]:
    """Exact text of Article 21(2)(a)-(j) from the Official Journal."""
    start = text.index(lead) + len(lead)
    block = text[start : text.index(end, start)]
    points: dict[str, str] = {}
    letters = "abcdefghij"
    for i, letter in enumerate(letters):
        a = block.index(f"({letter}) ") + 4
        b = block.index(f"({letters[i + 1]}) ", a) if i + 1 < len(letters) else len(block)
        points[letter] = block[a:b].strip().rstrip(";.").strip()
    return points


NIS2_EN = ("and shall include at least the following: ", " 3. Member States shall ensure")
NIS2_RO = ("și includ cel puțin următoarele: ", " (3) ")


def build(sources: Path, retrieved_at: str) -> dict[str, Any]:
    legacy = {f["key"]: f for f in json.loads(LEGACY.read_text(encoding="utf-8"))["frameworks"]}
    catalogs: list[dict[str, Any]] = []
    errors: list[str] = []
    for key, spec in SOURCES.items():
        fw = legacy[key]
        en = _text(sources / spec["file"])
        lower = en.lower()
        ro = _text(sources / spec["file_ro"]).lower() if "file_ro" in spec else None
        nis2 = (
            (_nis2_points(en, *NIS2_EN), _nis2_points(_text(sources / spec["file_ro"]), *NIS2_RO))
            if key == "nis2"
            else None
        )
        controls = []
        for pos, c in enumerate(fw["controls"], start=1):
            cid = c["id"]
            title_en = c["title"]["en"]
            title_ro = c["title"]["ro"]
            translation_official = ro is not None
            id_in_source = spec.get("id_in_source", lambda x: x)
            if id_in_source is not None and id_in_source(cid).lower() not in lower:
                errors.append(f"{key} {cid}: identifier not found in the source")
            match = re.fullmatch(r"Art\. 21\(2\)\(([a-j])\)", cid)
            if nis2 is not None and match:
                title_en, title_ro = nis2[0][match[1]], nis2[1][match[1]]
            else:
                probe = spec.get("title_aliases", {}).get(cid, title_en)
                if probe.lower() not in lower:
                    errors.append(f"{key} {cid}: title {probe!r} not found in the source")
                if ro is not None and title_ro.lower() not in ro:
                    errors.append(f"{key} {cid}: RO title {title_ro!r} not in the RO version")
            controls.append(
                {
                    "control_id": cid,
                    "parent_control_id": None,
                    "position": pos,
                    "kind": spec["kind"],
                    "title": title_en,
                    "body": None,
                    "title_translations": {"ro": title_ro},
                    "translation_official": translation_official,
                    "requires_interpretation": spec["requires_human_interpretation"],
                    "source_ref": cid,
                }
            )
        entry = {
            "framework": key,
            "name": spec["name"],
            "version": spec["version"],
            "language": "en",
            "content_class": "OFFICIAL",
            "publisher": spec["publisher"],
            "source_url": spec["source_url"],
            "source_document": spec["source_document"],
            "source_sha256": _sha(sources / spec["file"]),
            "source_retrieved_at": retrieved_at,
            "published_on": spec["published_on"],
            "licence": spec["licence"],
            "usage_rights": spec["usage_rights"],
            "text_included": True,
            "verification_status": "VERIFIED",
            "verification_method": (
                "automated: SHA-256 recorded; identifiers and titles matched in the "
                "extracted text of the official document"
            ),
            "verification_note": spec["verification_note"],
            "completeness": spec["completeness"],
            "completeness_note": spec["completeness_note"],
            "requires_human_interpretation": spec["requires_human_interpretation"],
            "controls": controls,
        }
        if "file_ro" in spec:
            entry["source_sha256_ro"] = _sha(sources / spec["file_ro"])
            entry["eli"] = spec["eli"]
        catalogs.append(entry)
    for key, lic in LICENSED.items():
        fw = legacy[key]
        catalogs.append(
            {
                "framework": key,
                "name": fw["name"],
                "version": fw["version"],
                "language": "en",
                "content_class": "OFFICIAL",
                "publisher": lic["publisher"],
                "source_url": fw["source"],
                "source_document": None,
                "source_sha256": None,
                "source_retrieved_at": None,
                "published_on": None,
                "licence": lic["licence"],
                "usage_rights": (
                    "Control identifiers only, as references. Titles and text are not "
                    "reproduced: an organisation holding a licence imports its own copy "
                    "as a LICENSED catalogue."
                ),
                "text_included": False,
                "verification_status": "UNVERIFIED",
                "verification_method": None,
                "verification_note": NOT_LOADED,
                "completeness": "IDENTIFIERS_ONLY",
                "completeness_note": fw["completeness_note"]["en"],
                "requires_human_interpretation": True,
                "controls": [
                    {
                        "control_id": c["id"],
                        "parent_control_id": None,
                        "position": pos,
                        "kind": "NORMATIVE" if key.startswith("iso_27001") else "RECOMMENDATION",
                        "title": None,
                        "body": None,
                        "title_translations": {},
                        "translation_official": False,
                        "requires_interpretation": True,
                        "source_ref": c["id"],
                    }
                    for pos, c in enumerate(fw["controls"], start=1)
                ],
            }
        )
    if errors:
        raise SystemExit("verification failed:\n  " + "\n  ".join(errors))
    return {"bundle_version": BUNDLE_VERSION, "catalogs": catalogs}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--retrieved-at")
    parser.add_argument("--check", action="store_true", help="re-verify the committed bundle")
    args = parser.parse_args()
    if args.check:
        current = json.loads(OUT.read_text(encoding="utf-8"))
        for cat in current["catalogs"]:
            spec = SOURCES.get(cat["framework"])
            if spec and _sha(args.sources / spec["file"]) != cat["source_sha256"]:
                sys.exit(f"{cat['framework']}: the source document changed (SHA-256 differs)")
        rebuilt = build(args.sources, current["catalogs"][0]["source_retrieved_at"])
        if rebuilt != current:
            sys.exit("the committed bundle differs from a rebuild from these sources")
        print("bundle verified against the sources")
        return
    if not args.retrieved_at:
        parser.error("--retrieved-at is required to build")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    data = build(args.sources, args.retrieved_at)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(data['catalogs'])} catalogues)")


if __name__ == "__main__":
    main()
