"""Normalisation of NVD CVE API 2.0 records.

The raw record is stored unchanged next to these derived values; nothing here edits a
value published by NVD (scores, statuses and ranges are copied, never "fixed").
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.services.vuln.cvss import ParsedMetric, parse_nvd_metrics

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CPE_SPLIT = re.compile(r"(?<!\\):")


class InvalidRecordError(ValueError):
    """The record does not have the minimum structure of an NVD CVE item."""


@dataclass(frozen=True)
class CpeRange:
    configuration_index: int
    has_conditions: bool
    vulnerable: bool
    criteria: str
    part: str
    vendor: str
    product: str
    version: str
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None
    match_criteria_id: str | None


@dataclass(frozen=True)
class NvdCve:
    cve_id: str
    description: str | None
    status: str | None
    source_identifier: str | None
    published: datetime | None
    last_modified: datetime | None
    cwes: list[str]
    references: list[dict[str, Any]]
    metrics: list[ParsedMetric]
    cpe_ranges: list[CpeRange]
    raw: dict[str, Any] = field(repr=False)
    raw_sha256: str = ""

    @property
    def rejected(self) -> bool:
        return (self.status or "").lower() == "rejected"


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def parse_time(value: Any) -> datetime | None:
    """NVD timestamps are UTC without an offset (``2021-10-05T09:15:07.593``)."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def split_cpe(criteria: str) -> list[str] | None:
    """Split a CPE 2.3 formatted string; None when it is not one."""
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return None
    parts = _CPE_SPLIT.split(criteria)
    if len(parts) != 13 or parts[2] not in ("a", "o", "h"):
        return None
    return parts


def _opt(value: Any) -> str | None:
    return str(value)[:100] if isinstance(value, str) and value else None


def _cpe_ranges(configurations: Any) -> list[CpeRange]:
    out: list[CpeRange] = []
    if not isinstance(configurations, list):
        return out
    for index, config in enumerate(configurations):
        if not isinstance(config, Mapping):
            continue
        raw_nodes = config.get("nodes")
        nodes: list[Any] = raw_nodes if isinstance(raw_nodes, list) else []
        # A configuration is conditional when it combines several nodes with AND (e.g.
        # "firmware X running on hardware Y") or negates a node: matching the first
        # condition alone is not enough to conclude anything.
        conditional = (
            str(config.get("operator") or "OR").upper() == "AND"
            or len(nodes) > 1
            or any(isinstance(n, Mapping) and n.get("negate") for n in nodes)
        )
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            node_and = str(node.get("operator") or "OR").upper() == "AND"
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, Mapping):
                    continue
                parts = split_cpe(str(match.get("criteria") or ""))
                if parts is None:
                    continue
                out.append(
                    CpeRange(
                        configuration_index=index,
                        has_conditions=conditional or node_and,
                        vulnerable=bool(match.get("vulnerable")),
                        criteria=str(match["criteria"])[:500],
                        part=parts[2],
                        vendor=parts[3][:200],
                        product=parts[4][:200],
                        version=parts[5][:100],
                        version_start_including=_opt(match.get("versionStartIncluding")),
                        version_start_excluding=_opt(match.get("versionStartExcluding")),
                        version_end_including=_opt(match.get("versionEndIncluding")),
                        version_end_excluding=_opt(match.get("versionEndExcluding")),
                        match_criteria_id=_opt(match.get("matchCriteriaId")),
                    )
                )
    return out


def parse_item(item: Any) -> NvdCve:
    """Parse one element of the ``vulnerabilities`` array (``{"cve": {...}}``)."""
    if not isinstance(item, Mapping) or not isinstance(item.get("cve"), Mapping):
        raise InvalidRecordError("missing cve object")
    cve = item["cve"]
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
        raise InvalidRecordError("invalid or missing CVE id")
    descriptions = cve.get("descriptions") if isinstance(cve.get("descriptions"), list) else []
    description = next(
        (
            d.get("value")
            for d in descriptions
            if isinstance(d, Mapping) and d.get("lang") == "en" and d.get("value")
        ),
        None,
    )
    cwes: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, Mapping):
            continue
        for d in weakness.get("description") or []:
            value = d.get("value") if isinstance(d, Mapping) else None
            if isinstance(value, str) and value not in cwes:
                cwes.append(value[:40])
    references: list[dict[str, Any]] = [
        {
            "url": str(r.get("url"))[:2000],
            "source": r.get("source"),
            "tags": r.get("tags") if isinstance(r.get("tags"), list) else [],
        }
        for r in (cve.get("references") or [])
        if isinstance(r, Mapping) and isinstance(r.get("url"), str)
    ]
    raw = dict(cve)
    return NvdCve(
        cve_id=cve_id,
        description=description,
        status=str(cve["vulnStatus"])[:40] if cve.get("vulnStatus") else None,
        source_identifier=str(cve["sourceIdentifier"])[:200]
        if cve.get("sourceIdentifier")
        else None,
        published=parse_time(cve.get("published")),
        last_modified=parse_time(cve.get("lastModified")),
        cwes=cwes,
        references=references,
        metrics=parse_nvd_metrics(cve.get("metrics")),
        cpe_ranges=_cpe_ranges(cve.get("configurations")),
        raw=raw,
        raw_sha256=canonical_sha256(raw),
    )


def validate_envelope(data: Any) -> tuple[int, int, int, list[Any]]:
    """(totalResults, startIndex, resultsPerPage, items) of an NVD page, or raise."""
    if not isinstance(data, Mapping):
        raise InvalidRecordError("envelope is not an object")
    if data.get("format") != "NVD_CVE" or str(data.get("version")) != "2.0":
        raise InvalidRecordError("unexpected format/version")
    items = data.get("vulnerabilities")
    total, start, per_page = (
        data.get("totalResults"),
        data.get("startIndex"),
        data.get("resultsPerPage"),
    )
    if not isinstance(items, list) or not all(
        isinstance(v, int) and v >= 0 for v in (total, start, per_page)
    ):
        raise InvalidRecordError("missing pagination fields")
    assert isinstance(total, int) and isinstance(start, int) and isinstance(per_page, int)
    return total, start, per_page, items
