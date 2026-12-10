"""CVE ↔ asset correlation rule ``cpe-version-rule/1`` (Sprint 05 §6).

Conservative by construction:

* product identity requires **exact** equality of the CPE vendor and product (or of the
  declared vendor/product normalised the CPE way); a similar name is never a match;
* only a CPE whose identity an auditor verified, with a version an auditor verified,
  can reach ``CONFIRMED_MATCH`` — and even that is only a proposal: the match starts in
  ``DETECTED`` and an auditor must confirm it;
* versions are compared only when both sides are plain dotted numbers (``2.4.49``);
  anything else (suffixes, letters, distribution revisions, incomplete versions whose
  outcome depends on the missing part) gives ``VERSION_AMBIGUOUS``. No version is ever
  completed or guessed;
* a configuration with extra conditions (AND / negation, e.g. "firmware on hardware")
  gives ``REQUIRES_REVIEW``;
* no version at all gives ``INSUFFICIENT_EVIDENCE``.

Rule ``cpe-version-rule/2`` (Sprint 05.1) applies **only** to distribution packages
(software with a ``package_manager``: agent-collected dpkg / rpm / apk rows). A
distribution version is never treated as the upstream version: distributions backport
security fixes without changing the upstream number (``2.4.52-1ubuntu4.6`` may contain
the fix for a CVE "fixed in 2.4.55"). Therefore:

* the upstream part is extracted (epoch, distribution revision and ``+``/``~`` suffixes
  removed) only to *exclude* versions: an upstream version outside every vulnerable range
  gives ``NOT_AFFECTED`` (assumption: distributions do not ship code newer than their
  upstream base that re-introduces a fixed flaw — documented in RISK_SCORING_METHODOLOGY);
* an upstream version inside a range, or not comparable, gives ``VERSION_AMBIGUOUS``
  with reason ``distribution_version_backport_possible`` — a human must check the
  distribution's security tracker; never ``POTENTIAL_MATCH`` nor ``CONFIRMED_MATCH``;
* conditional configurations give ``REQUIRES_REVIEW``; no version gives
  ``INSUFFICIENT_EVIDENCE``.

Rule /1 is unchanged for every other software item.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.core.vuln import DISTRO_RULE_VERSION, MATCH_RULE_VERSION, MatchClass, SoftwareSource

_NUMERIC = re.compile(r"^\d+(\.\d+)*$")
_ANY = {"*", ""}
_NA = {"-"}
_EPOCH = re.compile(r"^\d+:")


class Outcome(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNDETERMINED = "undetermined"


def normalise_name(value: str | None) -> str | None:
    """Vendor/product the way CPE dictionaries write them (lowercase, ``_`` for spaces).
    Only used for exact equality."""
    if not value:
        return None
    text = re.sub(r"\s+", "_", value.strip().lower())
    return text or None


def numeric(version: str | None) -> tuple[int, ...] | None:
    if version is None or not _NUMERIC.match(version.strip()):
        return None
    return tuple(int(p) for p in version.strip().split("."))


def compare(asset: tuple[int, ...], bound: tuple[int, ...]) -> int | None:
    """-1/0/1, or None when the answer depends on components the asset version lacks
    (e.g. asset "2.4" against bound "2.4.50"). The bound is zero-padded, as NVD does."""
    for i, b in enumerate(bound):
        if i >= len(asset):
            # Asset version is shorter and equal so far: undetermined unless the rest of
            # the bound is zero and we only need ">=" semantics — stay conservative.
            return None
        if asset[i] != b:
            return -1 if asset[i] < b else 1
    if len(asset) > len(bound):
        return 1 if any(asset[len(bound) :]) else 0
    return 0


@dataclass(frozen=True)
class RangeView:
    """What the rule needs from a ``vulnerability_cpe_ranges`` row."""

    criteria: str
    vendor: str
    product: str
    version: str
    update: str
    vulnerable: bool
    has_conditions: bool
    start_incl: str | None = None
    start_excl: str | None = None
    end_incl: str | None = None
    end_excl: str | None = None


@dataclass(frozen=True)
class SoftwareView:
    vendor: str | None
    product: str
    version: str | None
    cpe_vendor: str | None
    cpe_product: str | None
    cpe_verified: bool
    source: SoftwareSource
    # Sprint 05.1: set for distribution packages (dpkg / rpm / apk) -> rule /2.
    package_manager: str | None = None


def upstream_version(version: str | None) -> str | None:
    """Upstream part of a distribution version (dpkg ``[epoch:]upstream[-revision]``,
    rpm ``[epoch:]version-release``, apk ``version-rN``), e.g. ``1:2.4.52-1ubuntu4.6`` ->
    ``2.4.52``. Used only to rule versions out — never as proof of being affected."""
    if not version or not version.strip():
        return None
    text = _EPOCH.sub("", version.strip())
    if "-" in text:
        text = text.rsplit("-", 1)[0]
    text = re.split(r"[+~]", text, maxsplit=1)[0]
    return text or None


@dataclass
class MatchDecision:
    match_class: MatchClass
    confidence: str
    method: str
    evaluations: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""
    rule_version: str = MATCH_RULE_VERSION


def evaluate_range(version: str, r: RangeView) -> tuple[Outcome, str]:
    asset = numeric(version)
    exact = r.version not in _ANY and r.version not in _NA
    if exact:
        if r.update not in _ANY and r.update not in _NA:
            # e.g. "2.0:beta9": the update qualifier is not part of a declared version.
            if version.strip() == r.version:
                return Outcome.UNDETERMINED, "update_qualifier"
            cve_v = numeric(r.version)
            if asset is not None and cve_v is not None and compare(asset, cve_v) not in (0, None):
                return Outcome.NOT_AFFECTED, "exact_version_differs"
            return Outcome.UNDETERMINED, "update_qualifier"
        if version.strip() == r.version:
            return Outcome.AFFECTED, "exact_version"
        cve_v = numeric(r.version)
        if asset is None or cve_v is None:
            return Outcome.UNDETERMINED, "non_numeric_version"
        cmp = compare(asset, cve_v)
        if cmp is None:
            return Outcome.UNDETERMINED, "incomplete_version"
        return (
            (Outcome.AFFECTED, "exact_version")
            if cmp == 0
            else (
                Outcome.NOT_AFFECTED,
                "exact_version_differs",
            )
        )
    if r.version in _NA:
        return Outcome.UNDETERMINED, "version_not_applicable"
    bounds: list[tuple[str | None, Callable[[int], bool]]] = [
        (r.start_incl, lambda c: c >= 0),
        (r.start_excl, lambda c: c > 0),
        (r.end_incl, lambda c: c <= 0),
        (r.end_excl, lambda c: c < 0),
    ]
    if all(b is None for b, _ in bounds):
        # "every version" of the product.
        if asset is None:
            return Outcome.UNDETERMINED, "non_numeric_version"
        return Outcome.AFFECTED, "all_versions"
    if asset is None:
        return Outcome.UNDETERMINED, "non_numeric_version"
    for bound, test in bounds:
        if bound is None:
            continue
        b = numeric(bound)
        if b is None:
            return Outcome.UNDETERMINED, "non_numeric_bound"
        cmp = compare(asset, b)
        if cmp is None:
            return Outcome.UNDETERMINED, "incomplete_version"
        if not test(cmp):
            return Outcome.NOT_AFFECTED, "outside_range"
    return Outcome.AFFECTED, "inside_range"


def identity_ranges(sw: SoftwareView, ranges: Sequence[RangeView]) -> tuple[list[RangeView], str]:
    """Vulnerable ranges for exactly this product, and the identity method used."""
    if sw.cpe_vendor and sw.cpe_product:
        method = "cpe_verified" if sw.cpe_verified else "cpe_declared"
        vendor, product = sw.cpe_vendor, sw.cpe_product
    else:
        vendor_n, product_n = normalise_name(sw.vendor), normalise_name(sw.product)
        if not vendor_n or not product_n:
            return [], "no_identity"
        method = "vendor_product_exact"
        vendor, product = vendor_n, product_n
    return [
        r for r in ranges if r.vulnerable and r.vendor == vendor and r.product == product
    ], method


def classify(sw: SoftwareView, ranges: Sequence[RangeView]) -> MatchDecision | None:
    """Return None when the CVE does not concern this product at all."""
    candidates, method = identity_ranges(sw, ranges)
    if not candidates:
        return None
    if sw.package_manager:
        return _classify_distribution(sw, candidates, method)
    if not sw.version or not sw.version.strip():
        return MatchDecision(MatchClass.INSUFFICIENT_EVIDENCE, "low", method, reason="no_version")
    evaluations: list[dict[str, Any]] = []
    plain: set[Outcome] = set()
    conditional: set[Outcome] = set()
    for r in candidates:
        outcome, why = evaluate_range(sw.version, r)
        evaluations.append(
            {
                "criteria": r.criteria,
                "versionStartIncluding": r.start_incl,
                "versionStartExcluding": r.start_excl,
                "versionEndIncluding": r.end_incl,
                "versionEndExcluding": r.end_excl,
                "conditional": r.has_conditions,
                "outcome": outcome.value,
                "why": why,
            }
        )
        (conditional if r.has_conditions else plain).add(outcome)

    strong_identity = method == "cpe_verified"
    strong_version = sw.source == SoftwareSource.AUDITOR_VERIFIED
    if Outcome.AFFECTED in plain:
        if strong_identity and strong_version:
            return MatchDecision(
                MatchClass.CONFIRMED_MATCH,
                "high",
                method,
                evaluations,
                "verified_cpe_and_version_in_range",
            )
        return MatchDecision(
            MatchClass.POTENTIAL_MATCH,
            "medium",
            method,
            evaluations,
            "version_in_range_identity_or_version_not_verified",
        )
    if Outcome.UNDETERMINED in plain:
        return MatchDecision(
            MatchClass.VERSION_AMBIGUOUS, "low", method, evaluations, "version_not_comparable"
        )
    if conditional & {Outcome.AFFECTED, Outcome.UNDETERMINED}:
        return MatchDecision(
            MatchClass.REQUIRES_REVIEW, "low", method, evaluations, "configuration_has_conditions"
        )
    return MatchDecision(
        MatchClass.NOT_AFFECTED,
        "high" if strong_version else "medium",
        method,
        evaluations,
        "version_outside_ranges",
    )


def _classify_distribution(
    sw: SoftwareView, candidates: Sequence[RangeView], method: str
) -> MatchDecision:
    """Rule /2: distribution package (see module docstring)."""
    rule = DISTRO_RULE_VERSION
    upstream = upstream_version(sw.version)
    if upstream is None:
        return MatchDecision(
            MatchClass.INSUFFICIENT_EVIDENCE, "low", method, reason="no_version", rule_version=rule
        )
    evaluations: list[dict[str, Any]] = []
    plain: set[Outcome] = set()
    conditional: set[Outcome] = set()
    for r in candidates:
        outcome, why = evaluate_range(upstream, r)
        evaluations.append(
            {
                "criteria": r.criteria,
                "versionStartIncluding": r.start_incl,
                "versionStartExcluding": r.start_excl,
                "versionEndIncluding": r.end_incl,
                "versionEndExcluding": r.end_excl,
                "conditional": r.has_conditions,
                "distribution_version": sw.version,
                "upstream_version": upstream,
                "package_manager": sw.package_manager,
                "outcome": outcome.value,
                "why": why,
            }
        )
        (conditional if r.has_conditions else plain).add(outcome)
    if plain & {Outcome.AFFECTED, Outcome.UNDETERMINED}:
        return MatchDecision(
            MatchClass.VERSION_AMBIGUOUS,
            "low",
            method,
            evaluations,
            "distribution_version_backport_possible",
            rule,
        )
    if conditional & {Outcome.AFFECTED, Outcome.UNDETERMINED}:
        return MatchDecision(
            MatchClass.REQUIRES_REVIEW,
            "low",
            method,
            evaluations,
            "configuration_has_conditions",
            rule,
        )
    return MatchDecision(
        MatchClass.NOT_AFFECTED,
        "medium",
        method,
        evaluations,
        "upstream_version_outside_ranges",
        rule,
    )
