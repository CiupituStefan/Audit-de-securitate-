# Risk scoring methodology — `cyberaudit-risk/1` (model 1) and `cyberaudit-risk/2` (model 2)

> **CVSS nu este același lucru cu riscul organizațional.**
> CVSS is not the same thing as organisational risk. The CVSS base score describes a
> vulnerability in general, for every installation in the world. The score described here
> estimates the risk of **one confirmed vulnerability on one asset of one organisation**.

This is an **internal CYBERAUDIT PRO model**. It is **not an international standard**,
it is not CVSS, FAIR, OWASP Risk Rating or any other published method, and it must not be
presented as such in a report. Its value is that it is *explainable*, *versioned* and
*reproducible*: every factor, weight and threshold below is visible to the auditor, stored
with each assessment, and covered by tests.

| Item | Value |
|---|---|
| Engine | `cyberaudit-risk/1` (`apps/api/app/services/vuln/risk.py`) |
| Model version | **1** (`risk_models.version = 1`, seeded by migration `0005`, id `5e0a0000-0000-4000-8000-000000000001`) |
| Configuration source | `apps/api/app/services/vuln/model_v1.py` (a literal copy is in the migration; a test checks they are identical) |
| Stored engine string | `cyberaudit-risk/1+model1` |
| Model version 2 (Sprint 05.1) | `cyberaudit-risk/2`, `risk_models.version = 2`, seeded **inactive** by migration `0006` from `apps/api/app/services/vuln/model_v2.py` — see §7 |

## 1. Inputs

| Input | Source | When missing |
|---|---|---|
| CVSS base score, version, validation | the CVE's selected metric as published by NVD (Primary v3.1 → v3.0 → v4.0 → Secondary → v2), validated against its vector (see VULNERABILITY_INTELLIGENCE.md §3) | level **UNKNOWN**, no score — never 0 |
| KEV listed, KEV due date | CISA KEV | `kev_status` missing (only if the catalogue was never synchronised) |
| EPSS probability | FIRST EPSS | `epss` missing |
| Exposure | asset business context (`internet_facing`, `internal`, `isolated`, `unknown`) | `exposure` missing |
| Business impact | asset `criticality` and the impact fields (operational, financial, availability, data sensitivity, confidentiality, integrity, continuity) | `business_impact` missing when every impact field is `unknown` |
| Compensating control | an **ACTIVE, approved** `compensating_control` exception on the match | factor 1 |
| Risk acceptance | an ACTIVE `risk_acceptance` exception | recorded in the justification; **does not lower the score** |
| Fix reference | NVD reference tagged `Patch` | informational only, `affects_score: false` |
| Correlation confidence | the match (`high` / `medium` / `low`) | — |
| Evidence age | days since the software version was observed/verified | confidence lowered |
| Feed age | days since EPSS / KEV were refreshed | confidence lowered |

## 2. Formula

```
score = min(10, cvss_base × threat × exposure × asset_impact × compensating)
```

rounded half-up to one decimal. The raw (unrounded, uncapped) product is stored in the
`result` factor so the auditor can see when the cap applied.

### Factors (model version 1)

| Factor | Rule | Value |
|---|---|---|
| threat | CVE listed in CISA KEV | **1.5** |
| | otherwise EPSS ≥ 0.5 | 1.3 |
| | otherwise EPSS ≥ 0.1 | 1.15 |
| | otherwise (or EPSS unknown) | 1.0 |
| exposure | internet_facing / internal / isolated / unknown | 1.2 / 1.0 / 0.8 / 1.0 |
| asset_impact | highest known value among criticality and impact fields: low / medium / high / critical / unknown | 0.8 / 1.0 / 1.15 / 1.3 / 1.0 |
| compensating | active approved compensating-control exception | 0.8 (else 1.0) |

An `unknown` value uses the neutral factor 1.0 **and** is counted as missing data; it is
never treated as "low".

### Levels

| Level | Score |
|---|---|
| CRITICAL | ≥ 9.0 |
| HIGH | ≥ 7.0 |
| MEDIUM | ≥ 4.0 |
| LOW | ≥ 0.1 |
| NONE | < 0.1 (only if the published CVSS base score is 0.0) |
| UNKNOWN | no usable CVSS (missing, invalid vector, version mismatch, unsupported version) |
| INSUFFICIENT_DATA | more than **2** of the context factors `exposure`, `business_impact`, `epss`, `kev_status` missing |

**KEV floor:** a CVE in CISA KEV is never rated below **HIGH**.

For INSUFFICIENT_DATA the stored score is empty; the would-be value is kept as
`provisional_score` in the preview and in the `result` factor, clearly labelled.

### Confidence (separate from the score)

Starts from the correlation confidence and is lowered one step (high → medium → low) for
each of: published score differs from the vector's computed score; only CVSS v2
available; evidence older than 180 days or of unknown age; EPSS or KEV data older than 7
days; two or more inputs missing. UNKNOWN and INSUFFICIENT_DATA always have `low`.

### Suggested remediation priority

| Priority | Condition | Due in |
|---|---|---|
| P1 | CRITICAL, or any CVE in KEV | 15 days (or the KEV due date if earlier and still in the future) |
| P2 | HIGH | 30 days |
| P3 | MEDIUM | 90 days |
| P4 | LOW or NONE | 180 days |
| UNSET | UNKNOWN / INSUFFICIENT_DATA | the auditor must choose |

This is a suggestion. The auditor may choose another priority only with a written
justification, which is stored with the remediation (`priority_basis`).

## 3. Worked examples (from the automated tests)

| Case | Inputs | Result |
|---|---|---|
| CVE-2021-41773 on an internet-facing, high-impact server | CVSS 9.8 (v3.1, valid), KEV, EPSS 0.944 | 9.8 × 1.5 × 1.2 × 1.15 = 20.28 → capped **10.0, CRITICAL**, P1 |
| Same CVE, exposure and impact unknown, EPSS missing | 3 context factors missing | **INSUFFICIENT_DATA**, provisional 10.0, priority UNSET |
| CVE without any CVSS metric | NVD status `Received` | **UNKNOWN**, no score |
| CVSS 5.3, internal, low impact, not in KEV, EPSS 0.02 | | 5.3 × 1.0 × 1.0 × 0.8 = 4.24 → **4.2, MEDIUM** |
| CVSS 5.0, in KEV, isolated, low impact | | 5.0 × 1.5 × 0.8 × 0.8 = 4.8 → MEDIUM, raised to **HIGH** by the KEV floor |

## 4. Storage and reproducibility

Each saved assessment (`risk_assessments`, append-only — a database trigger refuses
UPDATE/DELETE/TRUNCATE) stores: engine string, risk model version, all inputs, the list
of missing inputs, every factor, score, level, confidence, the justification as
translatable codes with parameters, the SHA-256 of the canonical inputs, the auditor's
note, author and UTC timestamp. Re-running `compute(inputs, config_of_that_version)`
returns the same result (tested). A newer assessment never modifies an older one.

## 5. Changing the model

Only a **platform administrator** can create a new version (`POST /admin/risk-models`);
the configuration is validated (factors 0.1–3, thresholds ordered, max score 10…) and
stored inactive with a mandatory rationale. Activating it (`POST
/admin/risk-models/{version}/activate`) affects future assessments only. Model rows are
immutable (database trigger; only the activation flag may change) and cannot be deleted.
Every change is in the audit log.

## 6. Limits

- The weights are expert defaults chosen for this platform, not calibrated on loss data
  (see §8: the Sprint 05.1 work is a **methodological validation**, not a calibration).
- Exposure and business impact are declared by the client and/or auditor; the model
  cannot verify them.
- EPSS is a probability of exploitation activity in the next 30 days for the CVE in
  general, not for this asset.
- The score never replaces the auditor's judgement; it is shown next to CVSS, EPSS, KEV
  and confidence, never instead of them, and no automatic conclusion enters a report
  without the auditor's approval.

## 7. Model version 2 — `cyberaudit-risk/2` (Sprint 05.1)

Model 2 was created because the methodological validation (§8) found four cases in which
model 1 treats an **uncertain input as if it were established**. It does **not** change
the formula, any weight, any threshold, the KEV floor or the priority table: there is no
outcome data that would justify re-weighting, and changing weights without data would be
arbitrary. Model 1 is kept unchanged; assessments already stored keep the engine and
model version they were computed with and are **never recalculated** (signed or not).

| v2 flag (in the stored configuration) | Behaviour | Scenario |
|---|---|---|
| `compensating_control_requires_verification` | an ACTIVE compensating-control exception lowers the score (factor 0.8) **only after an auditor verified the control** (`POST …/exceptions/{id}/control-verification`, provider side, never the requester). A control declared and approved by the client alone keeps factor 1.0 and the justification says why (`risk.compensating_not_verified`) | S09, S10 |
| `epss_stale_not_used` | an EPSS value older than `stale_feed_days.epss` (7 days) does not raise the threat factor and is counted as missing (`epss` in `missing`) | S11 |
| `require_organisational_context` | when **both** exposure and every business-impact field are unknown, no organisational score is produced: level **INSUFFICIENT_DATA**, score empty, `provisional_score` shown and labelled (`risk.no_organisational_context`) | S08 |
| `provisional_unless_confirmed` | a preview for a match whose status is not confirmed by an auditor (DETECTED, POTENTIAL_MATCH, REQUIRES_REVIEW…) is marked **provisional** and gets priority **UNSET** — the score is shown, no remediation priority is suggested | S04, S07, S13 |
| (always in v2) `saturated` | the result reports when the raw product exceeded 10 and was capped: scores at the cap are not ordered among themselves | S01, S02 |

The inputs `compensating_control_verified` and `match_status` are passed to the engine
only when the model configuration has the corresponding flags; they are left out of the
stored inputs and of `inputs_sha256` for model 1, so model 1 hashes are unchanged.

**Activation.** Model 2 is seeded inactive. Activating it is a platform-administrator
decision (`POST /admin/risk-models/2/activate`, audit-logged) and affects future
assessments only. Until then every assessment uses model 1, as in Sprint 05.

A correction of the v2 code itself (Sprint 05.1, before activation): the condition
`no_org_context` first also required the asset criticality to be unknown; criticality is
mandatory on every asset, so the condition could never be true. It now means "exposure
unknown **and** business impact unknown", as documented above.

## 8. Methodological validation (Sprint 05.1)

> **VALIDARE METODOLOGICĂ — nu calibrare statistică.** The models are **not calibrated**.
> No dataset of observed incidents or losses exists for this platform; the weights are
> expert judgement and are documented as such.

What was done: a versioned set of **13 scenarios** (`apps/api/app/services/vuln/
risk_scenarios.json`, version `risk-scenarios/1`) states, for typical and edge cases, the
inputs, the factors involved, the missing information, a written justification and the
**result a reviewer expects** for each model version. The inputs and justifications were
written by hand; the expected results were produced by the engine
(`apps/api/scripts/build_risk_scenarios.py`) and then **reviewed one by one** against the
justification — a result that contradicted the justification was treated as a finding
(this is how the four v2 changes and the dead `no_org_context` condition were found), not
silently accepted.

How it is enforced: `GET /api/v1/vulnerabilities/risk-model/validation` re-runs every
scenario against every stored model row and reports `matches` per scenario and version
(`activity: "methodological_validation"`, `calibrated: false`); the page
*Vulnerabilities → Risk model validation* shows it in RO/EN, with the limits below.
`apps/api/tests/test_vuln_risk_v2.py` fails if any result differs.

| ID | Scenario | v1 (expected = actual) | v2 (expected = actual) |
|---|---|---|---|
| S01 | Critical CVE on an internet-facing critical asset | CRITICAL 10.0, P1, conf. high | CRITICAL 10.0, P1, **saturated** |
| S02 | KEV-listed CVE on a critical internal asset | CRITICAL 10.0, P1, conf. medium | CRITICAL 10.0, P1, **saturated** |
| S03 | KEV-listed CVE on an isolated low-criticality asset | HIGH 7.2, P1 (KEV) | HIGH 7.2, P1 |
| S04 | High CVSS without version evidence | CRITICAL 9.8, P1, conf. low | CRITICAL 9.8, **provisional, UNSET** |
| S05 | Medium CVSS with very high EPSS, internet-facing | HIGH 8.3, P2 | HIGH 8.3, P2 |
| S06 | High CVSS with a published patch (patch does not lower the score) | CRITICAL 9.3, P1 | CRITICAL 9.3, P1 |
| S07 | Distribution package with a possible backport | HIGH 7.5, P2, conf. low | HIGH 7.5, **provisional, UNSET** |
| S08 | Unknown exposure and business impact (criticality label only) | HIGH 7.5, P2, conf. low | **INSUFFICIENT_DATA**, provisional 7.5, UNSET |
| S09 | Compensating control declared by the client, not verified | MEDIUM 6.0, P3 | **HIGH 7.5, P2** (control not counted) |
| S10 | Compensating control verified by an auditor | MEDIUM 6.0, P3 | MEDIUM 6.0, P3 |
| S11 | Outdated EPSS (60 days, very high) | CRITICAL 9.8, P1, conf. low | **HIGH 7.5, P2**, `epss` missing |
| S12 | Missing CVSS | UNKNOWN, no score, UNSET | UNKNOWN, no score, UNSET |
| S13 | Ambiguous correlation (non-comparable version) | HIGH 7.5, P2, conf. low | HIGH 7.5, **provisional, UNSET** |

All 26 results (13 × 2) match the reviewed expectations (test run of Sprint 05.1).

**Sprint 05.2 — reproducibility and languages.** The scenario titles, explanations and
missing-information lists exist in Romanian and English (`title`, `justification` and
`missing_information` are `{en, ro}` objects; the page shows the interface language).
The translation does not move any value: `tests/test_vuln_risk_v2.py` pins a SHA-256
digest of every scenario's id, inputs, factors and expected results
(`6ffec09c…5973a0`, identical before and after the translation) and checks that both
languages carry the same numbers, levels, priorities and codes. The 26 results were
re-run in Sprint 05.2 and still match. Model 1 stays active and model 2 inactive; no
stored assessment was recalculated. Missing data (S08, S12), stale EPSS (S11),
unverified controls (S09), unconfirmed matches (S04, S07, S13) and saturation (S01, S02)
are the scenarios that cover those cases.

**Limits of this validation** (also returned by the API as `risk.limit.*` codes):

1. not calibrated — no incident/loss data; scores order findings for review, they are not
   probabilities of compromise;
2. weights and thresholds are expert judgement;
3. exposure and business impact are declared by the client and not verified by the
   platform; declared controls count only after auditor verification (v2);
4. the cap at 10 removes ordering among the most severe findings (v2 reports it);
5. EPSS is a probability of exploitation activity for the CVE in general, not of
   compromise of this asset;
6. vulnerability chaining and attack paths are not modelled.

A future statistical calibration needs real engagement outcomes (confirmed exploitation,
incidents, remediation timelines) collected with consent; until then R18 stays **open**.

## 9. Distribution packages (matching rule `cpe-version-rule/2`)

Agent-collected packages (Sprint 05.1) carry **distribution** versions (`2.4.57-2`,
`1:3.0.11-1~deb12u2`, `3.0.7-27.el9`). Distributions backport security fixes without
changing the upstream version, so a textual comparison with NVD ranges would produce
false positives. Rule 2 therefore: derives the upstream part (epoch, Debian/RPM revision
and `+`/`~` suffixes removed) for display and comparison; an upstream version **inside**
an affected range gives **VERSION_AMBIGUOUS** (`distribution_version_backport_possible`)
— never CONFIRMED or POTENTIAL — and requires human review against the distribution's
security tracker; outside every range gives NOT_AFFECTED with confidence **medium**
(the package may still be affected through a distribution-specific patch set); a package
without a version gives INSUFFICIENT_EVIDENCE. Package names are mapped to CPE
vendor/product only through an explicit, versioned table (`distro-cpe-map/1`, 18
entries; `distro-cpe-map/2` since Sprint 05.2, every entry verified against public sources
— see `docs/VULNERABILITY_INTELLIGENCE.md`); an unmapped package is never matched by
name and never becomes NOT_AFFECTED. Assumption stated: a
distribution version equals its upstream version **only for display**, never as proof.

## 10. Comparison with FIRST's official CVSS v3.1 calculator (Sprint 05.2)

The CVSS v3.1 Base, Temporal and Environmental scores computed by the platform
(`app.services.vuln.cvss` for base scores, `app.services.vuln.cvss_context` for the
auditor's temporal/environmental context) were compared with **FIRST's own reference
JavaScript**, not with an implementation of ours.

| | |
|---|---|
| Reference | `https://www.first.org/cvss/calculator/cvsscalc31.js` (FIRST.ORG, BSD-3; changelog 2019-06-01 "Updates for CVSS version 3.1") |
| SHA-256 | `0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb` (39 814 bytes; server Last-Modified 2024-06-07) — identical in two downloads (Sprint 05.1 and 05.2) |
| Isolation | file refused unless the hash matches; evaluated in an **empty** `vm` context (no `require`, `process`, file system or network objects; checked); Node 22 permission model with read access to one directory only (writes refused: `ERR_ACCESS_DENIED`, checked) |
| Vectors | all **2 592** base combinations; **20** edge cases (all max/min, scope change with PR, explicit Not Defined, every modified metric overriding its base metric, temporal minimum multipliers); **20 000** random base + temporal + environmental vectors (seed 20261210) — 22 612 vectors |
| Rule | exact equality of the one-decimal values (the specification defines a single value per vector; no tolerance applied) |
| Result | **62 094 scores compared, 0 differences** (22 612 base, 16 905 temporal, 19 973 environmental, 2 604 library "all Not Defined" environmental values) |

One behaviour had to be understood, not tolerated: for a base-only vector with
**S:C**, FIRST's calculator reports an environmental score that can differ from the base
score (80 of the 2 592 base vectors), because the v3.1 environmental impact for a changed
scope uses `0.9731` and the exponent 13 (§7.3), unlike the base impact. The platform does
not report an environmental score when no environmental metric is set (it refuses such a
context calculation), so there is no product value to compare there; the underlying
library's own value was compared instead and matches in all 2 604 cases.

Negative controls: a perturbed result file gives 2 differences (exit 1); a modified copy
of the calculator is refused by hash. Reproduce with `apps/api/scripts/first_cvss31/`
(README); CI runs the same comparison on every push (job *API*, step "CVSS v3.1 against
FIRST's official calculator"). CVSS v3.0, v4.0 and v2 temporal/environmental remain
**INCOMPLETE** (refused by the platform).
