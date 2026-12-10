# Risk scoring methodology — `cyberaudit-risk/1`, model version 1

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

- The weights are expert defaults chosen for this platform, not calibrated on loss data.
- Exposure and business impact are declared by the client and/or auditor; the model
  cannot verify them.
- EPSS is a probability of exploitation activity in the next 30 days for the CVE in
  general, not for this asset.
- The score never replaces the auditor's judgement; it is shown next to CVSS, EPSS, KEV
  and confidence, never instead of them, and no automatic conclusion enters a report
  without the auditor's approval.
