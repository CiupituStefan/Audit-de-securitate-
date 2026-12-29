# Report templates (Sprint 06)

Templates live in `apps/api/app/services/reports/templates.py` as
`TEMPLATES[(key, version)]`. A template is a list of sections. Some of them are
**mandatory** and cannot be removed when a version is generated.

Templates are **append-only**. Any change to what a template produces must be added as
a new version number (`executive@2`, …), so that a stored version keeps re-rendering to
the same bytes (`GET …/verify` → `reproducible`). The labels are in
`app/services/reports/i18n.py`, in Romanian and English.

## Common sections

| Key | Content |
|---|---|
| `identification` | **Document control**: report id, title, kind, language, version number, version id, previous version, reason, template `key@version`, risk model version, generation time and author, snapshot SHA-256, approver and approval time (final versions only), status (DRAFT/FINAL), audited organisation, audit, auditing firm. |
| `scope` | Approved scope (version, frameworks, objectives, exclusions) and authorizations (version, status, validity, approver). |
| `limitations` / `tech_limitations` | Generated limitations plus the auditor's note (see below). |
| `conclusion` | The auditor's conclusion. If it is empty, the report says that no conclusion has been recorded. It never generates one. |
| `annex` | Evidence annex (template D). |
| `documents` | Referenced documents: metadata, SHA-256 and antivirus status only. Content is never embedded. |

Generated limitations (`limitation_items` in `templates.py`):

- always: the absence of a finding does not demonstrate the absence of
  vulnerabilities; the internal risk model is not statistically calibrated; risk
  exceptions do not reduce the internal score;
- each feed (NVD, KEV, EPSS) that is stale or was never synchronised;
- the number of vulnerabilities with a stale or missing EPSS score;
- software packages without a CPE mapping ("not correlated", never "not affected"),
  with the map version;
- the number of items still unconfirmed;
- technical templates only: the number of evidence items with an incomplete outcome;
- every compliance framework whose catalogue is INCOMPLETE, with the reason;
- the limitations and exclusions of the approved scope;
- the auditor's own limitations note.

The statement that the report is not a certification or a legal opinion is in the
`interpretation` section of the compliance template, which is mandatory.

## A. Executive (`executive@1`)

| Section | Mandatory | Content |
|---|---|---|
| identification | yes | as above |
| scope | | |
| summary | | human executive summary; "not provided" if empty |
| overall | yes | the overall risk derived from confirmed items only, with the method and the model version; INSUFFICIENT_DATA when nothing is assessed |
| critical | | confirmed items with critical or high internal risk |
| deficiencies | | confirmed findings and vulnerabilities, ordered by risk |
| recommendations | | the auditor's recommendations, plus remediation status |
| limitations | yes | |
| conclusion | yes | |
| annex | | |

## B. Technical (`technical@1`)

| Section | Mandatory | Content |
|---|---|---|
| identification | yes | |
| scope | | |
| assets | | assets in scope, criticality, ownership-verification state, inventory collection status and CPE mapping coverage |
| methods | | technical tasks: profile, operation, scanner and version, start and end time, status |
| results | | **confirmed** findings: severity, status, asset, the evidence that supports each one |
| vulns | | confirmed CVE matches. Separate columns for **CVSS** (NVD base score and version, or UNKNOWN), **EPSS** (FIRST score and date, flagged stale), the **internal risk** (level, score, model version) and KEV, under a note that the three are not comparable. Below the table is the decision history of each match |
| unconfirmed | yes | DETECTED / NEEDS_REVIEW findings and POTENTIAL_MATCH / VERSION_AMBIGUOUS / REQUIRES_REVIEW matches, with the auditor decision when one exists |
| false_positives | | rejected findings and matches, with the justification |
| evidence | | evidence per finding |
| tech_recommendations | | |
| remediation | | remediation plans and retests; risk exceptions with kind, status and validity, next to the **unchanged** internal risk |
| tech_limitations | yes | |
| conclusion | | |
| annex, documents | | |

## C. Compliance (`compliance@1`)

| Section | Mandatory | Content |
|---|---|---|
| identification | yes | |
| scope | | |
| frameworks | yes | the frameworks in the approved scope, with catalog version, framework version, source, **completeness** (COMPLETE/INCOMPLETE) and notes |
| controls | | the latest assessment per control: status, justification, linked evidence and findings, assessor, time; controls never assessed are listed as NOT_ASSESSED |
| compliance_deficiencies | | NON_COMPLIANT, PARTIALLY_COMPLIANT and INSUFFICIENT_EVIDENCE controls |
| compliance_recommendations | | |
| not_applicable | | controls declared not applicable, with the justification |
| interpretation | yes | fixed statement: the assessment is the auditor's evaluation and not an ISO certification, a legal opinion or a statement of GDPR or NIS2 compliance; frameworks that need human or legal interpretation are named |
| limitations | yes | |
| conclusion, annex | | |

Statuses: COMPLIANT, PARTIALLY_COMPLIANT, NON_COMPLIANT, NOT_ASSESSED,
NOT_APPLICABLE, INSUFFICIENT_EVIDENCE.

- NOT_APPLICABLE ⇔ `applicable = false`. A database CHECK enforces this.
- A justification is required for every assessment.
- Referenced evidence and findings must belong to the same audit.

## D. Evidence annex (`evidence_annex@1`)

There is one row per evidence item, with these columns:

- id;
- type (check type and target);
- asset, audit reference, collection time;
- source (provenance);
- **SHA-256**;
- tool and version;
- collector (profile, task and agent, when an agent collected it);
- verification (validation state, reviewer and auditor decision);
- linked findings.

Long tables are split across PDF pages and the header row repeats. A test checks a
400-row annex in RO and EN.

## Rendering

- **HTML**: one self-contained file with no scripts. Every value is escaped
  (`SandboxedEnvironment(autoescape=True)`). User text is always data, never template
  source.
- **PDF** (reportlab, DejaVu fonts for Romanian diacritics ăâîșț):
  - a cover with the DRAFT or FINAL marking, and a table of contents;
  - a header with the report id and version, and a footer with "page X of Y";
  - a diagonal DRAFT/CIORNĂ watermark on draft renders;
  - generic metadata (title "CYBERAUDIT PRO report", no client or person names);
  - `invariant=1`, so the same input gives the same bytes.
- Draft renders are never stored. Final renders are stored once, at approval.

### Sprint 06.1: asynchronous rendering and PDF/A-2b

- Rendering runs in a worker, in a child process with memory, CPU and time limits (see
  `docs/REPORTING_ARCHITECTURE.md` §10).
- **Draft previews** are render jobs, kept for `CA_REPORT_DRAFT_TTL_MINUTES` and then
  purged. They stay watermarked and are never final.
- **Final PDFs** (approval) are produced as **PDF/A-2b** (ISO 19005-2, level B), profile
  `pdfa-2b/1`:
  - every font is embedded as a TrueType subset (DejaVu Sans), with ToUnicode maps;
  - the canvas default font and the table and TOC styles use the embedded font, so no
    standard-14 font (Helvetica) is ever referenced;
  - an sRGB ICC OutputIntent is embedded (`app/services/reports/icc/`, SHA-256 checked
    in the tests);
  - XMP metadata carries `pdfaid:part=2`, `pdfaid:conformance=B`, the generic title,
    the language and dates equal to the Info dictionary;
  - the output is deterministic: the same snapshot gives the same bytes.
- Every final PDF is validated with **veraPDF** (flavour 2b) before approval completes:
  - the stored result is `artifact_validation`, with the validator version, failed
    rules and report hash;
  - a non-compliant PDF fails the approval job, and the version stays
    `REVIEWER_APPROVAL`.
- Versions approved before Sprint 06.1 keep their plain PDF and show no PDF/A profile.
  They were not re-rendered.
- **PDF/UA is not claimed.** The structure follows PDF/UA practice, but it was not
  validated (`pdf_ua: NOT_CLAIMED` in the stored result).
- **PDF/A is not a signature** and is never presented as one.
- Tests: `apps/api/tests/test_report_pdfa.py`. It runs veraPDF on a document of more
  than 10 pages with a 400-row annex and Romanian diacritics, and includes the negative
  cases (plain PDF → `pdfa.not_compliant`; missing validator →
  `pdfa.validator_unavailable`).

## Versions added since

| Template | Version | Sprint | Change |
|---|---|---|---|
| technical | 3 | 16 | section "Problems from earlier audits": what the client showed to the audit and whether the team found it fixed, not fixed or did not verify it. Without such problems the section says so |
| compliance | 5 | 17 | two sections: "What the conclusions rest on" (the sources of each conclusion, or "no source recorded") and "Earlier non-compliances" shown to the audit, with what the team found. Frameworks of the scope that were not assessed are named with the reason; each framework names its list, owner, version, licence and review |

Reports already generated keep the version they were made with.

## Adding or changing a template

1. Add a new `(key, version + 1)` entry. Never edit a released entry.
2. Point `CURRENT_TEMPLATE` at the new version. Existing versions keep the old one.
3. Add labels to both languages in `i18n.py`. `test_every_report_label_exists_in_both_languages`
   fails when a language is missing.
4. Extend `tests/test_reports.py`.
