# Evidence model in reports (Sprint 06)

A report never contains evidence that the platform did not record. Every item in a
report snapshot comes from a database row, keeps that row's id and status, and carries a
**category** derived only from that status. Nothing is inferred, and absent data stays
`null`, rendered as "—" or "UNKNOWN".

The source is `apps/api/app/services/reports/snapshot.py`. The snapshot schema version
is `SNAPSHOT_SCHEMA` in `app/core/reports.py`.

## 1. Item kinds

| Kind | Source table | Category rule |
|---|---|---|
| Technical evidence | `technical_evidence` | `REVIEWED` → confirmed; `REJECTED` → false_positive; otherwise (not reviewed) → unconfirmed |
| Finding | `technical_findings` | `CONFIRMED`, `REMEDIATION_IN_PROGRESS`, `RESOLVED` → confirmed; `REJECTED` → false_positive; `DETECTED`, `NEEDS_REVIEW`, `REOPENED` → unconfirmed |
| Vulnerability match | `vulnerability_matches` | confirmed only for statuses after human confirmation: `CONFIRMED`, `RISK_ASSESSED`, `REMEDIATION_*`, `READY_FOR_RETEST`, `RETESTED`, `CLOSED`. `FALSE_POSITIVE` → false_positive. `DETECTED`, `POTENTIAL_MATCH`, `VERSION_AMBIGUOUS`, `REQUIRES_REVIEW` and the rest → unconfirmed |
| Uploaded document | authorization documents and vulnerability documents of the audit | metadata only: kind, file name (escaped when rendered), content type, size, SHA-256, antivirus status, uploader, upload time, purged flag. **Content is never embedded** |
| Compliance assessment | `compliance_assessments` | the latest row per control. Controls with no row are listed as NOT_ASSESSED |

`test_categories_never_promote_unconfirmed_items` pins these rules.

## 2. Fields of an evidence item

Each item has:

- `id` and `type`;
- what was checked: `check_type`, `target`, `part`;
- the asset: `asset_id`, `asset`;
- provenance: `source`, `collected_at`, `received_at`;
- the tool: `scanner`, `scanner_version`;
- who collected it: `executor_id` (agent), `task_id`, `profile` (`key@version`);
- the result: `outcome` and `error_code`;
- integrity: `sha256` and `size_bytes`;
- verification: `validation`, `category`, `reviewed_by` (a name, never an e-mail),
  `reviewed_at`;
- `findings`: the findings this evidence supports.

Findings carry the reverse link (`evidence`), so a report can go from finding to
evidence and from evidence to finding. Vulnerability matches carry their full decision
history (`history`: from, to, by, at, note), taken from the append-only table
`vulnerability_match_events`.

## 3. Auditor decisions inside a report version

The auditor records, per version, a decision on each item: `CONFIRM`, `REJECT` or
`INSUFFICIENT_EVIDENCE`.

- A decision needs a justification of at least 10 characters (enforced by the database
  CHECK).
- It records `source_status`, the item's status (or, for evidence, its validation
  state) at the moment of the decision.
- `CONFIRM` is refused (`report.confirm_requires_source_confirmation`) unless the source item is
  already confirmed in its own workflow. **A report never confirms anything
  automatically**: a DETECTED finding or a POTENTIAL_MATCH stays unconfirmed until the
  finding or the match workflow confirms it.
- `REJECT` moves an item out of the confirmed sections of this version only. The
  source item does not change.
- `INSUFFICIENT_EVIDENCE` keeps the item in the "unconfirmed / insufficient evidence"
  section.
- Decisions are append-only. The latest decision per item counts, and earlier ones stay
  in the history.
- Decisions can be recorded only while the version is `DRAFT` or `AUDITOR_REVIEW`. A
  database insert trigger enforces this.
- Every unconfirmed item needs a decision before the review can be completed.

## 4. What reports say about missing evidence

- "No finding" is never "no vulnerability": every limitations section says so.
- Evidence with an incomplete outcome (timeout, error, partial) is counted in the
  technical limitations.
- Software packages without a CPE mapping are counted as "not correlated", never as
  "not affected".
- Stale or never-synced feeds and stale EPSS scores are listed.
- Compliance controls without an assessment are NOT_ASSESSED. A control without
  sufficient evidence is INSUFFICIENT_EVIDENCE, never COMPLIANT.

## 5. Integrity and reproducibility

- The snapshot is canonical JSON (sorted keys and lists, UTF-8, no whitespace), stored
  as TEXT. A database CHECK recomputes its SHA-256 on every write, so a tampered
  snapshot is refused (`test_snapshot_tamper_is_rejected_by_hash_check`).
- Final HTML and PDF are rendered once from that snapshot and stored with their
  SHA-256. `GET …/verify` re-renders them and compares the bytes.
- Evidence hashes are copied from the evidence rows, which Sprint 04 computes at
  ingestion. The report does not recompute the hash of the raw evidence payload. A
  mismatch would be detected when the evidence itself is read.

## 6. Personal data

- Snapshots copy the display names of the people who decided, reviewed or approved
  something. They never copy e-mail addresses, credentials or secrets.
- PDF metadata is generic.
- Generation logs record ids, statuses and hashes only, never report text or names.
  `test_generation_logs_carry_no_report_content` covers this.

## 7. Compliance catalogues: provenance and licence (Sprint 06.1, R25)

A compliance assessment refers to a control **of a specific catalogue revision**
(`compliance_assessments.catalog_id`). Each catalogue in the database
(`compliance_catalogs`, append-only) records:

- framework, version, revision and `supersedes_id`;
- **content class**:
  - `OFFICIAL`: the publisher's own document;
  - `LICENSED`: licensed text, imported by one organisation;
  - `CLIENT_PROVIDED`;
  - `INTERNAL_MAPPING`;
  - `PLATFORM_GENERATED`;
- the organisation (NULL means global);
- the publisher, **licence** and **usage rights**;
- `text_included`;
- the source URL and the **SHA-256 of the retrieved source document**, with its
  retrieval time;
- import time and importer;
- language;
- `content_sha256` (the canonical hash of the catalogue content);
- completeness: `COMPLETE`, `PARTIAL` or `IDENTIFIERS_ONLY`.

The verification status is the latest `reviewed` event in `compliance_catalog_events`.
It is never stored in place.

### Global catalogues (bundle `app/services/compliance/official_catalogs.json`)

Checked against the official documents on 2026-12-11 with
`apps/api/infra/compliance/build_official_bundle.py`. Every control identifier and
English title was found in the source text. For GDPR and NIS2 the Romanian titles were
found in the Romanian Official Journal text, and the exact text of NIS2 Art. 21(2)(a)–(j)
was taken in English and Romanian.

| Framework | Version | Source (SHA-256 prefix) | Licence | Text | Status | Completeness |
|---|---|---|---|---|---|---|
| NIST CSF | 2.0 (NIST CSWP 29) | NIST PDF (`3c31f46f…`) | U.S. Government work, not subject to copyright | function and category titles | VERIFIED | PARTIAL (22 categories, no subcategories) |
| OWASP ASVS | 4.0.3 | OWASP PDF (`31f7755e…`) | CC BY-SA 4.0 | chapter titles | VERIFIED | PARTIAL (14 chapters) |
| OWASP Top 10 | 2021 | OWASP index (`ebb4e2df…`) | CC BY-SA 4.0 | titles | VERIFIED | COMPLETE (10) |
| GDPR | Regulation (EU) 2016/679, OJ L 119 | EUR-Lex/Cellar EN (`bd84e63f…`) and RO (`a78355b0…`) | © European Union, reuse authorised (Decision 2011/833/EU) | article titles EN/RO | VERIFIED | PARTIAL (10 selected articles) |
| NIS2 | Directive (EU) 2022/2555, OJ L 333 | EUR-Lex/Cellar EN (`20d29e9c…`) and RO (`bc8e4bd0…`) | © European Union, reuse authorised | Art. 21(2)(a)–(j) text EN/RO, other titles | VERIFIED | PARTIAL (11; no national transposition) |
| ISO/IEC 27001 | 2022, Annex A | not retrieved (licensed) | proprietary, © ISO/IEC, not reproduced | **identifiers only** | UNVERIFIED | IDENTIFIERS_ONLY (93) |
| ISO/IEC 27002 | 2022 | not retrieved (licensed) | proprietary, © ISO/IEC, not reproduced | **identifiers only** | UNVERIFIED | IDENTIFIERS_ONLY (93) |
| CIS Controls | 8.1 | not retrieved (licensed) | proprietary, © CIS, not reproduced | **identifiers only** | UNVERIFIED | IDENTIFIERS_ONLY (18) |

Notes:

- Newer editions exist and are **not** loaded: OWASP ASVS 5.0.0 (May 2025) and OWASP
  Top 10:2025. The builder records this.
- The bundle contains no title or text of ISO/IEC or CIS controls. The database refuses
  a title or text in any catalogue with `text_included = false`, and the loader refuses
  a bundle that carries one (`compliance.licensed_text`).

### Organisation catalogues

`POST /organizations/{org}/compliance/catalogs` (ORG_ADMIN or CLIENT_ADMIN) imports:

- **`LICENSED`** catalogues, for example the full ISO/IEC 27002 text. These require a
  licence attestation of at least 20 characters, stating who holds the licence and on
  what terms;
- **`CLIENT_PROVIDED`** catalogues.

Rules:

- Both are visible only to that organisation, never to another tenant or to the global
  list.
- Both start `UNVERIFIED`.
- Review is a separate event, by the organisation admin or by a platform admin for
  global catalogues. `VERIFIED` requires a recorded source hash, and every review
  requires a note.

### Mappings and assessments

- `compliance_mappings` links controls of two catalogue revisions. A mapping always
  carries `requires_interpretation: true`: it is a hint for the auditor, not an
  equivalence.
- No compliance status is ever computed automatically. Every assessment is a human
  decision with a justification, and the report says so.
