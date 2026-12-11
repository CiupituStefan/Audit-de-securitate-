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
