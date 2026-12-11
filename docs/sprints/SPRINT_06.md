# Sprint 06 — Audit Reporting, Evidence Consolidation & Human Approval

Branch `claude/awesome-feynman-8tq4ej`. Builds on Sprint 05.2 (`568a0c7`).
Sprint 07 was not started. **The product is not production-ready.**

Legend:

- **PASS**: implemented and covered by automated tests that were run.
- **INCOMPLETE**: partially implemented; the limit is stated.
- **NOT IMPLEMENTED**.
- **NOT EXECUTED**: exists but was not run.

## 0. Inspection (before implementation)

Git state: branch `claude/awesome-feynman-8tq4ej`, head `568a0c7`, clean tree.

What already exists and is reused:

| Concern | Existing implementation | Reuse in Sprint 06 |
|---|---|---|
| Audit completion | `AuditStatus` … `REVIEW → COMPLETED`; `COMPLETED` needs `audit:review` (`services/audits.py`) | report approval requires the audit in `REVIEW` or `COMPLETED`; audit transitions unchanged |
| Four-eyes (engagement) | `AuditAccess.can(AUDIT_REVIEW)`: only a team `reviewer`, never the audit's lead auditor (`services/engagement_access.py`) | the report approver needs the same `audit:review`, and must also differ from the version author, every editor and the auditor who did the review (service + database CHECK) |
| Four-eyes (client side) | scope and authorization approval only from the client side; exceptions: approver ≠ requester (database CHECK `four_eyes`) | unchanged |
| Tenant isolation | `load_audit_access` (404 for unrelated users); client-only / provider-only permissions; revoked links are read-only | every report endpoint goes through `load_audit_access` |
| Documents and evidence | `DocumentStore` (per-organisation prefix, envelope encryption, SHA-256 check on read); antivirus status on uploads; `TechnicalEvidence` with SHA-256, scanner version, provenance and review state | the snapshot records metadata and hashes only; uploaded files are never embedded in a report; final artifacts are stored with the same `DocumentStore` (new area `reports`) |
| Findings and vulnerabilities | `TechnicalFinding` (DETECTED…; human review transitions); `VulnerabilityMatch` (match class, status, decision history in `vulnerability_match_events`), CVSS metrics, EPSS history, risk assessments (append-only), exceptions, remediation, retests | read as-is into the snapshot; the report never changes their status |
| Append-only history | DB triggers: `audit_events`, `risk_assessments`, `vulnerability_match_events`, `vulnerability_epss_scores` (`vuln_append_only_guard`) | the same function guards the new history tables; a dedicated trigger enforces the report-version state machine |
| Frameworks | `Framework` enum on the scope (`iso_27001`, `nist_csf`, …) | the approved scope decides which frameworks apply |
| Report engine / versions / signature | **none** | built in this sprint |

## 1. Architecture

```
snapshot builder ──► canonical JSON snapshot (sha256) ──► stored, immutable
        (DB read, deterministic)                                  │
                                                                  ▼
template (key@version) ─► document model (blocks) ─► HTML renderer (escaped, no scripts)
  + human text                                     └► PDF renderer (reportlab, invariant)
  + auditor decisions
```

- **Snapshot**: `services/reports/snapshot.py` reads the audit, the approved scope,
  authorizations, assets, document metadata, technical evidence, findings,
  vulnerability matches (with CVSS, EPSS, risk assessment, exceptions, remediation,
  retests and decision history), feed freshness, CPE-mapping coverage and compliance
  assessments. It sorts every list by a stable key and serialises to canonical JSON;
  the SHA-256 of that JSON is the dataset identifier. Later CVE, EPSS or model updates
  never change a stored snapshot.
- **Templates**: `services/reports/templates.py`. Each template has a key and an
  integer version: `executive`, `technical`, `compliance` and `evidence_annex`, all at
  version 1. Templates are append-only: a template change is a new version, so a stored
  version re-renders to the same bytes. `GET …/verify` re-renders a final version and
  compares the bytes with the stored hashes, and a test checks that the PDF is
  byte-for-byte reproducible in RO and EN.
- **Rendering**:
  - HTML: Jinja2 `SandboxedEnvironment` with autoescape. User text is data, never
    template source.
  - PDF: reportlab with the bundled DejaVu fonts (Romanian diacritics). Invariant mode
    makes it deterministic. It has a table of contents, page X of Y, header and footer
    with report id and version, a DRAFT watermark or FINAL marking, and tables that
    split across pages. The metadata is generic: no client or person names.
- **Workflow** (per version):

  ```
  DRAFT → AUDITOR_REVIEW → REVIEWER_APPROVAL → APPROVED → SIGNATURE_PENDING → SIGNED → PUBLISHED
                                                   └──────── SIGNATURE_FAILED ◄──┘
  ```

  - Return paths: `AUDITOR_REVIEW → DRAFT` and `REVIEWER_APPROVAL → DRAFT`.
  - `SIGNATURE_FAILED → SIGNATURE_PENDING` (retry).
  - A new version marks the previous one `SUPERSEDED` if it was still in work, or
    `INVALIDATED` if it was approved but not signed.
  - SIGNED and PUBLISHED versions never change. A correction is a new version that
    references them.
  - The transitions are enforced by the service and again by a database trigger.
- **Auditor decisions** on report items (findings, matches, evidence): `CONFIRM`,
  `REJECT` or `INSUFFICIENT_EVIDENCE`, each with a justification, append-only.
  - `CONFIRM` is refused when the source item is not confirmed in its own workflow. No
    automatic confirmation: DETECTED, POTENTIAL_MATCH and VERSION_AMBIGUOUS stay
    unconfirmed.
  - Every unconfirmed item needs a decision before the version leaves AUDITOR_REVIEW.
- **Signature**: a `SignatureProvider` interface.
  - The only implementation is `sandbox`, an Ed25519 signature over the artifact
    SHA-256 with a per-process test key, labelled `qualified: false` and
    `legal_effect: none`. It is refused in production.
  - No signature image is embedded and no certificate is presented as qualified.
  - A real eIDAS provider: **INCOMPLETE**.
- **Compliance**: a versioned control catalogue (`compliance_catalog.json`) and
  append-only assessments per audit and control.
  - Statuses: COMPLIANT, PARTIALLY_COMPLIANT, NON_COMPLIANT, NOT_ASSESSED,
    NOT_APPLICABLE, INSUFFICIENT_EVIDENCE.
  - Applicability comes from the approved scope.
  - Licensed standards (ISO/IEC 27001/27002, CIS Controls) list identifiers only and
    are marked INCOMPLETE, because their text is not reproduced.
  - Legal frameworks (GDPR, NIS2) are marked as needing human interpretation.
  - No certification or legal-compliance statement is ever generated.

## 2. Data model (migration `0008`)

The tables are `reports`, `report_versions`, `report_version_events`,
`report_item_decisions`, `report_signatures` and `compliance_assessments`. Details
are in `docs/DATABASE.md`.

- The snapshot is stored as TEXT, so the exact bytes are kept. A CHECK constraint
  recomputes its SHA-256 in PostgreSQL.
- Insert guards are one PL/pgSQL function per table (`report_item_decisions_insert_guard`,
  `report_signatures_insert_guard`). PL/pgSQL does not short-circuit, so one shared
  function could not read `NEW.status` on a table that has no such column.

## 3. Rules carried from Sprint 05

- CVSS, EPSS and the internal risk score are shown in separate columns, with their
  sources.
- UNKNOWN and INSUFFICIENT_DATA are shown as such.
- A POTENTIAL_MATCH is never listed as confirmed, and VERSION_AMBIGUOUS needs a human
  decision.
- An exception never lowers the score. It is shown next to the score.
- Stale EPSS data is flagged.
- Unmapped packages are counted in the limitations.
- "No finding" is never presented as "no vulnerability".

## 4. Status per requirement

| § | Requirement | Status | Notes and tests |
|---|---|---|---|
| 1A | Executive template | **PASS** | `executive@1`: all requested sections (`test_full_workflow_to_publication`, `test_unknown_section_rejected_and_mandatory_kept`) |
| 1B | Technical template | **PASS** | `technical@1`: CVSS, EPSS and internal score in separate columns; unconfirmed items and false positives in their own sections (`test_draft_render_is_marked_and_english`, e2e) |
| 1C | Compliance template | **PASS** (template) / **INCOMPLETE** (catalogue) | the template is complete. The catalogue lists identifiers only for licensed standards, and NIST CSF, ASVS, GDPR and NIS2 are partial (R25) |
| 1D | Evidence annex | **PASS** | every requested column (`test_evidence_annex_shows_provenance`, 400-row test) |
| 2 | Sprint 05 rules | **PASS** | categories derived only from source status (`test_categories_never_promote_unconfirmed_items`). CONFIRM refused on unconfirmed items. UNKNOWN and INSUFFICIENT_DATA shown. Stale EPSS and unmapped CPE listed in the limitations. Exceptions shown next to the unchanged risk. Decision history kept |
| 3 | Compliance frameworks and statuses | **PASS** / **INCOMPLETE** | six statuses, applicability from the approved scope, references validated, append-only history (`test_compliance_assessment_rules`, `test_catalog_endpoint`). Catalogue completeness: R25 |
| 4 | Workflow, four-eyes, immutability | **PASS** | service and database (`test_four_eyes_*`, `test_db_four_eyes_constraint`, `test_change_after_approval_invalidates_unsigned_version`, `test_published_version_is_immutable_in_db`, `test_db_refuses_skipping_review_and_fake_signature`, `test_truncate_blocked`) |
| 5 | Version metadata and reproducibility | **PASS** | metadata in the row and in "Document control". `verify` → `reproducible: true` (`test_full_workflow_to_publication`). The snapshot is never recalculated (`test_snapshot_is_never_recalculated`) |
| 6 | PDF/HTML | **PASS** | TOC, page X of Y, header and footer, id and version, DRAFT/FINAL, RO/EN, diacritics, long tables, annexes (`test_large_annex_malicious_filenames_and_determinism`). Not validated as PDF/A or PDF/UA (R29) |
| 7 | Signature | **INCOMPLETE** | interface plus the `sandbox` provider (tests only, refused in production, `qualified: false`). Separate states APPROVED, SIGNATURE_PENDING, SIGNED, SIGNATURE_FAILED (`test_signature_unavailable_without_provider`, `test_failed_signature_is_a_separate_state`, `test_sandbox_signature_refused_outside_test`). **No qualified provider**, so publication is impossible in production (R24) |
| 8 | Web pages and dashboard RO/EN | **PASS** | generation, preview (sandboxed iframe), sections, texts, decisions, approval, history, verification, PDF download, signature status, compliance page, dashboard. The client sees only published versions (`reports.spec.ts`, 10 tests) |
| 9 | Security tests | **PASS** | tenant 404, ids from other audits, revocation, client 403, XSS and template injection, PDF metadata, logs, four-eyes, direct SQL, TRUNCATE, snapshot tampering, fake signature |
| 10 | Tests and docs | **PASS** | this file, `REPORTING_ARCHITECTURE.md`, `REPORT_TEMPLATES.md`, `EVIDENCE_MODEL.md`, `RISK_REGISTER.md` (R24–R29), `API.md`, `DATABASE.md`, `SECURITY.md`, `CHANGELOG.md` |

Module catalogue (controlled update):

- "Compliance" and "Reports" move from planned to **limited**;
- "Electronic signature" stays **planned**, because no qualified provider is integrated.

## 5. Test results (local, 2026-12-11)

| Suite | Result |
|---|---|
| API `pytest` (full) | 496 passed, 9 skipped (opt-in S3, VM and live-feed tests) |
| API `tests/test_reports.py` | 44 passed |
| Agent `pytest` | 131 passed, 8 skipped (opt-in ZAP and live tests); the agent was not changed |
| API `ruff check`, `ruff format --check`, `mypy app` | clean |
| Alembic `downgrade 0007 → upgrade head → check` (separate database) | clean |
| Web `tsc --noEmit`, `eslint src tests` | clean |
| Web `vitest` | 28 passed |
| Web Playwright e2e (full, production build) | 48 passed (38 earlier + 10 new) |

CI on `0f833bb`: API, Agent, Web and the Docker image build passed. E2E: 47 passed and
1 failed (`auth.spec.ts`, MFA enrolment). The cause was a race in the test: it navigated
to the login page while the asynchronous sign-out redirect was still pending. The test
now waits for the redirect, as the other sign-out step in the same file already did. No
test was skipped or disabled.

## 6. Checks not run

- The Docker image was not rebuilt locally because no Docker daemon was available.
  `COPY app ./app` includes the fonts and the catalogue, which are tracked by git and
  not excluded by `.dockerignore`. CI builds the images.
- No qualified signature integration (none is available). No PDF/A or PDF/UA
  validation.
- No parallel load test of concurrent approvals or generations (R28).
- No review of the catalogue against licensed copies of ISO/IEC or CIS (R25).

## 7. Limits and residual risks

R24–R29 in `docs/RISK_REGISTER.md`. The product is **not production-ready**, and
Sprint 07 was not started.
