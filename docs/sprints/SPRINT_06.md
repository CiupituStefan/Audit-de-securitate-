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
  version re-renders to the same bytes. A test pins the HTML hash of a fixed snapshot.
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

## 4. Status

Filled in at the end of the sprint (§5–§8 below).
