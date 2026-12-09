# Sprint 02 — Audit management, scope authorization and asset inventory

Date: 2026-12-09 · Version 0.2.0 · Migration `0002`

## Scope delivered

| Area | Delivered | Tested by |
|---|---|---|
| Provider ↔ client links | Created only by platform admins; audits can exist only between linked organisations (composite FK) | `test_audits.py`, e2e setup |
| Audits | Create, edit, list (search, status/org/lead filters, pagination), details, history, progress indicator, lead auditor, audited organisation, dates | pytest + e2e |
| Status machine | DRAFT → PENDING_APPROVAL → APPROVED → IN_PROGRESS → EVIDENCE_COLLECTION → REVIEW → COMPLETED, CANCELLED (reason required); preconditions (scope, valid authorization) enforced by the API; denied attempts logged | pytest + e2e |
| Scope | Versioned; objectives, systems, infrastructure, locations, networks (CIDR), domains/subdomains, cloud services, exclusions, limitations, methodology, frameworks; submit → client approve/reject; previous approved version superseded; four-eyes rule | pytest + e2e |
| Authorizations | Client signatory, responsible auditor, issue date, validity window, authorized assets, operational restrictions, notes; bound to an approved scope version; versioned document uploads; client approval (not by the creator); revocation; computed expiry | pytest + e2e |
| Uploads | PDF/PNG/JPEG detected by content, ≤ 10 MB, active PDF content rejected, sanitized filenames, SHA-256, server-side keys; local or S3 storage; safe download headers | pytest + e2e; S3 smoke test against SeaweedFS |
| Asset inventory | 10 types, all requested fields, environment, criticality, owner, audit association, source (declared by client / documented by auditor), verification (provider-only, who/when/how, reset on technical changes) | pytest + e2e |
| Active-testing gate | `require_active_testing_allowed()` and `GET /audits/{id}/active-testing-eligibility`. **No scanner implemented** (`scanners_available: false` in the API and stated in the UI) | pytest + e2e |
| Web UI | "Auditurile mele", "Creare audit", "Detalii audit", "Domeniu audit", "Autorizări", audit assets tab, "Inventar active"; real loading/empty/error states; ro (default) and en | Playwright, vitest i18n parity |

## Security verification

- **Tenant isolation:** unrelated organisations get 404 on every audit, scope,
  authorization, document and asset endpoint (pytest), and the "not found" page in the UI
  (e2e). Composite foreign keys reject cross-tenant asset/audit/authorization references
  even if application code were wrong (tested by inserting directly through the ORM).
- **Permissions on every operation**, resolved server-side. The UI hides actions only as a
  convenience; tests call the API directly to prove refusal.
- **Side separation and four-eyes rule** tested: providers cannot approve, clients cannot
  manage, nobody approves their own submission/authorization, platform admins are
  read-only on audits.
- **No privilege self-assignment:** role management is unchanged from Sprint 01; links
  between organisations require a platform admin.
- **Audit log:** every write and every denial is recorded; per-audit history excludes IP
  addresses.

## Tests and results (all run in this sprint)

| Suite | Result |
|---|---|
| pytest (API, real PostgreSQL) | 79 passed (24 new), coverage 92 % |
| ruff check / ruff format --check / mypy (strict) | clean |
| alembic upgrade → check → downgrade base → upgrade | no drift, reversible |
| ESLint / TypeScript | clean |
| Vitest | 22 passed (5 new) |
| Playwright (full stack) | 13 passed (6 new workflow tests; Sprint 01 tests unchanged except one updated assertion, below) |
| Next.js production build | OK |
| Docker Compose config | valid; S3 storage smoke-tested against SeaweedFS 4.57 |

**Changed existing test:** `tests/e2e/auth.spec.ts` asserted the auditor dashboard text
"Gestionarea proiectelor de audit nu este încă disponibilă". That statement became false
with this sprint, so the assertion now checks the real empty state shown when the
provider has no audits. The rest of the test (MFA, KPIs, security log) is unchanged.

## Known limitations

- No automated scanners (by design for this sprint). The gate compares declared
  networks/domains syntactically; it does not prove ownership of IP ranges or domains.
- Uploaded documents are not malware-scanned; object-storage encryption and retention are
  not configured.
- The S3 storage path is verified by a manual smoke test, not by the automated suite
  (unit coverage of `services/storage.py` is 57 %).
- No team assignment beyond the lead auditor, no milestones/timeline, no notifications on
  approvals.
- Provider ↔ client links have no admin UI yet (API only).
- Audit references use a per-year counter with retry on conflict; gaps are possible.
- Rate limiting still covers authentication only.
