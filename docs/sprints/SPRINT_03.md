# Sprint 03 — Security hardening, platform administration and audit teams

Date: 2026-12-09 · Version 0.3.0 · Migration `0003`

## Scope delivered

| Module | Delivered | Tested by |
|---|---|---|
| M1 Antivirus | Encrypted quarantine → ClamAV (clamd INSTREAM) → clean storage. Fail closed: only `OK` is clean; infected = deleted + signature/engine/date recorded + notification; errors stay quarantined and are retried (beat) or rescanned manually. Download (410/409), authorization approval and IP attestation require `clean` | `test_documents_av.py` (12) against the test double **and** real ClamAV 1.4; e2e (EICAR upload) |
| M2 Storage | AES-256-GCM envelope encryption with key ids/rotation, `org/<id>/…` prefixes enforced by the store, SHA-256 verified on read, retention (`retain_until`, Object Lock option, daily purge), SSE option, Public Access Block for managed buckets, least-privilege IAM example, credentials as `SecretStr` | `test_documents_av.py`, `test_storage_s3.py` (5) against SeaweedFS 4.57 |
| M3 Rate limiting | Per-user and per-IP budgets for write, upload, download, admin, sensitive, recovery; 429 + `Retry-After` + audit event | `test_admin_teams.py` |
| M4 Administration | Platform console (organisations, links incl. revocation, users, history); member administration (roles, deactivation, invitations); password reset; no self-privilege, last-admin protection | `test_admin_teams.py` (21), e2e |
| M5 Audit teams | Six team roles with explicit permissions; lead synchronised from the audit; reviewer ≠ lead required for COMPLETED; nobody edits their own membership; revoked link → read-only | `test_admin_teams.py`, `test_audits.py`, e2e |
| M6 Notifications | 10 event kinds, in-app + email, preferences, `(user, dedupe_key)` uniqueness, actor excluded, expiry warnings by beat | `test_notifications_ownership.py` |
| M7 Proof of control | DNS TXT `_cyberaudit-challenge.<domain>` with unique 72 h token, exact match only, evidence per check, 90-day validity, subdomains covered; IP attestations with clean document + second-person confirmation, 365-day validity; gate check `asset_control_verified`. No scanning | `test_notifications_ownership.py` (15), `test_audits.py`, e2e |
| Web UI | Members, Administration, Team tab, Notifications (bell, page, preferences), Asset control, forgot/reset/invitation pages, scan badges/rescan, submit authorization; ro + en | Playwright, vitest i18n parity |

## Security verification

- **No file is trusted without a successful scan:** connection refused, timeouts, size
  limits, malformed replies and `disabled` all produce `error`; tests assert that such
  documents cannot be downloaded, approved or used as evidence.
- **No credentials in logs:** S3 keys and the storage key are `SecretStr`; tests use
  per-run credentials passed through the environment; CI masks the generated secret.
- **No self-privilege:** API tests call the endpoints directly as the affected user —
  changing own role/membership/team role/active state returns 403; `client_admin`
  cannot grant `org_admin`; the last admin and the last platform admin are protected.
- **Approvals cannot be bypassed from the frontend:** every permission (team role,
  reviewer ≠ lead, second confirmer, client-only approvals) is computed server-side per
  request; the UI only hides actions.
- **No duplicate notifications:** repeated operations produce one row per user
  (database unique constraint) and one email.
- **Domains are not verified just because they exist in DNS:** tests cover a domain with
  TXT records but none at the challenge name, a different TXT value, an expired token and a
  resolver failure — none verifies the domain.
- **No active scanning** of any kind was implemented. The gate remains the single
  decision point and now requires proof of control.

## Tests and results (all run in this sprint)

| Suite | Result |
|---|---|
| pytest with real ClamAV 1.4 + SeaweedFS 4.57 | **137 passed** (58 new), coverage 92 % |
| pytest with the clamd test double, no S3 | 132 passed, 5 skipped (S3 tests need `CA_TEST_S3_*`) |
| ruff check / ruff format --check / mypy (strict) | clean |
| alembic upgrade → check → downgrade 0002 → upgrade → check | no drift, reversible |
| ESLint / TypeScript | clean |
| Vitest | 22 passed |
| Playwright (full stack) | **18 passed** (5 new) with the test double and with real ClamAV |
| Next.js production build | OK |
| Docker Compose config | valid |
| API Docker image build | not buildable in the sandbox (Docker Hub 429); **built and smoke-tested in CI** (imports incl. `dns.resolver`) |
| **GitHub Actions** (run 48329308712, commit `71aab24`) | API 137 passed / 0 skipped (real ClamAV + SeaweedFS), migrations no drift; Web OK; Docker OK; Playwright 18 passed |

**CI repaired:** every CI run since Sprint 01 had failed in `actions/checkout@v4`
("couldn't find remote ref <sha>") because the repository uses SHA-256 object ids. The
workflow now clones with plain git (object format auto-detected) and checks out the pushed
ref; this is the first fully green run of the project.

### Existing tests changed (with reason)

- `test_audits.py::test_status_transitions_are_validated` — the lead auditor may no longer
  complete an audit (new four-eyes requirement). The test now asserts the refusal and
  completes the audit as a reviewer. Every other assertion is unchanged.
- `test_audits.py::test_active_testing_gate` — the gate has a new mandatory check. The test
  first asserts that the gate is closed for `asset_control_verified`, then proves control
  and expects the same results as before plus the new check in the failed set for the
  asset that has no proven identifier.
- `test_security_primitives.py` — the "secure production settings" fixture adds the two
  settings that became mandatory; five negative cases were added. No existing case was
  removed or relaxed.
- `tests/conftest.py` — scan mode and clamd endpoint for tests.
- `tests/e2e/workflow.spec.ts` — the client proves control of `10.20.0.0/24` (second
  administrator confirms) before the audit starts, because the gate now requires it; new
  steps for antivirus, submission, team, notifications and administration.
- `playwright.config.ts` — antivirus settings and, **for the e2e run only**,
  `CA_LOGIN_RATE_LIMIT_PER_MINUTE=60`: every browser of the suite signs in from
  127.0.0.1 and the suite now opens about 15 sessions per minute. The default (10) and
  rate limiting itself are unchanged and tested in pytest.

### Design decision to note

The team role *Lead Auditor* does not grant `audit:manage` to an organisation `auditor`
(editing audit metadata/status stays with the firm's `lead_auditor`/`org_admin` roles).
Granting it would have contradicted the Sprint 02 test `test_create_and_edit_audit`,
which asserts that an organisation `auditor` cannot edit an audit.

## Known limitations

- Only ClamAV signatures; no sandbox analysis or second engine.
- DNSSEC is not validated by the application (use validating resolvers).
- IP range control is attested (document + two people), not technically proven.
- No notification retention/purge; no digest emails.
- No automatic re-encryption job for storage key rotation.
- OIDC, nonce-based CSP for Next.js, alerting/SIEM export remain open.
- The `worker.py` Celery wrappers have low unit coverage (38 %); the underlying services
  they call are covered.
