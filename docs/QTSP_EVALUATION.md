# QTSP evaluation for qualified report signing (Sprint 06.2, R24)

Status: **INCOMPLETE**. No provider is integrated. No qualified signature has been
produced or validated by the platform.

This document separates two kinds of information:

* **What the EU Trusted List says.** It was verified cryptographically by the platform.
* **What the provider's commercial and technical offer is.** It was not verified, and
  must come from the provider. Nothing in this second part is assumed. Where no
  official source was obtained, the entry says so.

## 1. Source and method

| Item | Value |
|---|---|
| EU List of Trusted Lists (LOTL) | sequence 399, signature verified against the 6 LOTL signer certificates pinned from OJ C/2026/1944 (`apps/api/app/services/trust/anchors/manifest.json`) |
| Romanian Trusted List | `https://trustedlist.adr.gov.ro/trustedlist.xml`, sequence **86**, issued 2026-09-28, next update 2027-03-28 |
| RO TL signature | verified with the signer certificate announced in the LOTL (Python/signxml and EU DSS 6.5.1 give the same result) |
| Fixture | `apps/api/tests/fixtures/trust/ro-tl-86.xml.gz` |
| Tooling | `python -m app.cli trusted-lists-services --territory RO` |
| Moment of the statuses below | 2026-12-11 |

A provider name in the list does not mean that every one of its products is
qualified. Only the **service** entries count, read with their type, their status
and their history at the moment of signing. The platform applies this rule for
every signature (`qualified_status_at` in `app/services/trust/tsl.py`). It needs a
CA/QC service that is granted, covers ForeSignatures, and issued the signer's
chain. The list itself is never used as a cryptographic validator: signatures are
validated by our own code and, independently, by EU DSS.

## 2. Services relevant to report signing (RO TL 86, status `granted`)

The relevant service types:

* **RemoteQSigCDManagement/Q** is the qualified management of a remote QSCD. It is
  what a QES made "in the cloud" needs.
* **CA/QC** issues the qualified certificate.
* **TSA/QTST** is the qualified timestamp, needed for PAdES-B-T and higher.
* **QESValidation/Q** is a qualified validation service: optional, a third opinion.

| Provider | Remote QSCD (signatures) | Status from | CA/QC (ForeSignatures) | QTST | QES validation |
|---|---|---|---|---|---|
| CERTSIGN S.A. | certSIGN Qualified Management of RQSigCD service | 2026-09-29 | yes (several, e.g. certSIGN Qualified CA, Qualified 2023 RSA CA) | certSAFE Time Stamping Authority 2 | certSIGN Qval (2026-01-20) |
| Trans Sped S.A. | Trans Sped Mobile eIDAS QCA G2, G3 | 2026-06-30 | yes (QCA G2/G3, Mobile eIDAS QCA G2/G3) | TSA G2, Time Stamping CA G3 | — |
| Special Telecommunications Service (STS) | STS Trust Remote Signature | 2026-09-29 | yes (STS Qualified CA, CA II) | Timestamp STS | STS Qval QESig/QESeal |
| SIMPLIWORKS SRL | Simplifi Qualified CA Class 3 G1 | 2026-09-29 | yes | Simplifi Qualified Timestamp Service | — |
| DigiSign S.A. | **none in the list** | — | yes (DigiSign Qualified CA Class 3 2017 and others) | DigiSign Time Stamping Authority | — |
| CENTRUL DE CALCUL SA | none | — | yes | yes | CertDigital Validation Authority G4 |
| AlfaTrust Certification S.A. | none | — | yes | yes | — |

The RO TL has 190 service entries: 117 granted, 37 recognisedatnationallevel,
29 withdrawn and 7 deprecated. The table lists only granted services. The full
list is printed by the command above.

DigiSign issues qualified certificates and timestamps. The RO list does not show it
operating a remote QSCD. A remote ("cloud") QES from DigiSign therefore cannot be
assumed from this list. A local QSCD (token or smart card) is a different flow,
not covered by the platform's asynchronous remote-signing design.

## 3. Commercial and technical offer: not verified

The following items are required before a provider can be integrated. For each one,
the only acceptable source is the provider's official documentation or contract.
Public web searches on 2026-12-12 found no public developer API documentation and no
public sandbox for certSIGN, Trans Sped or STS remote signing. The certSIGN pages found
describe an end-user web application (Paperless webSIGN: password plus OTP at
signing) and an Adobe Acrobat Sign integration through the Cloud Signature
Consortium (CSC) API. They do not say that the CSC API is offered directly to
integrators.

| Requirement | certSIGN | Trans Sped | STS | Simplifi |
|---|---|---|---|---|
| API documentation | NOT OBTAINED | NOT OBTAINED | NOT OBTAINED | NOT OBTAINED |
| Sandbox / test environment | NOT OBTAINED | NOT OBTAINED | NOT OBTAINED | NOT OBTAINED |
| Protocol (CSC API v2, ETSI TS 119 432, proprietary) | unknown | unknown | unknown | unknown |
| Platform authentication (OAuth2 client, mTLS) | unknown | unknown | unknown | unknown |
| Signer identification and sole control (SCAL2: OTP, app) | unknown (webSIGN: password + OTP) | unknown | unknown | unknown |
| Document or hash sent; signed PDF returned | unknown | unknown | unknown | unknown |
| PAdES profile (B-T / B-LT / B-LTA) | unknown | unknown | unknown | unknown |
| Callbacks and their authentication | unknown | unknown | unknown | unknown |
| Prices | not obtained | not obtained | not obtained | not obtained |
| SLA and support | not obtained | not obtained | not obtained | not obtained |
| Contract and GDPR (processor terms, data location, retention) | not obtained | not obtained | not obtained | not obtained |

Nothing in this table was invented. Nothing in the code assumes an endpoint, a
credential or a response format of any of these providers. The `remote_qes` provider
of the platform (`app/services/reports/signature.py`) is a generic contract:
initiate, status, fetch, cancel, plus an authenticated callback. A provider adapter
is written only against official documentation and tested against the official
sandbox.

## 4. What the platform already requires of any provider

These requirements apply whichever provider is chosen.

* The approved PDF's SHA-256 is fixed before sending. The requester confirms it.
  The returned document must be a PAdES signature over the whole file of exactly
  that PDF.
* The signer has a signer profile registered by an organisation administrator. Its
  identifier (the certificate subject serialNumber) is stored as a hash only. A
  certificate with another identifier fails the signature.
* Validation runs twice: by our own code (pyHanko), and independently by EU DSS
  6.5.1 against the EU trusted lists. Publication requires DSS `TOTAL_PASSED` and
  qualification `QESig`. A provider-side "qualified=true" is never used.
* Callbacks are authenticated (HMAC, timestamp skew, replay protection). The status
  is always read back from the provider.
* The platform never holds a QTSP private key or signer credential.

## 5. Next steps (decision for the product owner)

1. Ask certSIGN, Trans Sped and STS (and Simplifi if relevant) for:
   * the integration documentation;
   * sandbox access;
   * the supported PAdES level;
   * the signer authentication flow (SCAL2);
   * callback specifications;
   * prices, SLA, the DPA and the data location.
2. Choose one provider. Write its adapter against the documentation and test it
   against the sandbox (the sandbox is never accepted as a real signature).
3. Sign one real report with a real qualified certificate. Validate it with EU DSS:
   it must give TOTAL_PASSED and QESig. Keep the reports.
4. Only then can R24 move to a closed state.

Sources consulted for section 3 (2026-12-12):

* [certSIGN: Paperless webSIGN case study](https://www.certsign.ro/en/?p=7432)
* [Adobe: certSIGN cloud signatures](https://helpx.adobe.com/document-cloud/digital-identity/certsign.html)
* [Cloud Signature Consortium API specification](https://cloudsignatureconsortium.org/wp-content/uploads/2025/11/csc-api.pdf)

## 6. Sprint 06.6 re-inventory (2026-12-17)

Result: **NOT EXECUTED**. No real QES integration was possible: there is no QTSP
contract, no sandbox account and no credential in this environment, and none was
invented. QES stays **INCOMPLETE** (R24 open).

| Item | State on 2026-12-17 | Source |
|---|---|---|
| EU Trusted List entry | RO TL sequence 86 (next update 2027-03-28) is still the current list; the granted CA/QC services listed in section 2 are unchanged | verified offline from the stored, signature-checked TL (section 1); the online TL sync of Sprint 06.3 keeps it current |
| API documentation / sandbox | not obtained (no change since section 3) | none: requires contact with the provider |
| Platform authentication, signer authentication (SCAL2) | unknown | provider documentation needed |
| Timestamp (TSA) of the provider, revocation (OCSP/CRL) | unknown for the provider. The platform requires both in the signed file (B-LT minimum), and validates them itself and with EU DSS | `validate_pades`, DSS |
| Callback authenticity | the provider's mechanism is unknown. The platform requires HMAC-SHA256 over timestamp and body, bounded skew, single-use event id, and status read back from the provider | `verify_callback_hmac`, `routes/signing.py` callback route + `workflow.refresh_signature` |
| GDPR (processor terms, data location), contract, SLA, costs | not obtained | provider |

### Adapter requirements and where the platform enforces them

The adapter of a real provider only translates its API to the `SignatureProvider`
contract (`initiate`, `status`, `fetch_signed`, `parse_callback`, `cancel`,
`validate`). Every security decision is taken outside the adapter, so an adapter
cannot weaken it.

| Requirement (Sprint 06.6 §3) | Enforced in | Tests |
|---|---|---|
| Provider contract | `SignatureProvider` protocol; `remote_qes` refuses to start without an adapter (`SignatureUnavailableError`) | `test_no_real_provider_means_signing_unavailable` |
| Callback validation | `verify_callback_hmac` (constant-time, skew), body parsed only after authentication | `test_callback_hmac` |
| Replay protection | the event id is stored and accepted once, and the state is read back from the provider rather than taken from the callback | `test_async_qualified_flow_and_publication` (replayed callback), `test_provider_outage_during_callback_keeps_the_request_pending` |
| Idempotency | idempotency key per request (unique); a reused key for another version or user is refused | `test_signing_flow.py` |
| Signer identity correlated with the approver | signing policy `APPROVER` / `NOT_APPROVER`. The signer profile is administered, not self-registered, and its certificate identifier (stored as a hash) must match the signed certificate | `test_signer_policy`, `test_signer_profile_required_and_identity_checked`, `test_signer_identifier_is_hashed_and_compared`, `test_profiles_are_administered_not_self_registered` |
| EU DSS validation: chain, timestamp, revocation | own validation (pyHanko) plus independent EU DSS 6.5.1 (`TOTAL_PASSED` and `QESig` required) | `test_incomplete_chain_fails`, `test_untrusted_timestamp_fails`, `test_revoked_signer_fails`, `test_expired_signer_certificate_fails`, `test_real_dss_does_not_trust_a_test_pki`, `test_validator_unavailable_is_never_a_pass` |
| `qualified=true` from the provider is not proof | `qualified` is computed from the QC statements (QcCompliance, QcSSCD), a qualified anchor from the TL, and DSS `QESig` | `test_without_qc_statements_is_valid_but_not_qualified`, `test_qc_without_sscd_is_not_qualified`, `test_anchor_not_marked_qualified`, `test_valid_but_not_qualified_cannot_be_published` |
| Audit trail | each stage and decision is an audit event; signed reports and DSS reports are stored with their hashes and are immutable in the database | `test_database_guards_on_stages_and_requests`, `test_stages_follow_the_provider` |

These tests use a provider double (`FakeRemoteProvider`) and a test PKI. They test
the platform's acceptance logic, **not** an integration. The DSS validator really
refuses the test PKI (`test_real_dss_does_not_trust_a_test_pki`), which is why no
test-signed document can reach `QESig`.

### Go-live checklist (every item must be PASS before QES can be declared)

1. Contract, DPA and data-location terms signed with one QTSP from the RO or another
   EU Trusted List (the service is `granted`, of type CA/QC, with a QSCD). The
   decision belongs to the product owner.
2. Sandbox access: the adapter is written against the official documentation, and
   its own tests run against the sandbox. A sandbox signature is never accepted as
   real (R26).
3. The callback secret and the platform credential are stored in Vault
   (`cyberaudit/signing/*`), never in the image, the repository or the logs.
4. The signer profile of a real signer is registered by an organisation
   administrator.
5. One real report is signed with a real qualified certificate. EU DSS (against the
   live LOTL) gives `TOTAL_PASSED` and `QESig`, and the DSS reports are kept.
6. Publication of that report goes through `publication_allowed` (re-validated).

Until then, QES is **NOT EXECUTED** in this sprint and **INCOMPLETE** overall.
