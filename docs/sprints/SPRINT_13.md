# Sprint 13 — Single sign-on (OIDC) per organisation

**Starting point:** commit `6bce937` (proposal `SPRINT_13_PROPOSAL.md`), approved by the
user ("Aprob Sprint 13") with the default answers Q1–Q6. Branch
`claude/awesome-feynman-8tq4ej`.

- Vault and the pilot were not touched.
- The product is **not production-ready**.

**Acceptance:** accepted by the user ("accept") during CI run 52053609514 on `35d4948`, which
then finished with all jobs green.

Statuses used: PASS / FAIL / INCOMPLETE / NOT EXECUTED / NOT IMPLEMENTED.

## 1. Decisions applied (proposal §4)

| # | Question | Applied |
|---|---|---|
| Q1 | Platform authenticator after SSO | Always asked; the provider's own MFA is ignored |
| Q2 | What an SSO session opens | Only the organisation whose provider signed the person in |
| Q3 | Automatic accounts | None; roles are set only in the platform |
| Q4 | Who puts a connection into use | A second administrator of the same organisation |
| Q5 | "SSO required" | Available, off by default; administrators keep password and authenticator |
| Q6 | "My sessions" | For all users |

## 2. What was built

| Area | Delivered | Status |
|---|---|---|
| Connection | Versions (draft, active, replaced, disabled, discarded), test sign-in, four eyes, immediate disabling, write-only secret | **PASS** |
| Domains | DNS proof opened to provider organisations; one active connection per domain; public mail domains refused | **PASS** |
| Sign-in | Authorization code with PKCE, `state`, `nonce`; attempts on the server, one use, tied to the browser | **PASS** |
| Linking | Pending invitation completed directly; existing account confirmed once with password and authenticator; removal by the person or an administrator | **PASS** |
| Session limit | One rule (`visible_memberships`) read everywhere as `auth.memberships` | **PASS** |
| SSO required | Per organisation, through an approved version; one administrator can lift it | **PASS** |
| My sessions | List, close one, close the others; linked company accounts | **PASS** |
| Outgoing requests | https, public addresses only, connection fixed to the address checked, no redirects, limits, optional egress proxy | **PASS** |
| Notifications, dashboards | Seven kinds, two counters, reminders 30, 7 and 1 days before an expiry | **PASS** |
| UI (RO/EN) | "Single sign-on (SSO)" page, sign-in page, link confirmation, settings, notice for a closed organisation | **PASS** |
| DB / API | Migration `0018`: upgrade, `alembic check`, downgrade to 0017 and re-upgrade on a scratch database; endpoints in `docs/API.md` | **PASS** |
| Keycloak 26.8.4 | Real sign-in, wrong secret, key change; local and in its own CI job | **PASS** |
| Microsoft Entra ID, Google Workspace, Okta | needs a real tenant of each | **NOT EXECUTED** (R75) |
| Docs | this file; `ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/OPERATIONS.md` §33, `SECURITY.md`, user guides RO/EN, `docs/RISK_REGISTER.md` (R73–R78), `DEVELOPMENT_ROADMAP.md`, `CHANGELOG.md` [0.13.0], `.env.example` | **PASS** |

## 3. Deviations from the proposal and things to know

- **A link is `issuer` + `sub` per organisation**, not connection + `sub`. Links therefore
  survive a new version of the connection with the same provider.
- **The address keeps counting after linking**, but only its domain: it must stay in a domain
  the organisation still proves. The proposal used the address only at first sign-in.
- **A pending invitation** is completed by the company account alone. Whoever administers
  the provider can therefore take an unused invitation (R73). An expired invitation, or an
  account that was used before, needs the password.
- **People who joined this way have no password.** They can set one with "Forgot your
  password?". They need one to replace their authenticator themselves.
- **Editing a draft** makes the editor its author and clears the test. A new issuer or client
  needs the secret typed again.
- **An attempt is spent** also when it is refused or shown by another browser.
- **`email_verified`:** `false` is refused; a missing value is accepted, because Entra ID may
  leave it out (R76). Google accounts must carry `hd`.
- **Disabling** closes the sessions of the connection and makes SSO optional. Turning "SSO
  required" on does not close open password sessions; they stop opening the organisation.
- **Signing out** of the platform does not sign out of the provider (out of scope).
- **Existing tests changed, not weakened.** `roles.test.ts` has the new field in its
  fixture; the E2E sign-in helper also accepts the two new addresses of the sign-in pages.
  No assertion was removed.
- **E2E helpers.** The test identity provider (`tests/fake_idp.py`) and
  `tests/e2e_prove_domain.py`, which marks a domain as proven, work only with the test
  configuration.

## 4. Tests

| Check | Result |
|---|---|
| `tests/test_sso.py` (four eyes, linking, invitation, session limit on every GET endpoint, SSO required, isolation, secret, database rules, reminders) | **PASS** 36/36 |
| `tests/test_sso_protocol.py` (signature, algorithm, issuer, audience, nonce, times, keys, replay, other browser, internal addresses, redirects, DNS change, TLS, proxy) | **PASS** 52/52 |
| `tests/test_sso_concurrency.py` (one use per attempt, one link per account, disabling during a sign-in) | **PASS** 8/8 |
| `tests/test_sso_keycloak.py`, local, real Keycloak 26.8.4 | **PASS** 3/3 |
| Full backend suite (four parallel parts, one database each) | **PASS** 965 passed, 50 skipped (CI, with S3, ClamAV, Vault and nginx: 973 passed, 42 skipped, coverage 91%) |
| All concurrency suites (`CA_RUN_CONCURRENCY=1`) | **PASS** 34/34 |
| ruff, ruff format, mypy | **PASS** |
| Migration 0018: upgrade, `alembic check`, downgrade 0017, re-upgrade | **PASS** |
| Web tsc, eslint, build | **PASS** |
| Vitest | **PASS** 154/154 |
| E2E `sso.spec.ts` (set up, test, approve, link, SSO + authenticator, invitation, SSO required, sessions, other roles and tenants refused) | **PASS** 8/8 |
| Full E2E suite (local, real stack; PDF/A validation off: veraPDF not installed locally, on in CI) | **PASS** 96/96 |

**CI runs of this sprint**

| Run | Commit | Result |
|---|---|---|
| 52051242277 | `103eec0` (backend) | API **PASS** (973 passed, 42 skipped; concurrency 34/34), Keycloak **PASS** 3/3, web, agent, Docker builds and release images **PASS**; E2E **PASS** (88 passed, without the new `sso.spec.ts`) |
| 52053609514 | `35d4948` | all jobs green: API **PASS** (973 passed, 42 skipped, coverage 91%; concurrency 34/34), Keycloak **PASS**, E2E **PASS** 96/96 with PDF/A validation, web, agent, Docker builds and release images **PASS** |

## 5. Still open

| Item | Status | Reason |
|---|---|---|
| Sign-in with Entra ID, Google Workspace, Okta (R75) | **NOT EXECUTED** | needs a real tenant of each |
| SAML, SCIM, automatic accounts, roles from the provider, provider sign-out | **NOT IMPLEMENTED** | out of scope (proposal §3) |
| Outgoing access or egress proxy in the pilot and production (R78) | **NOT EXECUTED** | the pilot was not started or changed |
| Provider administrator and pending invitations (R73), single administrator (R74), provider outage (R77) | mitigated or accepted | `docs/RISK_REGISTER.md` |
| Docker image builds | **NOT EXECUTED** locally | dockerd is not started in this environment; CI builds them |
| R50, R55, R57, R60, R69 | unchanged | product decisions |
| Vault custody stage C ceremony | **NOT EXECUTED** | physical ceremony; not touched |
