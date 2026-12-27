# Sprint 13 — proposal: single sign-on (OIDC) per organisation

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `6bce937` (Sprint 12 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Organisations that manage their staff in Microsoft Entra ID, Google Workspace, Okta or
Keycloak want people to sign in with their company account and to lose access when they
leave. The platform cannot do this. Checked in the code for this proposal:

| Fact | Where |
|---|---|
| There is no OIDC code. The login page says it "will be available in a later release" | `messages/{ro,en}.json` (`ssoNotice`) |
| `users` has `idp_issuer` and `idp_subject`, never written or read. They allow **one** identity per person, while a person may belong to several organisations | `models/user.py` |
| A session opens **all** the person's organisations | `api/deps.py` (`get_auth_partial`, `get_tenant`) |
| MFA with an authenticator is required for every account, without exception (R34) | `services/users.py` (`requires_mfa`) |
| A domain can be proven by DNS, but only for client organisations | `services/ownership.py`, `load_inventory_access` |
| Nobody can see or close their own open sessions; only a password change or an administrator closes them | no such endpoint |
| No JWT library is installed | `pyproject.toml` |

It was named the good candidate for this sprint in the Sprint 12 proposal. It can be built
and tested in the repository and in CI, against a real open-source identity provider.
**The check with a customer's own provider needs that customer** and stays open.

### The main risk, and how the design answers it

Whoever administers a company's identity provider can sign in **as any colleague**. This
platform depends on two different people approving things, and on separation between
organisations. So SSO replaces **the password only**:

- the platform's own authenticator (TOTP) is still asked, always;
- an SSO session opens **only the organisation whose provider signed the person in**;
- roles never come from the identity provider.

## 2. Scope

### 2.1 Connection

- One connection per organisation, provider or client, in versions: draft → tested →
  approved → active → replaced or disabled.
- Fields: display name, issuer address, client id, client secret, e-mail domains.
- The author runs a test sign-in, which opens no session. **A different administrator
  approves it** (four eyes); any change to the issuer, client or domains needs a new
  version. One administrator can disable it at once, which closes its sessions.
- The secret is write-only: encrypted like the MFA secrets, never shown again, never in
  logs or the audit log. A reminder is sent before its expiry date.

### 2.2 E-mail domains

- Only domains the organisation has **proven by DNS**, with the existing TXT challenge,
  now open to provider organisations too.
- A domain belongs to one active connection. When its proof expires or is revoked, SSO for
  that domain stops; reminders come before. Public mail domains are refused.

### 2.3 Sign-in

- Authorization code flow with PKCE, `state` and `nonce`. Each attempt is stored on the
  server, used once, valid 10 minutes and tied to the browser that started it.
- The ID token is checked for signature, issuer, audience, time and nonce. Only listed
  asymmetric algorithms are accepted; `none` and shared-secret algorithms are refused.
- The person types their e-mail address on the login page and is sent to their company's
  provider when the domain has a connection. This shows that a **domain** uses SSO, never
  whether an **account** exists.
- Every failure gives one general message; the reason goes to the audit log, without
  tokens. Existing rate limits apply.

### 2.4 Linking accounts

- An identity is the pair connection + `sub`. The e-mail address is used only once, to
  find the account at first sign-in, and must be in a proven domain.
- **No account is created automatically:** the person must have been invited (Q3).
- A pending invitation can be completed by SSO, without choosing a password. An existing
  account confirms the link once with its password and authenticator.
- Platform administrators cannot use SSO. A person or an administrator can remove a link.

### 2.5 Session limited to the organisation

- An SSO session sees one membership; other organisations answer 404, as for an outsider.
  The rule is applied in one central place, because 18 places in the code read the signed-in
  person's memberships, and a test covers each area.
- Someone in several organisations signs in separately for the others.

### 2.6 "SSO required" (optional, per organisation)

- When on, a password session no longer opens **that** organisation; it still opens the
  person's others. Off by default.
- Its administrators keep password + authenticator, so that a failure of the identity
  provider does not lock everyone out. Each such sign-in is audited and notified.
- Turning it on needs a second administrator and an active connection.

### 2.7 My sessions

- Every user sees their open sessions (time, device, network address, sign-in method) and
  closes one or all the others.
- Removing someone at the identity provider stops their **next** sign-in; an open session
  lasts until its normal limit (30 minutes idle, 12 hours at most by default).
  Deactivating the member in the platform still stops access at once.

### 2.8 Outgoing requests

- The issuer address is typed by a customer, so the server must not become a way into the
  internal network: `https` only, public addresses only, checked and then fixed for the
  connection, no redirects, limits on size and time. Every address the provider publishes
  goes through the same checks.
- Provider keys are cached for a limited time and refreshed at most once per interval for
  an unknown key.
- An optional egress proxy setting; test settings are refused in production.

### 2.9 Dashboards and notifications

Connection waiting for approval, approved, disabled; domain proof or secret expiring;
repeated SSO failures; members without a linked identity. One reminder per date.

### 2.10 Interface (RO/EN)

"Single sign-on" page for administrators (connection, domains, test, approval, linked
members, instructions with the redirect address); the login page; "My sessions" and linked
identities in Settings.

### 2.11 Database and API

- Migration `0018`, reversible: connections and versions, their domains, linked
  identities, sign-in attempts, events; on sessions, the sign-in method and organisation.
- The two unused columns on `users` are removed; the migration stops if any row uses them.
- New permissions `sso:manage` and `sso:approve`; database rules for approver ≠ author,
  frozen approved versions and append-only events.
- One maintained JWT library is added, with its version fixed; no hand-written token
  verification. Endpoints documented in `docs/API.md`.

### 2.12 Tests (synthetic data only)

- **Backend**, with a test provider that also misbehaves: wrong signature, issuer,
  audience, nonce or algorithm; expired token; replayed code or state; another browser;
  unknown key; e-mail outside the domains; changed e-mail with the same `sub`; provider
  unavailable; internal addresses, redirects and DNS changes.
- **Access:** SSO session refused in the person's other organisation, area by area; TOTP
  always asked; platform administrator refused; "SSO required"; four eyes; isolation;
  secret never returned or logged.
- **Concurrency:** one use per attempt; one link per identity; disabling during a sign-in.
- **Interoperability:** sign-in against Keycloak in CI, image fixed by digest.
- **Vitest and E2E:** set up, approve, sign in with SSO + TOTP, complete an invitation,
  require SSO, close a session, outsider refused.

### 2.13 Documentation

`SPRINT_13.md`, ARCHITECTURE, API, OPERATIONS (new §33), SECURITY, DATABASE, user guides
RO/EN with setup steps, risk register, roadmap, changelog.

## 3. Out of scope

- SAML, SCIM, social login, roles or groups from the identity provider, automatic account
  creation, SSO for platform administrators.
- Accepting the provider's MFA instead of the platform's; sign-out from the provider.
- **Any change to the pilot or to Vault.** SIEM export, AI analysis, R50, R55, R57, R60,
  R69, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Platform authenticator after SSO | always asked. It costs one more step at sign-in, but keeps "two people" true even if one provider administrator is dishonest, and leaves R34 unchanged |
| Q2 | What an SSO session opens | only the organisation whose provider signed the person in |
| Q3 | Automatic accounts at first sign-in | no; people are invited first and roles are set in the platform |
| Q4 | Who puts a connection into use | a second administrator of the same organisation |
| Q5 | "SSO required" | available, off by default; administrators keep password + authenticator as a recovery path |
| Q6 | "My sessions" page | included, for all users |

An organisation with a single administrator cannot activate a connection. This is
intended, as in Sprint 12 (R68), and will be recorded as a risk.

## 5. Acceptance criteria (proposed)

- All of section 2 is integrated, and an organisation without a connection sees no change
  in how it signs in.
- No SSO session reaches another organisation of the same person, and none works without
  the platform authenticator. Shown by tests.
- Every token and network attack listed in 2.12 is refused. Shown by tests.
- Four eyes, isolation and server-side RBAC are proven by tests; the secret never appears
  in responses, logs or the audit log.
- A sign-in against Keycloak passes in CI. Entra ID, Google Workspace and Okta are reported
  as **NOT EXECUTED** until a real tenant is provided.
- The migration is reversible: a downgrade removes connections and links, and people
  sign in with a password (or a reset link) again.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Cross-audit risk register (R60) | useful once clients have several audits; low risk score. Good candidate for Sprint 14 |
| Data export and erasing a person's data | needs a legal decision about the append-only audit log |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |
| Page security headers (nonce-based CSP) | small; can be a repair sprint |
