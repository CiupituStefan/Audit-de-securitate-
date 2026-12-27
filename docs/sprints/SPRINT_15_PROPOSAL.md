# Sprint 15 — proposal: closing the declared security gaps of the web application

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `ce8138e` (Sprint 14 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

The last seven sprints added features. `SECURITY.md` still lists gaps that need no
external service, and one of them would lock people out if a key ever leaked. Checked for
this proposal, in the code and on the running test stack:

| Fact | Where |
|---|---|
| No page sends a Content-Security-Policy (25 pages opened, none had one). If one text were ever shown without escaping, the browser would run its script | `next.config.ts`; `SECURITY.md`, "Known gaps" |
| The platform's own scanner reports a missing CSP as a finding for clients | `services/technical/findings.py` |
| `CA_ENCRYPTION_KEY` cannot be replaced. It protects every authenticator secret and the SSO client secrets; with another key none of them can be read, so nobody could sign in | `core/crypto.py` (a single key, no earlier ones) |
| Even with support for two keys, an active SSO secret could not be encrypted again: the trigger refuses any change to it | `sso_guard`, migration `0018` |
| No automated accessibility test exists. A one-time check (axe, WCAG 2.2 A and AA) found serious problems on 6 of the 25 pages: 4 with too little contrast, 2 with links not told apart from the text around them | not in the repository; measured for this proposal |
| Role dashboards are computed on every request and were never measured with much data (R53, open) | `services/operations/dashboards.py` |

One roadmap item turned out to be done already: 219 of the 238 write endpoints use the
common limit per person, and the others are for sign-in, agents and callbacks. No test
keeps it that way.

## 2. Scope

### 2.1 Content-Security-Policy on every page

- A new random value (nonce) for each request. Scripts run only if they carry it; no
  `unsafe-inline` and no `unsafe-eval` for scripts.
- Also closed: plugins, frames by other sites, `<base>`, form targets and connections
  outside the site.
- Inline **styles** stay allowed: the interface and the report preview use them, and they
  cannot run code. Declared as a limitation.
- Violations are sent to the platform, limited in number and size, and written to the log
  without query strings or page content.
- The two public pages, generated at build time today, are generated per request instead;
  the cost is measured and reported.
- A setting switches the policy to "report only" for a first deployment. The
  platform administrator sees when it is on.

### 2.2 Replacing the encryption key

- `CA_ENCRYPTION_KEY` encrypts; the new, optional `CA_ENCRYPTION_PREVIOUS_KEYS` can only
  decrypt. People keep signing in during the change.
- A command encrypts everything again with the current key, in batches; it can be stopped
  and repeated. Another one reports how many values still need an old key, and shows no
  value or key.
- Migration `0020`, reversible: the trigger accepts a new ciphertext of an active SSO
  secret only from this command, and nothing else about the connection may change.
- Procedure in OPERATIONS, for a planned replacement and for a leaked key. It states what a
  new key does **not** repair: secrets read with the old key must be replaced too.
- **The pilot's key is not replaced** in this sprint.

### 2.3 Accessibility

- The problems found are fixed.
- An automated check (axe, WCAG 2.2 A and AA) runs over the main pages of every role, in
  Romanian and English, in CI. A new serious problem fails the build.
- Keyboard check of the main flows: sign-in, menu, forms, dialogs.
- Automated tools find only part of the problems, so **no conformity is claimed**.

### 2.4 Dashboards under load (R53)

- Synthetic data at a declared volume (proposed: 200 audits, 20 000 tasks and findings,
  5 000 client risks), created only in a test database.
- Response times are measured and reported, whatever they are. Queries that do not scale
  are repaired; a test limits the number of queries per dashboard.

### 2.5 Rules that stay true

- A test fails if a new write endpoint has no rate limit and is not on a short, justified
  list.
- A test fails if a page or a file response has no CSP.

### 2.6 Tests

- **Backend:** old and new key together, interrupted and repeated re-encryption, wrong key,
  trigger rules, violation reports (size, limits, no personal data in the log).
- **E2E:** the whole existing suite runs with the enforced policy and must record no
  violation; an injected script must not run.
- **Concurrency:** re-encryption while people sign in and enrol an authenticator.

### 2.7 Documentation

`SPRINT_15.md`, ARCHITECTURE, API, OPERATIONS (new §35), SECURITY (gaps closed), DATABASE,
user guides where needed, risk register (R53, new risks from R82), roadmap, changelog.

## 3. Out of scope

- **Any change to the pilot or to Vault**, including its keys and certificates.
- KMS or HSM; replacing the storage keys (it already accepts earlier keys).
- An accessibility audit by a specialist or a legal statement; a penetration test by a
  third party.
- New product features. SIEM export, AI analysis, R50, R55, R57, R69, R75, SMTP and QTSP:
  unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Policy enforced from the start, or only reporting | enforced; "report only" available as a setting for the first deployment |
| Q2 | Inline styles | allowed, declared as a limitation; removing them needs changes in the framework and in every report |
| Q3 | Who may start the re-encryption | only a person with access to the server, by command; no button in the interface |
| Q4 | Accessibility level checked | WCAG 2.2, levels A and AA, automated only |
| Q5 | Data volume for the measurement | the one in 2.4 |

## 5. Acceptance criteria (proposed)

- Every page sends an enforced policy without `unsafe-inline` or `unsafe-eval` for scripts,
  and the full E2E suite records no violation.
- A key can be replaced on test data with no failed sign-in, and the old key can then be
  removed. Shown by tests.
- The checked pages have no serious or critical accessibility problem reported by axe.
- Dashboard times are measured and written down, with the conditions of the measurement.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Following findings and vulnerabilities after an audit | the natural continuation of Sprint 14; larger, and better built on a hardened base. Good candidate for Sprint 16 |
| Data export and erasing a person's data | needs a legal decision about the append-only audit log |
| SIEM export | needs a target system to validate against |
| AI document analysis | needs decisions on provider, data location and cost |
| SAML, SCIM | useful once a customer asks; OIDC first needs a check with real tenants (R75) |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
