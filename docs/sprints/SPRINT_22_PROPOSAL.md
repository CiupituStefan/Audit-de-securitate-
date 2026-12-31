# Sprint 22 — proposal: signing in with a passkey or a security key

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it, and after Sprint 21 is accepted.

**Starting point:** Sprint 21, commit `f46a26c`, branch `claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Every account signs in with a password and a code from an app. A false page that looks like ours
can ask for both and use them within 30 seconds. A passkey or a security key cannot be used that way:
the browser gives an answer only to the real address of the platform. It is the open part of R34.

Preparing this proposal, four defects were found around the authenticator. Each was reproduced with a
throw-away test that was not kept:

| Fact | Where |
|---|---|
| **Defect (tested), R132.** In an open session the password alone is enough to replace the authenticator. No code of the current one is asked for. Whoever has the session and the password takes the account over; the owner is only told by e-mail. A change of address, a smaller thing, does ask for a code | `mfa_replace_start` in `api/routes/auth.py` |
| **Defect (tested), R133.** In an open session the password can be guessed without end. 60 wrong answers in a row, on three different pages, ended no session and locked nothing. The limit is 20 a minute, about 28 000 a day | `change_password`, `mfa_replace_start`; `services/stepup.py` only blocks new sign-ins |
| **Defect (tested), R134.** Somebody who only signs in with the company account has no password. They cannot replace the authenticator: the answer is always "wrong password" | `mfa_replace_start` |
| **Defect of Sprint 21 (tested), R135.** A person who replaces their own authenticator does not end a change of address that waits. A new password, or a reset by an administrator, does | `mfa_enroll_confirm` |

It can be built and tested in the repository, with the virtual authenticator of the browser.
The pilot was not checked and not started for this proposal.

### The main risks, and how the design answers them

- **Being locked out.** Keys get lost. Nobody can sign in only with keys without having two of
  them, and the recovery codes stay.
- **A key added by somebody else is a hidden way in.** Adding one asks for the identity again, the
  person is told by e-mail, and every key is listed with its last use.
- **Protection that is not real.** As long as a code is accepted, a false page can ask for the
  code. The page says so, and offers to turn codes off.

## 2. Scope

### 2.1 The defects (first, in a commit of its own)

- Replacing the authenticator asks for the password, if there is one, and a code of the current
  authenticator. After a sign-in with a recovery code, that sign-in counts instead, for 15 minutes.
- Five wrong answers in one session end that session. The person is told by e-mail.
- An account without a password can replace its authenticator.
- A new authenticator ends a change of address that waits.

### 2.2 Keys in Settings, "Account security"

- Add a passkey (phone, computer, password manager) or a security key; give it a name; see when it
  was added and last used; remove it. At most 10.
- Adding and removing ask for the identity again, and are told by e-mail.
- The first key can be added only after the authenticator app is set up, which stays mandatory.

### 2.3 Signing in

- **After the password or the company account:** "Use a passkey or a key" in place of the code.
- **Without a password:** a passkey that checks the person (fingerprint, face or PIN) is enough by
  itself. The answer never says whether an account or a key exists.
- An account that is locked, closed or removed stays so.

### 2.4 Confirming the identity

Everywhere a password and a code are asked for (export of data, new address, administrators, the
log as a file…), a key can take the place of the code.

### 2.5 Only with a key

- A person with at least two keys can turn off the codes of the app. From then on a false page has
  nothing to ask for. The recovery codes stay, and one used is told by e-mail.
- **Platform administrators:** a setting of the installation can ask them for a key. Off by
  default. The server refuses to start with it on if no administrator has two keys.
- A reset by an administrator (Sprint 06.3) also removes the keys.

### 2.6 Security

- The server checks the challenge (single use, 5 minutes), the address, the signature and the
  counter. A counter that goes back is refused and recorded: the key may have been copied.
- Only the public key is stored. No fingerprint or face ever reaches the platform. The make of the
  device is not asked for.
- One new library, `webauthn` (BSD licence), and the four packages it needs; checked on 2026-12-31:
  version 3.1.0 installs beside the present ones and has no known vulnerability listed on PyPI.
- Rate limits, page policy and accessibility as today. PostgreSQL roles do not change. Every new kind
  of event is classified for the security log.

### 2.7 Database

Migration `0027`, reversible: keys, open challenges, the choice "only with a key". Going back
to `0026` removes the keys; everybody still has the app or the recovery codes, and codes work again.

### 2.8 Tests (synthetic data only)

- **Backend:** the four defects; a software key for every answer: right, wrong address, old
  challenge, used twice, counter that goes back, somebody else's key, closed account.
- **Concurrency:** one challenge used twice at once; the last two keys removed at once.
- **Vitest and E2E:** add a key, sign in with and without a password, confirm an export, turn off
  codes, lose the keys and come back with a recovery code; accessibility in both languages.

### 2.9 Documentation

`SPRINT_22.md`, ARCHITECTURE, SECURITY, API, OPERATIONS (new §42), DATABASE, SECURITY_LOG,
PERSONAL_DATA, user guides RO/EN, risk register, roadmap, changelog.

## 3. Out of scope

- An organisation that asks all its people for keys; approved makes of keys only.
- Removing passwords or the authenticator app altogether. Codes by SMS.
- Tests with real phones and keys: they need the devices. They will be reported as NOT EXECUTED,
  with a list of steps for whoever has them.
- **Any change to the pilot or to Vault.** R50, R55, R57, R69, R75, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | May a passkey sign in without a password | yes, if it checked the person; otherwise it only takes the place of the code |
| Q2 | Is the authenticator app still mandatory | yes, for everybody, as the way back |
| Q3 | May a person turn off codes | yes, with at least two keys |
| Q4 | Must platform administrators use a key | a setting, off by default, recommended before production |
| Q5 | Passkeys copied between a person's devices by Apple, Google or a password manager | accepted; the page says which keys are copied |
| Q6 | How many wrong answers end a session (R133) | five |

**To know before anybody adds a key:** keys belong to the address of the platform. If the domain
changes, all of them stop working and have to be added again. No production domain is chosen
yet (R32, R36).

## 5. Acceptance criteria (proposed)

- The four defects are repaired, each shown by a test.
- An answer given for another address, or used before, is always refused.
- With codes turned off, neither a code nor the password opens the account without a key or a
  recovery code.
- Nobody can be left without a way back in by the application, also when two requests act at once.
- Whoever adds no key signs in exactly as today.
- The migration is reversible; no existing event is changed.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repairs in 2.1 | small and possible at once, if the rest has to wait. Recommended as the minimum |
| Problems and risks written by the client without an audit | useful; signing in safely comes first |
| New key for stored documents | needed before production; invisible to users |
| Sending the log to a SIEM by itself | needs the customer's system to test against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
