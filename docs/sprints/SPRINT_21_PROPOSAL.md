# Sprint 21 — proposal: a person's own account, when something about it changes

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** commit `530b4a0` (Sprint 20 accepted), branch
`claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

People change their name, their address, their phone and their role. The account either cannot
follow, or follows without telling anybody. Checked in the code and, where marked, with a
throw-away test that was not kept:

| Fact | Where |
|---|---|
| **Defect (tested), R123.** An old link still sets a new password after the person changed the password: a reset link for up to 30 minutes, an invitation link for up to 72 hours. Somebody who changes the password because the mailbox was read by another is not protected from a link already in it. The second factor is still asked for at sign-in | `change_password` and `_set_password_with_token` in `api/routes/auth.py` |
| **Defect (tested), R124.** Nobody is told when a password is changed or reset. A new authenticator does send a message | the same two functions |
| **Defect (tested), R125.** Anybody can take a colleague's name in Settings. The client's security log then shows what that person did **before** under the colleague's name. The log records that the name changed, not from what to what, and no organisation sees that event | `update_me` in `api/routes/users.py`; names in `services/security_log/reading.py` |
| **Gap, R126.** The address of an account cannot be changed. Whoever changes jobs, or loses the mailbox, can no longer reset the password and stops getting notices. The only way out is a second account | no such route exists |
| **Gap, R127.** Only the command line of the server creates a platform administrator, and nobody is told. An existing account cannot get the right, and the right cannot be taken back without closing the account | `create_platform_admin` in `app/cli.py` |
| **Gap.** A person cannot see how many recovery codes are left, nor get new ones without replacing the authenticator. Using the last one gives no warning | `mfa_verify` in `api/routes/auth.py` |

It needs no external service and can be built and tested entirely in the repository. The pilot was
not checked and not started for this proposal.

### The main risks, and how the design answers them

- **A change of address can be used to steal an account.** It asks for the password and a code, takes
  effect only from a link sent to the new address, and the old address is told at once and can stop it.
- **Platform administrator is the strongest right.** One person asks, another decides, all are told.
- **Names are used as proof.** The log keeps the name a person had at the moment of each event.

## 2. Scope

### 2.1 The defects (first, in a commit of its own)

- A changed or reset password makes every unused reset and invitation link of that account invalid.
- The person is told by e-mail about a changed or reset password, whatever their preferences.
- The log shows the name at the time of the event and, if different, today's name beside it. A change
  of name records the old and the new one, and the person's organisations see it.

### 2.2 Changing one's e-mail address

- In Settings: the new address, with the identity confirmed again. A link goes to the new address,
  valid 24 hours; until it is opened, nothing changes.
- The old address gets a message at once, with a link that stops the change, and another when it is done.
- The answer never says that an address already belongs to somebody.
- At the change: other sessions are closed, unused links stop working, and the administrators of the
  person's organisations are told. A linked company account stays linked.
- **Lost mailbox:** works with the password and the code. Without them, an administrator removes
  the access and invites the new address, as today.

### 2.3 Platform administrators, from the application

- A page in Administration: who has the right, since when, given by whom.
- Giving the right: one administrator proposes, with a reason; another approves. The person accepts
  and sets up the authenticator before the right works.
- Taking it back, or giving it up: the account stays; the sessions are closed. Never the last one.
- The command line stays for the first administrator and for emergencies; its use is told to all.

### 2.4 Recovery codes

- Settings shows how many are left. New ones are given after identity is confirmed; the old ones stop.
- A message when a code is used, and a warning in the application when two or fewer are left.

### 2.5 One place in Settings: "Account security"

- Password, authenticator, codes, company accounts, open sessions and the latest security events of
  the person's own account, in plain words (Romanian and English).

### 2.6 Security

- Rate limits, page policy and accessibility rules apply. PostgreSQL roles do not change.
- Links are single-use, stored as hashes, with the token after `#`, as today.
- Every new kind of event is classified for the security log (Sprint 20).
- Messages contain no code, no password and no IP address of somebody else.

### 2.7 Database

Migration `0026`, reversible: requests for a change of address, proposals of platform administrators,
and the name kept with each new event. Existing events are not rewritten: for them the page shows
today's name and says so.

### 2.8 Tests (synthetic data only)

- **Backend:** the three defects; every step of a change of address, stopped, expired, used twice, and
  an address already taken; proposals refused by the same person; the last administrator; codes.
- **Concurrency:** two accounts asking for the same address; two administrators leaving at once.
- **Vitest and E2E:** change of address with both links; an administrator proposed and approved; new
  codes; accessibility in both languages.

### 2.9 Documentation

`SPRINT_21.md`, ARCHITECTURE, API, OPERATIONS (new §41), SECURITY_LOG, DATABASE, user guides RO/EN,
risk register, roadmap, changelog.

## 3. Out of scope

- Passkeys and security keys (WebAuthn): see §6. Sign-in by SMS.
- An administrator changing somebody else's address or name.
- Joining two accounts of the same person into one.
- Real delivery of e-mail: no provider is chosen (R32). Tested with the local mail server.
- **Any change to the pilot or to Vault.** R50, R55, R57, R69, R75, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | When the new address takes effect | as soon as the link sent to it is opened; no extra waiting |
| Q2 | Who is told about a new address or name | the administrators of the person's organisations, in the application |
| Q3 | May a person change their own name freely | yes, with the old name in the log; two people may have the same name |
| Q4 | Who can become platform administrator | only an account without access to any organisation, so that roles are not mixed |
| Q5 | Who approves a new platform administrator | another platform administrator; with a single one, only the command line |
| Q6 | Taking the right back | one administrator, with a reason; all are told; never the last one |

## 5. Acceptance criteria (proposed)

- After a password change or reset, no older link of that account works. Shown by a test.
- No event shows a name the person did not have at that time, for events recorded after the upgrade.
- An address changes only after identity is confirmed and the new address is proven; the old address
  can stop it before that.
- Nobody becomes platform administrator by one person's decision in the application, and the last
  one cannot be removed, also when two act at the same time.
- No existing event is changed; the migration is reversible.
- All existing tests pass, never weakened. Docker builds and CI are green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repairs in 2.1 | small and possible at once, if the rest has to wait |
| Passkeys and security keys | the best protection against false sign-in pages (R34); needs a new library and careful recovery rules. Proposed as the next sprint, on the page built here |
| Problems and risks written by the client without an audit | useful; the defects above come first |
| New key for stored documents | needed before production; invisible to users |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
