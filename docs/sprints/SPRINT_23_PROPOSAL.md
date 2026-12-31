# Sprint 23 — proposal: stored files that stay readable, and a new key for them

**Status: PROPOSAL, not started.** Work begins only after the product owner approves
this scope, or a changed version of it.

**Starting point:** Sprint 22 (accepted), commit `93552f5`, branch `claude/awesome-feynman-8tq4ej`.

## 1. Why this sprint

Signed authorisations, evidence, reports and the client's documents are stored encrypted with one key.
If that key leaks, it cannot really be replaced today: new files use the new key, old ones keep the
old one for years. This was a declared gap (`SECURITY.md`, "Known gaps") and is needed before
production.

Preparing this proposal, four defects were found and reproduced with throw-away scripts:

| Fact | Where |
|---|---|
| **Defect, R141.** The steps in `docs/OPERATIONS.md` §3 for a new key do not work with our own Compose files. The settings for the old key and for the key's name never reach the application. Whoever follows the steps can no longer open any earlier file, until the old key is put back | `docker-compose.yml`, `infra/pilot/compose.yml` |
| **Defect, R142.** Wrong settings for the old keys are not noticed at start, also in production. The application starts, then every upload and every download fails | `core/config.py`, `Keyring.from_settings` |
| **Defect, R143.** A new key given under the name of the old one makes the old one be ignored without a word. All earlier files stop opening | `Keyring.from_settings` |
| **Defect, R144.** When a file is missing from the storage, or the storage refuses, the person gets a general server error instead of "not available", and the security log has no trace of it | `S3Storage.get`, download routes |

No file is lost by the first three: the right settings make them readable again.
The fourth was reproduced at the storage layer; the effect on the pages was read in the code.

**Nobody would notice in time.** The files are checked only by a command meant for after a restore.
A file damaged today is found when somebody needs it, perhaps when the good backup is gone.

It can all be built and tested in the repository, with the storage server CI already uses.
The pilot was not checked and not started for this proposal.

### The main risks, and how the design answers them

- **Files destroyed while they are encrypted again.** Every file is read, compared with its recorded
  SHA-256, written, read back and compared again. The old version is removed only after that.
  A file that does not match is left untouched and reported.
- **A file deleted at the end of its term comes back.** Both kinds of work lock the same record.
- **The old key removed too early.** The command says when no file needs it, and the application
  refuses to start without a key that files still need.

## 2. Scope

### 2.1 The defects (first, in a commit of its own)

- Compose passes the name of the key and the earlier keys. For the pilot only the file in the
  repository changes; nothing is applied.
- In staging and production the application refuses to start with earlier keys that are badly
  written, too short, repeated, or under the name of the current one. The message shows no key.
- A missing or refused file gives "not available", and is recorded as an integrity failure.

### 2.2 A new key for stored files

- Two commands for whoever has the server, like those of Sprint 15: `storage-status` counts the files
  for each key; `storage-reencrypt` moves them to the current key. It can be stopped and started again,
  and the platform keeps working meanwhile.
- Each file gets a new data key too, not only a new wrapping of the old one.
- On a storage that keeps versions, the old version is removed. One that is locked until a date
  (Object Lock) cannot be; it is counted and shown with the last date.
- Every kind of stored file is included, and a test compares the list with the database, so that a
  new kind cannot be forgotten.
- Backups made before keep the old key: it has to be kept apart as long as they are kept.

### 2.3 Regular checking of the files

- A nightly job reads a part of the files and compares them with their SHA-256, so that each is
  checked at least once in 30 days.
- **Platform administration, "Stored files":** how many, how many for each key, when each was last
  checked at the latest, how many are missing or damaged. No file names and no client content.
- A missing or damaged file: platform administrators are told once; the organisation it belongs to
  sees it in its security log. Nothing is repaired or deleted by itself.

### 2.4 Security

- No key, value or fingerprint is shown or logged; only the name of a key and counts.
- Only the command line can encrypt again. No page or API does it.
- Approved, signed and published reports keep their exact content and SHA-256.
- PostgreSQL roles do not change. New kinds of events are classified for the security log.

### 2.5 Database

Migration `0029`, reversible: the last check of each file. No existing row is changed.

### 2.6 Tests (synthetic data only)

- **Backend:** the four defects; every kind of file moved; a damaged, missing or changed file left
  as it is; stopping in the middle and going on; the start refused while a needed key is missing.
- **Storage server in CI:** versions and Object Lock.
- **Concurrency:** encrypting again while a file is uploaded, scanned, downloaded and disposed of.
- **Volume:** at least 2 000 files, with the time measured.
- **Vitest and E2E:** the new page, in both languages, with accessibility.

### 2.7 Documentation

`SPRINT_23.md`, ARCHITECTURE, SECURITY, API, OPERATIONS (§3 corrected, new §43 with the steps for a
planned change and for a leaked key), DATABASE, SECURITY_LOG, risk register, roadmap, changelog.

## 3. Out of scope

- **Any change to the pilot or to Vault**, and any real key: none is made, replaced or asked for.
- An external key service (KMS or HSM): needs a provider.
- Repairing a file by itself from a backup. Changing the backups' own passphrase.
- R50, R55, R57, R69, R75, R139, SMTP and QTSP: unchanged.

## 4. Decisions needed before starting

| # | Decision | Proposed default |
|---|---|---|
| Q1 | Encrypt the whole file again, or only wrap its data key again (cheaper, weaker after a leak) | the whole file |
| Q2 | Who may start it | only somebody with access to the server |
| Q3 | How often each file is checked | at least once in 30 days, as a setting |
| Q4 | Who is told about a damaged file | platform administrators; the organisation sees it in its security log |
| Q5 | Start refused when stored files need a key that is missing | yes, in staging and production |

## 5. Acceptance criteria (proposed)

- The four defects are repaired, each shown by a test.
- After `storage-reencrypt`, every file opens without the old key, with the same SHA-256.
- Stopped at any moment, no file is lost and the work can go on.
- A file that is damaged or missing is found by the regular check and never overwritten.
- Files under a legal hold or a term keep both.
- The migration is reversible. All existing tests pass, never weakened. CI is green.
- Documentation is updated and limitations are declared.
- The product is not declared production-ready.

## 6. Alternatives considered

| Theme | Why not now |
|---|---|
| Only the repairs in 2.1 | small and possible at once, if the rest has to wait. Recommended as the minimum |
| Problems and risks written by the client without an audit | the most useful for clients; proposed as the next sprint |
| Sending the log to a SIEM by itself | needs the customer's system to test against |
| AI document analysis | needs decisions on provider, data location and cost |

## 7. Not part of this sprint, but with a date

The pilot's certificates for `vault-2` and `vault-3` expire on **2027-02-11**, and its
internal CA on **2027-03-12** (R37, `docs/OPERATIONS.md` §25.4). Replacing them needs the
people who hold the Vault keys. It cannot be done from the repository.
