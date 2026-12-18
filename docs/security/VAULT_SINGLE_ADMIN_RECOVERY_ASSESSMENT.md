# Vault custody and single-administrator recovery assessment

Sprint 06.8. This is an assessment only:

- Vault was not started, unsealed or changed;
- no key was generated, exported or replaced;
- no policy, raft setting or break-glass setting was changed;
- no configuration file was modified.

**Status on 2026-12-18:**

- the pilot is stopped, and Vault is sealed;
- the Docker daemon of the pilot host is not running after a host (container)
  restart;
- whether 3 usable shares are available to a real person is **not confirmed**.

---

## 1. Configuration verified from the files

The method: read the configuration, the code and the share files' **metadata** (names,
sizes, modes, OpenPGP recipient key IDs). No secret file content was read or printed.

| Item | Verified value | Source |
|---|---|---|
| Seal mechanism | **Shamir** (no `seal` stanza: no auto-unseal, no KMS/HSM) | `infra/pilot/vault/vault.hcl`, `vault-2.hcl`, `vault-3.hcl` |
| Vault version, image | `hashicorp/vault:1.21` pinned by digest `sha256:4e33b126…fd2569` | `infra/pilot/compose.yml` |
| Storage | integrated raft, 3 nodes (`vault`, `vault-2`, `vault-3`), `retry_join` with TLS, `cluster_name cyberaudit-pilot`, `ui = false` | `vault*.hcl` |
| Shares and threshold | `secret_shares: 5`, `secret_threshold: 3`, at init and at every rekey | `vaultctl.py` `cmd_init`, `cmd_rekey` |
| Last recorded unseal state | `"t": 3`, all nodes unsealed after the rekey | `docs/evidence/sprint-06-4/r30-rekey.log` |
| Share format | 5 files `secrets/custodians/unseal_key_N.pgp`, base64 of an OpenPGP message, 689 bytes each, mode `0400 root:root` | file metadata |
| Share protection | each share is encrypted to a **different** custodian key (the recipient key ID matches the fingerprint of `custodian-N.pub`; see the table below) | `gpg --list-packets` with an empty keyring, run on the ciphertext only |
| Custodian keys | 5 OpenPGP keys, UID `pilot-custodian-N <custodian-N@pilot.cyberaudit.test>` (test identities); each **private key is in `secrets/custodians/pgp/custodian-N/` on the same host** | file metadata |
| Passphrase on the custodian private keys | **not verified**: that would mean opening the private key files. Treat them as unprotected | — |
| Retired shares | `secrets/custodians/retired/20261213T172440Z/unseal_key_1..5`: the **plaintext** shares from before the rekey, 5 files of 45 bytes, `0400` | file metadata |
| Initial root token | revoked: `root_token.initial` is absent (`vaultctl.py finalize`) | file absent |
| Break-glass | `generate-root` with 3 shares; refused while a token is outstanding; `breakglass_root_token` is **absent** (none outstanding). The `breakglass` policy gives only `database/creds/breakglass`. The alert `VaultRootTokenGenerated` (critical) fires on any `sys/generate-root/update` | `vaultctl.py`, `policies/breakglass.hcl`, `loki-rules/audit` |
| Named administrators | `infra-alice`, `infra-dan` (admin-infra), `dba-bob` (admin-dba): userpass + TOTP. Their passwords and TOTP enrolment URLs are on the same host (`custodians/admins/`); expired session tokens of 2026-12-17 remain in `custodians/session/` | file metadata |
| DR kit | `custodians/dr-kit/` holds `backup_passphrase` and `archive_reader.env` only | file metadata; `vaultctl.py escrow` |
| Backups | each backup set contains the Vault raft snapshot, encrypted with the backup passphrase. The configuration included is non-secret only (compose, hcl, policies, specs). **No share and no custodian key is in a backup** | `infra/pilot/compose.yml` (`/pilot-config` mounts), `infra/backup/backup.sh` |
| Location of everything | the same physical host: the 3 Vault nodes, the shares, the 5 custodian private keys, the DR kit, the backups, the primary WORM archive and the secondary archive | R39 |
| `infra/vault/` | does not exist; the Vault configuration is in `infra/pilot/vault/` | — |

Share recipients:

| Share | Recipient key ID | Custodian key fingerprint |
|---|---|---|
| 1 | `3B36FD49E052D41B` | `9CDD…3B36FD49E052D41B` |
| 2 | `47F4A8FD59B78468` | `E8C0…47F4A8FD59B78468` |
| 3 | `2596BFD7DAC8646F` | `C7E8…2596BFD7DAC8646F` |
| 4 | `B4FDD490B23E63AD` | `D7BB…B4FDD490B23E63AD` |
| 5 | `1CE7CB57D4170C44` | `A986…1CE7CB57D4170C44` |

### 1.1 Differences between the documentation and reality

1. **The "independent custodians" are a simulation.**
   - `docs/OPERATIONS.md` §23.1 and the HCL comments say "held by separate
     custodians". The documents also call this a pilot limitation.
   - In reality, one host, one root account and **one person** hold all 5 shares and
     all 5 decryption keys.
   - Effective security: whoever is root on the host can unseal Vault and generate
     root alone. That is **1 of 1**, not 3 of 5.
2. **The DR kit does not contain shares.**
   - `docs/OPERATIONS.md` §15 says: "DR kit (custodians, offline): 3 of the 5 unseal
     key shares, the backup passphrase and the read-only archive credential".
   - `vaultctl.py escrow` writes only the passphrase and the archive credential.
   - The shares exist only in `secrets/custodians/`, on the pilot host.
3. **The DR kit is not offline.** It is a directory on the pilot host.
4. **The plaintext retired shares are still kept.**
   - The documentation says why: snapshots taken before the rekey need them.
   - It does not give a destruction date. With the 35-day retention, backup sets from
     2026-12-12 and 2026-12-13 stay in the archive until about **2027-01-17**.
   - Until then the old shares are a second, unencrypted set of unseal keys.
5. **There are three named administrators, but one human.** `infra-alice`,
   `infra-dan` and `dba-bob` are personas used by a single administrator. The
   separation between DBA and infrastructure roles exists in Vault, not in people.
6. **Every off-host protection is missing.** The documentation assumes off-host
   copies; none exists (R38, R39).

### 1.2 What cannot be verified here

The following could not be checked without starting Vault or opening secret files,
both of which were not allowed:

- the current runtime seal type and status, through `sys/seal-status` (Vault is not
  running);
- whether the shares can still be decrypted and still unseal:
  - the last proof is the Sprint 06.4 rekey test and the unseals of Sprints 06.5–06.7;
  - the pilot ran unsealed on 2026-12-17, so the current shares worked then;
- whether the custodian private keys have a passphrase;
- whether any copy of the shares or keys exists **off this host**, held by the
  administrator. None is documented;
- whether the raft data volumes are intact after the restart. They are in
  `/var/lib/docker`, which was not opened.

---

## 2. Risk analysis for a single administrator

Scale: likelihood and impact are Low / Medium / High.

| # | Scenario | Likelihood (current set-up) | Impact | Availability | Confidentiality | Recovery possible? | Prevention |
|---|---|---|---|---|---|---|---|
| A | The administrator holds all 5 shares (or all 5 decryption keys) | **Certain**: this is the current state | High | good while the person and the material exist | **Weak**: one compromised person, account or host gives full Vault access, including break-glass root; no dual control | yes, while the material exists | separate locations; the decryption keys on hardware tokens; at least 2 shares held outside the administrator's sole control |
| B | The administrator has 1 usable share; the others are unreachable | Medium (when the shares are spread without a recovery plan) | **High** | Vault stays sealed: platform down (fail-closed), backups cannot be restored | not affected | **No**, if fewer than 3 shares can ever be gathered: Shamir has no back door, and the snapshots are useless without 3 shares | an inventory with a periodic proof that the shares work; a time-bounded recovery path through third parties |
| C | Shares in separate places, all controlled by the same person | Medium | Medium | good | better than A against theft from one place; **no protection against the person** (insider, coercion, account takeover) | yes | per-location tamper evidence; at least 2 of 5 with independent holders; alerts on unseal and generate-root |
| D | The administrator loses access to recovery accounts or devices (phone with TOTP, hardware token, password manager) | Medium | High | Vault itself unseals with the shares, but administrator logins (TOTP) can be lost | — | **partly**: shares → `generate-root` (break-glass) → `mfa-reset`. If the shares sit behind the same lost device: no | do not protect the shares with the same factor as the daily login; keep the token PINs and spare tokens in a sealed envelope at a second location |
| E | The only administrator becomes unavailable (illness, death, departure) | Low–Medium, but certain over a long enough period | **High** | nobody can unseal after a restart; the platform stays down | — | only if a documented succession path exists; today **no** | succession: named successors, sealed instructions, shares with independent holders (notary, company officer), a tested call-out |
| F | The main physical host is destroyed | Low–Medium | **Critical** | everything is lost: Vault, the shares, the custodian keys, the DR kit, both archives and the backups | — | **No**: no copy of anything is off the host (R38/R39) | off-host shares and DR kit; an independent archive; a second site |

**Main conclusion:**

- The current set-up combines the **worst of both sides**:
  - one compromise exposes everything (scenarios A and C);
  - one loss destroys everything (scenarios E and F).
- The 3-of-5 threshold is configured correctly in Vault. Its protection is cancelled
  by **where** the material is kept, not by the threshold.

---

## 3. Three models compared (not implemented)

### Model 1 — current Shamir 3 of 5, five independent custodians

| | |
|---|---|
| **Advantages** | true dual control (no person can unseal or generate root alone); the standard Vault model; already implemented and tested (rekey with PGP, break-glass, alerts) |
| **Disadvantages** | needs 5 trustworthy, available people; every host restart needs 3 of them (the RTO depends on people); hard to keep for a single-person company |
| **Cost / dependencies** | people and training; 5 hardware tokens (OpenPGP smartcards); a yearly ceremony |
| **Compromise risk** | low: needs 3 colluding or compromised holders |
| **Loss risk** | medium: 3 of 5 must stay reachable; holders leave over time, and a rekey needs 3 |
| **Operations** | call-out list; quarterly unseal drill; rekey when a holder leaves |
| **Fit for enterprise SaaS** | good for **recovery keys**; poor for routine unseal (restarts at night need 3 people) |

### Model 2 — single administrator with controlled recovery and physically separate copies

Shamir 3 of 5 is **kept**. The change is who holds the shares and where:

- share 1: the administrator, on hardware token 1 (on the person);
- share 2: the administrator, on hardware token 2, at a second location (`PLACEHOLDER-LOC-2`);
- share 3: an access-controlled safe with a visit record, such as a rented
  safe-deposit box (sealed envelope: encrypted share + hardware token
  or paper backup);
- share 4: an independent trusted holder (type to be chosen by the administrator) under a
  written escrow agreement with release conditions;
- share 5: a second independent holder (type to be chosen by the administrator).

  These are holder **types**, not chosen people or institutions; see
  `VAULT_CUSTODY_REGISTERS.md`. The administrator can still obtain shares 1 + 2 + 3
  alone.

No location and no person holds 3 shares.

| | |
|---|---|
| **Advantages** | the administrator can recover alone within hours (shares 1 + 2 + 3), while **no single place** has the threshold; scenario E has a path (shares 4 + 5 + 3, with the succession letter); scenario F is survivable (shares 3, 4, 5 are off-site) |
| **Disadvantages** | the administrator can still reach the threshold alone, so there is **no dual control against the administrator** (accepted while there is one administrator, compensated by alerts and WORM audit logs); the bank box needs access hours |
| **Cost / dependencies** | 3–5 hardware tokens; a safe-deposit box; an escrow agreement; a rekey ceremony (needs 3 current shares) |
| **Compromise risk** | medium: theft from one place is not enough; coercion of the administrator would be (the administrator alone reaches 1 + 2 + 3); the safe plus one administrator location gives only 2 |
| **Loss risk** | low, if the inventory and the drills are kept |
| **Operations** | a share register (who, where, token serial, seal number, date checked); a 6-monthly proof of each share; a sealed succession letter; logged envelope opening |
| **Fit for enterprise SaaS** | acceptable **only for the pilot stage**; enterprise customers will ask for dual control and auto-unseal |

### Model 3 — auto-unseal with an external KMS or HSM

Examples: a cloud KMS (AWS KMS, Google Cloud KMS, Azure Key Vault), Transit on a
separate Vault, or an HSM (PKCS#11, needs Vault Enterprise).

- The unseal is done by the KMS.
- The Shamir shares become **recovery keys**, still 5 with a threshold of 3. They are
  needed only for `generate-root`, recovery and rekey, not for restarts.

| | |
|---|---|
| **Advantages** | restarts need no person, so the RTO does not depend on people; the KMS key never leaves the KMS; KMS use is logged by the provider; standard for SaaS |
| **Disadvantages** | a hard dependency on the KMS: if the KMS key is deleted or access is lost, Vault cannot be unsealed, and recovery keys **cannot** unseal it either. Whoever controls the KMS identity used by the host can unseal; it adds a provider account, its billing and its IAM |
| **Cost / dependencies** | a cloud account (none is available, Sprint 06.6); KMS key costs (low); an HSM is expensive and needs Vault Enterprise for PKCS#11; network access from the host to the KMS |
| **Compromise risk** | moves to the KMS IAM: the KMS administrator must be separate from the host administrator; key deletion protection; MFA |
| **Loss risk** | KMS key deletion or region loss (mitigate with multi-region keys and deletion protection); recovery keys must still be kept as in Model 1 or 2 |
| **Operations** | IAM policy reviews; KMS key rotation; seal migration (`seal` stanza + `vault operator unseal -migrate`, **which needs 3 current shares**) |
| **Fit for enterprise SaaS** | **best**, when combined with Model 1 for the recovery keys and with multi-host raft in separate failure domains |

---

## 4. Recommendation

**Decision (2026-12-18):** the administrator **approved Model 2** for the pilot stage.
Implementation plan: `VAULT_CUSTODY_MODEL2_PLAN.md`. The implementation is **NOT
EXECUTED**: it needs the holders, the hardware and the ceremony go-ahead.


**Pilot stage, single administrator: Model 2.** Keep Shamir 3 of 5 and change custody.

Do not lower the threshold:

- a threshold of 1 would make the security of the whole platform equal to that of
  one file or one token;
- a threshold of 2 of 3 held by one person adds nothing over 3 of 5 held by one
  person;
- the problem is where the material is kept, not the threshold.

**Future SaaS operation: Model 3 plus Model 1.**

- Auto-unseal with a cloud KMS in an account whose administrator is not the host
  administrator.
- Recovery keys 3 of 5 with independent holders (company officers or external
  escrow).
- Raft across 3 hosts in separate failure domains (R39).

**Single administrator for now:**

- Model 2 is the only one that is both **safe** and **workable**:
  - it does not need 3 people at once;
  - it does not put all secrets in one point of compromise;
  - it gives a path when the administrator is unavailable.
- The step after Model 2 is to replace the two administrator-held shares with
  independent holders as soon as a second trusted person exists.

### 4.1 Terms

| Term | Meaning here |
|---|---|
| **Custody** | Who holds each unseal or recovery share, and where. It answers "who could act". |
| **Backup** | Copies of data: database, objects, the Vault raft snapshot. A backup of Vault is useless without the unseal shares (or KMS) that were current when it was taken. |
| **Unseal** | Rebuilding the Vault master key in memory after each start (Shamir: 3 shares; Model 3: the KMS). It gives no access to secrets by itself. |
| **Root access** | A token with the `root` policy. The initial one is revoked; a new one exists only through break-glass. |
| **Break-glass** | Emergency root: `generate-root` with 3 shares, alerted, used for a bounded task, then revoked (`revoke-breakglass`). |
| **Disaster recovery** | Rebuilding the platform on new infrastructure from backups (snapshot + archive) plus the custody material (shares, backup passphrase). It needs both: data without keys, or keys without data, cannot be recovered. |

### 4.2 A safe solution that does not need three people at the same time

Two facts make this possible:

1. **Unseal is not simultaneous.**
   - Vault keeps the unseal progress (`progress` of `t`) until all shares are given,
     the process restarts, or `unseal -reset` is called.
   - Holders can submit their shares one after another, from different places, each
     decrypting their own share locally.
   - What matters is that 3 shares are **available within the recovery window**, not
     that 3 people are present together.
2. **Spread the shares by location and holder (Model 2).**
   - The administrator alone reaches 3 shares only by visiting 3 places, one of them
     a safe with access control and a visit record. This is still the
     administrator acting alone: it is detected afterwards, not prevented.
   - A thief needs 3 places.
   - If the administrator is unavailable, a successor reaches 3 shares through the
     escrow holders.

The longer-term answer to the "three people" problem is auto-unseal (Model 3). It
removes people from routine restarts without lowering the recovery threshold.

---

## 5. Proposed recovery procedure (documented, not executed)

**Scope:** bring a sealed Vault back to service, either after a restart (same host)
or on new infrastructure (DR).

**Rule:** no real key, token or secret value is written in this document, in tickets
or in logs.

### 5.0 Stop criteria (stop and escalate, do not improvise)

Stop and do nothing more if any of these is true:

1. Fewer than **3** shares can be proven available. Do not submit any share, so that
   none is exposed for nothing.
2. A share envelope or token shows tampering (broken seal, wrong serial).
3. The identity of the administrator or successor cannot be verified (§5.1).
4. The backup or snapshot fails its integrity check (§5.2).
5. Vault reports a different seal type or threshold than expected (`type` ≠ `shamir`,
   `t` ≠ 3, `n` ≠ 5). This means the configuration was changed or the data is not
   ours.
6. An unexpected `VaultRootTokenGenerated` or `generate-root` attempt appears in the
   audit log.
7. A break-glass token is already outstanding (`breakglass_root_token` exists).
8. The host itself is suspected compromised. Recover on new infrastructure instead
   (§5.4b).

A lost share **cannot be recovered**. Only a rekey can replace it, and a rekey needs 3
valid shares.

### 5.1 Identity and authorization

1. **The person acting:**
   - **the administrator**: proves identity with hardware token 1 (PIN) and the TOTP
     login of their named Vault account, once Vault is unsealed;
   - **a successor** (scenario E): presents the sealed succession letter and an
     identity document to the escrow holders. The holders check both against the
     escrow agreement before releasing their envelope.
2. **Authorization:** a written authorization in the operations log, with date,
   reason, scope (restart, DR or break-glass) and expected duration.
   - With one administrator, the administrator signs it.
   - When escrow shares are used, the escrow holder countersigns it.
3. **Notification:** before starting, a dated notice goes to the security contact
   list. A second channel is recorded.

### 5.2 Backup integrity (before any DR)

1. `restore.sh --extract <set> <dir>`. It checks the HMAC and every SHA-256, and
   decrypts with the backup passphrase from the DR kit.
2. The snapshot must be no older than the current shares:
   - a snapshot taken before a rekey needs the shares of its time;
   - check the set date against the share register.
3. For a same-host restart, `backup-verify --expected-revision <head>` comes after the
   unseal (§5.5).

### 5.3 Share availability

1. Fill in the share register (holder, location, token serial, seal number, date last
   checked) for every share that will be used. **Values are never recorded.**
2. Before going to Vault, check that at least 3 shares are reachable.
3. Each holder decrypts their own share **locally** with their own token. The share
   goes straight into `vault operator unseal` (or `vaultctl.py unseal`). It is never
   pasted into chat, e-mail or tickets.

### 5.4a Steps: restart on the same host

1. Start only the Vault nodes (`docker compose up -d --no-deps vault vault-2 vault-3`).
2. `sys/seal-status` on each node must show `sealed: true`, `type: shamir`, `t: 3`,
   `n: 5`. Otherwise **stop** (criterion 5).
3. Three holders submit one share each, one after another, to **each** node
   (`vaultctl.py unseal SHARE SHARE SHARE` or per node). Check `progress` after each
   share.
4. When `sealed: false` on all 3 nodes, run `vaultctl.py cluster --user <admin>`. It
   must show 3 raft peers, one leader and autopilot healthy.
5. Start the archive stack, then the pilot (`infra/pilot/start-after-reboot.sh` order).

### 5.4b Steps: disaster recovery on new infrastructure

1. Prepare new empty hosts or volumes.
2. Run `restore.sh --extract` (§5.2).
3. Run `vaultctl.py dr-vault <snapshot>`: a new Vault, forced snapshot restore, then a
   Vault **restart**.
4. Unseal with 3 shares **valid for that snapshot**.
5. Break-glass only if needed: `generate-root` with 3 shares, which raises an alert.
   Use the token only for the listed DR steps (`dr-db`, re-binding AppRoles).
6. Restore the database (`restore.sh` with the 1 h break-glass DB credential) and the
   objects from the archive.
7. Run `vaultctl.py revoke-breakglass`, then confirm the token is refused.

### 5.5 Checks after recovery

- Vault: `sealed: false` on every node; raft peers 3 and a leader; audit devices
  enabled; no `root` token other than the break-glass one (`revoke-breakglass
  --all-root` when in doubt).
- Application secrets: each service starts through `vault_env`. Fail-closed services
  prove access: api ready (`/api/v1/health/ready` 200), worker job, secrets agent
  rendering TLS.
- `db-integrity-check` OK; `db-check-privileges` runtime only;
  `backup-verify --expected-revision <head>` ok.
- An MFA login of the administrator works; a test of each AppRole service passes.
- A new backup set and a new raft snapshot are written right after the recovery.
  Older snapshots may need older shares.

### 5.6 Logging

Record in the operations log (append-only, copied to the WORM archive):

- the authorization;
- the people present or remote;
- the share register entries used (holder and serial only);
- the start and end time of each step;
- the seal-status outputs (no keys);
- the accessor (not the value) of any break-glass token and its revocation time;
- the alerts raised (`VaultRootTokenGenerated` is expected and acknowledged);
- every deviation.

Vault's own audit log records every `sys/unseal`, `sys/generate-root` and token call.

### 5.7 Rollback

- **Same-host restart:**
  - Unseal changes nothing stored. If services misbehave, stop them; Vault can stay
    unsealed or be sealed again with `vault operator seal` (admin, policy permitting).
  - A partial unseal is cleared with `unseal -reset`. The shares already used are not
    consumed.
- **DR:**
  - The old environment (if any) is not touched until the new one passes §5.5.
  - If the new one fails, tear it down. The archive is read-only (COMPLIANCE), so
    nothing is lost.
- **Never as rollback:** a rekey, a change of threshold, or deleting retired shares.
  Each of these is a separate, approved change.

### 5.8 After every recovery

1. Re-seal every share envelope, with new seal numbers in the register.
2. If a share was exposed (decrypted on a host that is not trusted, or seen by an
   unauthorized person): schedule a rekey (needs 3 shares) as a separate, approved
   change.
3. Update the share register and the succession letter if holders changed.

---

## 6. Actions that need human approval (proposals only, none executed)

| # | Proposed action | Why | Needs |
|---|---|---|---|
| H1 | Bring the pilot back (`start-after-reboot.sh`) | the pilot is down; Vault is sealed | 3 shares; administrator decision |
| H2 | Choose Model 2 for the pilot stage (**approved 2026-12-18**) and name the holders of shares 4 and 5 (pending) | removes the single point of compromise and of loss | administrator decision; escrow agreement |
| H3 | Move each custodian private key off the host onto its own hardware token (OpenPGP smartcard), then delete the on-host keyrings **only after** a verified unseal with the off-host material | today root on the host means 1-of-1 | 5 tokens; a ceremony; one rekey with `--pgp` to the token keys (keeps 5/3) |
| H4 | Store the DR kit (backup passphrase, archive reader credential) and a copy of the share register off-host (the safe at LOC-3) | the DR kit is on the host | administrator |
| H5 | Destroy the plaintext retired shares after the last backup set made before the rekey has expired (about 2027-01-17; confirm against the archive listing) | a second, unencrypted set of unseal keys for old snapshots | administrator; check of the oldest backup set first |
| H6 | Remove the expired session tokens from `custodians/session/`; keep the administrator TOTP seeds off the host | they are leftovers on the host | administrator |
| H7 | Correct `docs/OPERATIONS.md` §15: the DR kit does not contain shares | documentation is wrong | approval of the change (no configuration change) |
| H8 | Write the succession letter (named successor, holders, steps of §5) | scenario E | administrator; legal advice |
| H9 | Plan Model 3 (auto-unseal) for SaaS: KMS account with a separate administrator, seal migration with 3 shares | the RTO does not depend on people | a cloud account (none today); a separate sprint |
| H10 | Twice-yearly custody drill: each holder proves their share decrypts (on an isolated Vault test copy, not production) | detects lost shares before they are needed | administrator and holders |

## 7. Remaining risks (after this assessment)

| Risk | Status |
|---|---|
| Root on the pilot host can unseal Vault and generate root alone (scenarios A and C) | **Open**: needs H3 |
| Loss of the host loses Vault, shares, keys, DR kit and archives (scenario F) | **Open**: needs H3, H4, R38, R39 |
| No succession path (scenario E) | **Open**: needs H2, H8 |
| Plaintext retired shares on the host | **Open** until H5 |
| It is unknown whether the custodian private keys have a passphrase | **Not verified** |
| Whether the current shares still unseal | **Not verified** in this sprint (last proof 2026-12-17) |
| The documentation says the DR kit contains shares | **Open**: H7 |
| No auto-unseal: every restart needs share holders | **Open**: Model 3, H9 |

The product is **not production-ready**.
