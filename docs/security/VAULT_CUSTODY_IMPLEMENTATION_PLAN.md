# Vault custody — implementation plan for Model 2

Sprint 06.9. This is a plan only. **Nothing in it has been executed.**

- Vault was not started; no unseal, no rekey.
- No share, key, certificate, token or policy was created, changed, exported or deleted.
- The pilot configuration is unchanged. No secret was opened or copied.

| | |
|---|---|
| Decision | Model 2 approved on 2026-12-18 as the direction for the pilot, **on condition that custody and recovery are verified** |
| Assessment | `docs/security/VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md` |
| First outline | `docs/security/VAULT_CUSTODY_MODEL2_PLAN.md` (this plan replaces its §1–§3 in detail) |
| Risk | R49 in `docs/RISK_REGISTER.md` |

**Placeholders:** `PLACEHOLDER-…` marks information that only the administrator can
provide. No person or place is invented here. Holders 4 and 5 are **not assumed to
exist**.

---

## 1. Verified configuration (starting point)

Everything below was checked from files and public metadata only.

| Item | Value | How it was checked |
|---|---|---|
| Seal | Shamir, no `seal` stanza | `infra/pilot/vault/vault.hcl`, `vault-2.hcl`, `vault-3.hcl` |
| Shares / threshold | 5 / 3 | `infra/pilot/vaultctl.py` (`cmd_init`, `cmd_rekey`) |
| Raft | 3 nodes on one host | the HCL files, `infra/pilot/compose.yml` |
| Current shares | `secrets/custodians/unseal_key_{1..5}.pgp`, base64 OpenPGP, 689 bytes, `0400 root` | file metadata |
| Share encryption | public-key encrypted session key packet (version 3, RSA), then an encrypted data packet | `gpg --list-packets` with an empty keyring, on the ciphertext |
| Recipients | share N is encrypted to custodian N's key; the 5 key IDs are distinct | key ID compared with the fingerprints |
| Custodian keys | 5 RSA-3072 primary keys, created 2026-12-13, **no expiry**, one key used for encryption, signing and certification (no separate encryption subkey), UID `pilot-custodian-N <custodian-N@pilot.cyberaudit.test>` | public key files `secrets/custodians/pgp/custodian-N.pub` |
| Private keys | **on the pilot host**: `secrets/custodians/pgp/custodian-N/private-keys-v1.d/` (one key file each). Revocation certificates (`openpgp-revocs.d/`) are on the same host | directory metadata |
| Passphrase on private keys | **NOT EXECUTED**: it cannot be checked without opening the private key files. Treat them as unprotected | — |
| Retired shares | `secrets/custodians/retired/20261213T172440Z/unseal_key_{1..5}`, **plaintext**, 45 bytes each | file metadata |
| DR kit | `secrets/custodians/dr-kit/`: backup passphrase and archive reader credential only; **no shares**; **on the pilot host** | file metadata, `vaultctl.py escrow` |
| Backups | each set may hold `vault.snap.enc` (raft snapshot, encrypted with the backup passphrase), the database, objects and non-secret configuration. **No share and no custodian key** | `infra/backup/backup.sh`, compose mounts |
| Pilot state | stopped; Docker daemon not running; Vault sealed | `docker info` fails |

Fingerprints of the current custodian keys (public data):

| Key | Fingerprint |
|---|---|
| custodian-1 | `9CDD2A7DBFB11BD4027100833B36FD49E052D41B` |
| custodian-2 | `E8C088C063B1CF96DF04115C47F4A8FD59B78468` |
| custodian-3 | `C7E8BDBB08E8C8D79B4B8DE22596BFD7DAC8646F` |
| custodian-4 | `D7BB616840F74A0116278951B4FDD490B23E63AD` |
| custodian-5 | `A9861AA5E7CA9C4341F9B4D21CE7CB57D4170C44` |

These keys belong to **test identities**. Model 2 replaces them with keys generated on
hardware tokens. They are not migrated.

---

## 2. Planned distribution of the five shares

**Rule (corrected, Sprint 06.9):**

- **No single location** holds more than two shares.
- **No person other than the administrator** can obtain three shares alone.
- **The administrator can obtain three shares alone:** shares 1 + 2 + 3, by visiting
  LOC-1, LOC-2 and the safe at LOC-3. This is a deliberate property of Model 2 while
  there is one administrator. It is the price of a recovery that does not depend on
  other people.

**There is no dual control against the administrator.** The administrator is a single
point of compromise (§2.2).

| | Share 1 | Share 2 | Share 3 | Share 4 | Share 5 |
|---|---|---|---|---|---|
| **Holder** | administrator (`PLACEHOLDER-ADMIN-NAME`) | administrator | `PLACEHOLDER-SAFE-PROVIDER` (an access-controlled safe chosen by the administrator; the administrator is the renter) | `PLACEHOLDER-HOLDER-4` (independent of the administrator; **not yet named**) | `PLACEHOLDER-HOLDER-5` (independent of the administrator and of holder 4; **not yet named**) |
| **Physical location** | `PLACEHOLDER-LOC-1` (carried, or the administrator's primary site) | `PLACEHOLDER-LOC-2` (a second site; different building, not with LOC-1) | `PLACEHOLDER-LOC-3` (the safe of `PLACEHOLDER-SAFE-PROVIDER`) | `PLACEHOLDER-LOC-4` (holder 4's safe) | `PLACEHOLDER-LOC-5` (holder 5's safe) |
| **Protection** | hardware token T1: the private key is generated on the card and cannot be exported; user PIN; the encrypted share file is kept with it | token T2 in a tamper-evident envelope `PLACEHOLDER-ENV-2` | token T3 + the share file in envelope `PLACEHOLDER-ENV-3`. T3's PIN is **not** in the safe: the administrator memorises it, and a sealed copy (`PLACEHOLDER-ENV-3-PIN`) is held by holder 5 for the succession path (§2.3) | token T4 + the share file, sealed envelope `PLACEHOLDER-ENV-4`; holder 4 sets the PIN | token T5 + the share file, sealed envelope `PLACEHOLDER-ENV-5`; holder 5 sets the PIN |
| **Authorised access** | administrator | administrator | the renter (administrator); the successor (`PLACEHOLDER-SUCCESSOR`) **only if registered in advance** with `PLACEHOLDER-SAFE-PROVIDER` as an authorised person (§2.3) | holder 4 only; released under the escrow agreement (§2.1) | holder 5 only; released under the escrow agreement |
| **Recovery use** | holder decrypts locally on T1, submits the share | the same, with T2 | the administrator or the registered successor collects the envelope; the provider records the visit | holder 4 decrypts on T4 and submits, or hands over T4 against a receipt | as share 4 |
| **Loss risk** | M (carried device: loss, theft, damage) | L | L (but the provider's access hours limit availability) | M (person availability, change of employer or office) | M |
| **Periodic check** | every 6 months: decrypt test on an isolated test Vault (§6, E) | every 6 months (envelope opened under the log, re-sealed with a new number) | every 6 months: envelope integrity; decrypt test every 12 months | every 6 months: holder confirms possession and envelope integrity; decrypt test every 12 months | as share 4 |

**Who can reach the threshold:**

| Combination | Can unseal? | Comment |
|---|---|---|
| Administrator alone: 1 + 2 + 3 | **Yes**, within the safe's access hours | **by design**: there is no dual control against the administrator (§2.2) |
| A thief at LOC-1 or LOC-2 | **No**: at most 1 share; the T1/T2 PINs are memorised by the administrator | |
| The safe at LOC-3 alone | **No**: 1 share, without its PIN | |
| Holders 4 + 5 together | **No**: 2 shares | |
| Holders 4 + 5 + the successor (share 3 from the safe, T3's PIN from holder 5) | **Yes** | the succession path (administrator unavailable, §2.3) |
| Holder 5 alone (share 5 + T3's PIN envelope) | **No**: 1 share; the PIN is useless without T3 | |
| Administrator + 1 cooperating holder: 1 + 2 + 4 | **Yes** | **separation does not stop an administrator who gets one holder to cooperate**. Only real dual control (Model 1 or 3, with more than one administrator) does |

### 2.1 Escrow conditions (holders 4 and 5)

To be agreed in writing, with legal advice (`PLACEHOLDER-ESCROW-AGREEMENT`). A holder
releases a share only when **all** of these hold:

1. **A valid request.** One of:
   - a written request signed by the administrator; the holder confirms it on a phone
     number registered in advance;
   - the succession letter plus the successor's identity document, checked against
     the agreement.
2. **A record and a notice.** The holder records the date, the requester and the
   reason, and informs the other independent holder.
3. **No copy.** The holder hands over the token or envelope against a receipt, or
   submits the share themselves. They never copy it, photograph it or send it
   electronically.

---

### 2.2 Risk: compromise of the administrator

Model 2 does **not** protect against the administrator. Physical separation protects
against theft from **one** place and against the loss of the administrator. It does not
protect against the administrator's own will, coercion or the takeover of their
accounts or devices.

| Threat | Can it reach 3 shares? | What exists | What is missing |
|---|---|---|---|
| Malicious or coerced administrator | **Yes**: 1 + 2 + 3, alone | detective only: the `VaultRootTokenGenerated` alert, the Vault audit log in WORM, the safe provider's visit record, the holders' notification duty | preventive dual control. It needs a second, independent administrator (Model 1) or auto-unseal with KMS administration held by someone else (Model 3) |
| Administrator + one cooperating holder | **Yes**: 1 + 2 + 4 or 1 + 2 + 5 | as above, plus the other holder is informed when a share is released (§2.1) | the same |
| Takeover of the administrator's devices (theft of T1 and T2 plus their PINs) | 2 shares; a third needs the safe (visit record) | PINs are memorised, with a 3-try lock | — |
| Administrator account compromise (Vault login) | does not give shares; it gives what the `admin-infra` policy allows | TOTP MFA, admin CIDR, audit log | — |

**Consequence:**

- The detective controls show **after the fact** that the threshold was used.
- Nothing in Model 2 stops the administrator from using it.
- This limitation stays as long as the administrator is the only person with
  administrative rights. It is part of R49, and the administrator accepts it in
  writing (decision D10, `VAULT_CUSTODY_REGISTERS.md` §10).

### 2.3 Successor access to share 3 (administrator unavailable)

Share 3 is in a safe rented by the administrator. When the administrator is
unavailable (illness, incapacity, death, unreachable), the successor can open the safe
**only** in one of these ways:

1. **Preferred:** the successor is registered **in advance** with
   `PLACEHOLDER-SAFE-PROVIDER` as an authorised co-user or proxy for the safe, under
   the provider's own rules (`PLACEHOLDER-SAFE-ACCESS-RULES`, to be obtained from the
   provider in writing). With this, access needs only the successor's identification
   at the provider.
2. **Without advance registration:** access goes through the provider's procedure for
   an unavailable or deceased renter. It may need a court or notarial act. **Its
   duration is unknown and may be long.** This is not acceptable as the only path;
   registration (1) is a precondition of stage C
   (`VAULT_CUSTODY_REGISTERS.md` §11).

**Procedure:**

1. **The trigger.** One of:
   - the administrator cannot be reached for `PLACEHOLDER-UNAVAILABILITY-PERIOD`;
   - a documented incapacity.
   Holder 4 or 5 confirms the trigger with the other.
2. **The successor opens the succession letter** (`PLACEHOLDER-SUCCESSION-LETTER`
   location) and follows it.
3. **The successor retrieves envelope `PLACEHOLDER-ENV-3`** from the safe, as a
   registered authorised person. The provider records the visit.
4. **Holder 5 releases the sealed envelope with T3's PIN** to the successor, under
   §2.1: identity check, a record, and a notice to holder 4.
5. **Holders 4 and 5 release their shares** under §2.1, by entering them themselves
   or by handing over the token against a receipt.
6. **Recovery** follows `VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md` §5, including the
   stop criteria.
7. **Afterwards:** a rekey to new holders as soon as possible (it needs 3 shares). The
   successor becomes the administrator or appoints one.

**Note:** the successor alone holds at most share 3. Holder 5 holds share 5 and T3's
PIN, but not T3. Nobody in the succession path reaches 3 shares without the other two
parties.

### 2.4 The sixth hardware token (T6)

T6 is a **spare device only**:

- **No key.** It is bought together with T1–T5 and kept factory-new, sealed, with no
  key generated on it. It is not a sixth share and cannot decrypt anything.
- **Location.** It is stored at `PLACEHOLDER-LOC-T6`, which must not be LOC-3; for
  example LOC-2, sealed and recorded in the register.
- **Use.** Only to replace a token that is lost, broken or used up (PIN blocked):
  1. a new key is generated **on T6**, at a ceremony (stage C conditions);
  2. a **rekey** (stage D, needs 3 working shares) encrypts a new share to T6's key;
  3. T6 then takes the place of the lost token in the register.
- **Never a copy.** A copy of another token's private key is never put on T6; the
  keys cannot be exported, by design.
- **Replacement.** Once T6 is used, buy and record a new spare.

**No key is generated or imported on any token in this sprint.**

## 3. Protection of the PGP private keys

### 3.1 Current state (analysis)

| Aspect | Finding |
|---|---|
| Location | all 5 private keys are in GnuPG keyrings under `secrets/custodians/pgp/custodian-N/` on the pilot host, next to the shares they decrypt |
| Passphrase | NOT EXECUTED (it would need the private key files). Treat them as **unprotected**: root on the host decrypts all 5 shares |
| Algorithm | RSA-3072, one key used for encryption, signing and certification; no separate encryption subkey; no expiry |
| Revocation certificates | generated by GnuPG and stored next to the keys, on the same host |
| Recovery | none: no backup of the private keys exists off the host. If the host is lost, every share is undecryptable |
| Identities | test identities only (`*.pilot.cyberaudit.test`) |

### 3.2 Proposal

1. **Hardware tokens, one per share** (T1–T5, plus the spare T6, which holds no key, §2.4):
   - OpenPGP smartcards or USB tokens that generate the key **on the device** and
     keep it non-exportable;
   - for example a YubiKey 5 series (OpenPGP applet) or a Nitrokey 3, or an
     equivalent FIPS 140-2/3 validated device;
   - key: RSA-3072/4096, or ECC (Curve25519/P-384) where the device supports it;
   - a separate encryption subkey;
   - an expiry of 2 years, extended at the periodic check;
   - a user PIN plus an admin PIN; retry counter 3.
2. **No backup of a token's private key.** The redundancy is the Shamir scheme itself:
   5 shares, 3 needed. A lost token means a lost share, not a copy to restore. Making
   key backups would add copies that must themselves be guarded, which this design
   avoids.
3. **Separate the keys from the shares.** A share file is ciphertext and can sit with
   its token in the same envelope, because one share alone is useless. A token never
   sits with **another** share, and never at the same location as 2 other shares.
4. **Revocation certificates:** generate one per token key, print it, and keep it at a
   location **different** from its token (for example, T4's certificate with the
   administrator, sealed). Use it only to mark a lost key as invalid; it does not
   recover anything.
5. **Rotation:**
   - Token keys are not rotated on a schedule; Shamir shares are re-issued instead.
   - A rekey is run when a holder changes, a token is lost or damaged, an exposure is
     suspected, or every 24 months at the latest.
   - A rekey always produces 5 new shares encrypted to the current token keys.
6. **Revocation:**
   - When a token is lost, publish nothing. The share it protects is invalidated by
     the next rekey, which needs 3 working shares (§5, D).
   - Record the revocation certificate as used.
7. **Retire the test identities** after the migration is proven (§5, G):
   - destroy the on-host keyrings;
   - after that, the current `.pgp` shares cannot be decrypted, which is intended.

---

## 4. Retired shares and old snapshots

### 4.1 Which snapshots depend on the retired shares

- **The rekey:** run on **2026-12-13T17:24:40Z**
  (`docs/evidence/sprint-06-4/r30-rekey.log`, folder name of `retired/`).
- **What depends on the retired shares:** every Vault raft snapshot taken before that
  time. A forced snapshot restore brings back the keyring of its time, so it can only
  be unsealed with the shares that were current then, the retired set.
- **Snapshots in the primary archive:** the backup sets recorded in the evidence
  (`docs/evidence/sprint-06-5/r38-archive-verify.json`, `docs/OPERATIONS.md`), that is
  every set **earlier than 20261213T172440Z**. The last of them is
  `cyberaudit-20261213T171500Z`.

| Set (examples, the full list is in the evidence) | Primary retain-until (COMPLIANCE) |
|---|---|
| `cyberaudit-20261212T124442Z` … `cyberaudit-20261212T174501Z` | 2027-01-16 |
| `cyberaudit-20261213T170000Z` | 2027-01-17T17:00:05Z |
| `cyberaudit-20261213T171500Z` (last before the rekey) | **2027-01-17T17:15:03Z** |

**Not proven:**

1. Whether every pre-rekey set actually contains `vault.snap.enc`. It is included
   only when the backup job has a Vault token; the evidence records 4 files for these
   sets. Opening the sets would need the backup passphrase: **NOT EXECUTED**. Plan for
   the worst case: every one of them does.
2. The **secondary archive** keeps its own copies. Its retention is 35 days from the
   copy date (default bucket retention, `infra/archive-replica/replicate.py`), and the
   first copies were made in Sprint 06.6, so expect about **2027-01-21**. The real
   dates need a listing of the secondary: **NOT EXECUTED** (services stopped,
   credentials needed).
3. Retention does not mean deletion. After its retain-until date an object **can** be
   deleted, but it stays until something deletes it. Pre-rekey snapshots may still
   exist after these dates.
4. Snapshots made outside the backup job (drills, the scratch directories of earlier
   sprints). Their absence cannot be shown without searching hosts and media: **NOT
   EXECUTED**.

### 4.2 Earliest safe date for destroying the retired shares

The retired shares may be destroyed only when **all** of these are true:

1. The date is after **2027-01-21** (the later of the primary, 2027-01-17, and the
   estimated secondary, about 2027-01-21).
2. A listing of **both** archives shows that no set earlier than
   `20261213T172440Z` is left. Alternatively, the administrator decides in writing
   that the remaining pre-rekey sets will be deleted, or accepted as unrestorable.
3. No other copy of a pre-rekey snapshot is known.
4. A **current** snapshot taken after the rekey has been restored and unsealed with
   the **current** shares in an isolated test (§5, F). This proves that the newer
   backups do not need the retired set.

Until then the **risk stays open**. Nothing is deleted in this sprint.

**Meanwhile (proposal, needs approval):**

- move the retired set **off the host**, as a sealed archive, to `PLACEHOLDER-LOC-3`
  (the safe at LOC-3);
- keep it there until the conditions above are met, then destroy it with a witness or
  under the log.

**The same rule after the Model 2 rekey (D):** the shares in use today become a second
retired set. The same conditions apply to it, with the new rekey time and its +35 days.

---

## 5. External DR kit

**The DR kit is NOT operational.** It will be declared operational only after its
physical existence and a full recovery from it have been shown (§6, F).

### 5.1 Contents

| # | Component | What it is | Where it is kept | Protection |
|---|---|---|---|---|
| K1 | Unseal shares | the **shares themselves are not in the kit**. The kit lists which holders to call (§2), and recovery needs 3 holders | holders | tokens + envelopes |
| K2 | Backup passphrase | decrypts every backup set, including `vault.snap.enc` (today in `secrets/custodians/dr-kit/` on the host) | `PLACEHOLDER-LOC-3` (safe) + `PLACEHOLDER-LOC-2` | printed or on encrypted USB media, in a sealed envelope; **never** with 3 shares |
| K3 | Archive reader credential | read-only access to the WORM archive (rotation pending, R48) | as K2 | as K2 |
| K4 | Share register | holder, location, token serial number, key fingerprint, envelope numbers, dates. **No values** | LOC-1, LOC-3, holder 5 | paper, signed |
| K5 | Recovery runbook | `VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md` §5, `docs/OPERATIONS.md` §15 and §23, this plan | with K4; also in the repository | printed copy |
| K6 | Tooling | `vaultctl.py`, `infra/backup/restore.sh`, pinned image digests, `pilot_ca.crt` | repository (read-only clone on encrypted media) | read-only medium |
| K7 | Off-site copy of the backups | the backup sets (Vault snapshot, database, objects, WAL) on infrastructure **not on the pilot host** | **NOT AVAILABLE**: needs an independent archive (R38) | WORM at another provider |
| K8 | Contact list | holders, successor, safe provider, legal contact | with K4 | paper |
| K9 | Retired-share archive (temporary) | §4.2 | `PLACEHOLDER-LOC-3` | sealed, with a destruction date |

**Rule:** K2/K3 are never stored together with two or more shares. A person holding
K2 plus 3 shares could decrypt every backup and unseal Vault.

### 5.2 Integrity checks of the kit

- **Every 6 months:**
  - every envelope's serial number matches the register;
  - K6 can be read, and its hashes match the repository tag;
  - K2 decrypts the **latest** backup set's `MANIFEST` HMAC in an isolated
    environment, then `restore.sh --extract` verifies every hash.
- **Every year:** a full DR drill (§6, F) from the kit plus 3 holders, on separate
  infrastructure, without access to the pilot host.

### 5.3 Access control

- Whoever opens an envelope records the date, the reason and the new envelope number.
- The safe at LOC-3 has a visit record kept by its provider.
- A kit that is opened without a record is treated as compromised: run a rekey and
  rotate K2/K3.

### 5.4 Recovery procedure

The procedure is the one in `VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md` §5 (stop
criteria, identity, integrity, steps, checks, logging, rollback). The DR kit provides
its inputs: K2, K3, K4, K5 and K6, plus 3 shares from the holders, plus K7. **K7 does
not exist yet**, so a recovery after the loss of the pilot host is **not possible
today**.

---

## 6. Migration plan (stages A–H, none executed)

**Global stop rule:** if any stage's stop criterion is met, stop, record it, and do not
go on to the next stage. **Nothing is destroyed before stage G.**

### A. Preparation and checks

- **Owner:** administrator.
- **Preconditions:**
  - this plan is approved;
  - the date is fixed (`PLACEHOLDER-DATE`).
- **Actions:**
  1. Read the plan and the assessment.
  2. Order tokens T1–T5 plus the spare T6 (no key, §2.4), tamper-evident envelopes and encrypted USB
     media.
  3. Rent the safe at LOC-3 and obtain its access rules in writing (§2.3).
  4. Prepare an **air-gapped workstation**: live OS, no network, no persistent disk.
     Tokens are initialised on it.
- **Expected result:**
  - all materials are on hand and recorded;
  - the workstation is ready.
- **Checks:**
  - token serial numbers are recorded;
  - the tokens are genuine (vendor attestation where available);
  - the envelope serial numbers are recorded.
- **Stop if:**
  - a token fails attestation;
  - fewer than 5 working tokens are available.
- **Rollback:** none needed; nothing has changed.

### B. Confirm the five holders and locations

- **Owner:** administrator (holders 4 and 5 confirm in writing).
- **Preconditions:** A done.
- **Actions:**
  1. Name holders 4 and 5 and the successor.
  2. Sign the escrow agreement (§2.1).
  3. Confirm LOC-1 to LOC-5.
  4. Write the succession letter.
- **Expected result:** every `PLACEHOLDER-*` in §2 is filled in the **paper** register
  only. Names may be recorded in the repository only with the holders' consent.
- **Checks:**
  - no person or place holds 3 shares (the table in §2);
  - holders 4 and 5 are independent of the administrator and of each other.
- **Stop if:**
  - either independent holder is missing: **Model 2 cannot start**, and the current
    state (R49) continues;
  - any person or place would hold 3 shares.
- **Rollback:** none.

### C. Prepare the devices and media

- **Owners:** administrator; holders 4 and 5 set their own PINs.
- **Preconditions:** B done.
- **Actions:**
  1. On the air-gapped workstation, generate on each token an encryption key, with
     an expiry and a non-exportable private key.
  2. Export **public keys only** (`token-N.pub`).
  3. Generate and print the revocation certificates.
  4. Set the PINs:
     - holders 4 and 5 set theirs themselves;
     - the administrator sets T1 to T3;
     - T3's PIN is memorised by the administrator; a sealed copy
       (`PLACEHOLDER-ENV-3-PIN`) goes to holder 5 (§2.3), never into the safe with T3.
  5. T6 stays factory-new and sealed (§2.4).
- **Expected result:** 5 public keys, each fingerprint recorded in the register.
- **Checks:**
  - each public key is imported on the pilot bastion and its fingerprint matches
    the register;
  - a test message encrypted to each public key is decrypted on its token. This is a
    test message, not a share.
- **Stop if:**
  - any token fails the test-message decryption;
  - any fingerprint does not match.
- **Rollback:** reset the token and generate the key again. No Vault material is
  involved yet.

### D. Controlled rekey, 5 shares / threshold 3

- **Owner:** administrator. The bastion operator role is held by the administrator.
- **Preconditions:**
  - C done;
  - the pilot was brought back with the **current** shares (H1, a separate approval);
  - a verified backup was taken right before (`backup-verify` ok);
  - all 3 raft nodes are unsealed, and `vaultctl.py cluster` shows 3 peers and a
    leader;
  - no break-glass token is outstanding.
- **Actions:**
  1. Run `vaultctl.py rekey <3 current shares> --pgp token-1.pub … token-5.pub`:
     - `secret_shares` stays 5 and `secret_threshold` stays 3;
     - the new shares are written only as ciphertext;
     - the plaintext never exists on the host.
  2. Optional, and needs a separate approval for a code change: add Vault rekey
     **verification** (`require_verification`) to `vaultctl.py`. The new shares then
     become active only after 3 of them have been re-entered.
  3. Take a new raft snapshot and a new backup set right away.
- **Expected result:**
  - Vault reports the rekey complete, with 5 shares and threshold 3;
  - the old shares move to `retired/<time>`, so that pre-rekey snapshots stay
    restorable.
- **Checks:**
  - `sys/seal-status` shows `t: 3`, `n: 5`;
  - the audit log has the rekey entries;
  - the 5 new share files exist and are ciphertext addressed to the token key IDs
    (`gpg --list-packets`, as in §1).
- **Stop if:**
  - the quorum is not reached; the rekey then cancels itself and the old shares stay
    valid;
  - an output is unexpected;
  - an alert fires.
- **Rollback:**
  - If the rekey **did not complete**, nothing changed.
  - If it **completed** but the new shares fail at stage E, the old shares no longer
    unseal the **running** Vault. The only way back is a second rekey from 3 new
    shares, or, as a last resort, restoring the pre-rekey snapshot with the old
    shares. For this reason the optional verification (step D.2) is strongly
    recommended. Stage E tests the new shares on an isolated copy, so production
    is never restarted before they are proven.

### E. Check every new share

Test on an isolated copy first. Production is restarted only at the end.

- **Owners:** each holder, for their own share.
- **Preconditions:**
  - D done;
  - production Vault stays **unsealed and running**. It is not restarted until step 3.
- **Actions:**
  1. On an **isolated** throw-away Vault (separate machine or VM, no network to the
     pilot), restore the post-rekey snapshot taken in D.3 (`vaultctl.py dr-vault`
     procedure).
     - Unseal it with T1 + T2 + T3.
     - Restart the throw-away Vault, then unseal it again with T3 + T4 + T5.
     - Each holder decrypts on their own token and types the share straight into the
       unseal prompt.
  2. Destroy the throw-away Vault and its storage.
  3. Only after steps 1–2 have passed: plan a restart of production and unseal it with
     3 new shares, with the holders on call.
- **Expected result:**
  - every one of the 5 new shares has taken part in at least one successful unseal
    of the isolated copy;
  - production unseals with the new shares after its restart.
- **Checks:**
  - `sealed: false` after each round;
  - `vaultctl.py cluster` OK in production after step 3;
  - the log records the token serial numbers, never values.
- **Stop if:** any share fails in step 1.
  - Do **not** restart production; it is still unsealed and working.
  - Do not distribute the shares.
  - Fix it with a new rekey from 3 working new shares (stage D again), or with the
    rekey verification of D.2.
- **Rollback:**
  - Production is unaffected as long as it is not restarted.
  - If production is restarted and the new shares fail, see D (last resort: restore
    the pre-rekey snapshot with the old shares, which are kept until stage G).

### F. Check recovery and backup

- **Owner:** administrator, with holders as needed.
- **Preconditions:** E done.
- **Actions:**
  1. On **separate, isolated** infrastructure (not the pilot host), restore the backup
     set taken in D.3 (`restore.sh --extract`, `vaultctl.py dr-vault`).
  2. Unseal it with 3 **new** shares.
  3. Run the DR checks: database, objects, service secrets, MFA login.
  4. Tear the isolated environment down.
- **Expected result:** a post-rekey snapshot can be restored with the new shares and the
  off-host DR kit (K2, K3, K5, K6), **without** the pilot host.
- **Checks:**
  - the DR checklist of the assessment, §5.5;
  - the HMAC and all hashes OK.
- **Stop if:**
  - the restore or the unseal fails;
  - any kit item is missing.
  In that case the **DR kit is NOT operational**: keep R49 open and do not start G.
- **Rollback:** tear down the test environment. Production is not touched.

### G. Controlled removal of old material

Only after F has passed, and under the §4.2 conditions for the retired sets.

- **Owner:** administrator, with a witness (holder 5 or the successor) where possible.
- **Preconditions:**
  - F has passed;
  - the shares are distributed (envelopes sealed, receipts signed);
  - the §4.2 conditions are met for each retired set.
- **Actions:**
  1. Remove the test keyrings `secrets/custodians/pgp/custodian-N/` and their
     revocation files from the host.
  2. Remove the on-host `unseal_key_N.pgp` files once their copies are with the
     holders.
  3. Move the DR kit off the host to K2/K3 storage and remove it from the host.
  4. Move the administrators' TOTP seeds and passwords to the administrator's devices;
     remove the expired session tokens.
  5. Retired sets: keep them sealed off the host until the §4.2 date, then destroy
     them.
- **Expected result:** the pilot host holds **no** share, no custodian private key, no
  DR kit and no plaintext retired share.
- **Checks:**
  - `find secrets/custodians -type f` lists only public material (public keys, the
    method ID);
  - a restart and unseal with tokens still works.
- **Stop if:** any copy that is about to be removed is the **only** copy.
- **Rollback:** none for destruction. That is why G comes last, after E and F.

### H. Audit and documentation

- **Owner:** administrator. Holder 5 reviews.
- **Actions:**
  1. Fill in the register (K4).
  2. Record the rekey time and the new retired set with its destruction conditions.
  3. Update R30 and R49.
  4. Correct `docs/OPERATIONS.md` §15 (the DR kit does not hold shares) and §23.1.
  5. Copy the ceremony log and the Vault audit-log extract (no secret values) to the
     WORM archive.
  6. Schedule the 6-monthly and yearly checks.
- **Expected result:** a reviewer can trace every share to a holder, a token and an
  envelope without seeing any value.
- **Checks:** a review by holder 5 against the register.
- **Stop if:** none; this stage is documentation.

---

## 7. Risks and limitations

| Risk | Effect under Model 2 | Remaining exposure |
|---|---|---|
| **Compromised administrator** (malicious, coerced, or account takeover) | can reach 1 + 2 + 3 alone, or 1 + 2 + one cooperating holder | **Not mitigated by physical separation.** Compensations: the `VaultRootTokenGenerated` alert, the Vault audit log in WORM, the safe provider's visit record, holders' notification duties. Real dual control needs a second administrator (Model 1) or auto-unseal with separate KMS administration (Model 3) |
| **Loss of one device** (token or envelope) | 4 shares remain; Vault still recoverable | rekey within 30 days to restore the margin; until then a second loss leaves exactly 3 |
| **Loss of two shares** | 3 remain: recovery possible but with **no margin** | an **immediate** rekey (needs exactly those 3; if one of them fails, Vault and every snapshot made under these shares are lost) |
| **Holder unavailable** | the others still make 3 (for example 1 + 2 + 3) | if the administrator **and** one holder are unavailable, 3 + one holder gives only 2: no recovery. Mitigation: a holder replaced quickly through a rekey |
| **Loss of the main host** | with the shares off the host, Vault **can** be recovered **only if** an off-host backup exists (K7) | **open**: no independent archive exists (R38/R39). Today the loss of the host loses the backups too |
| **DR kit compromised** (K2/K3) | backups can be decrypted, but Vault secrets inside the snapshot still need 3 shares; the database dump, objects and configuration in the set are exposed, because K2 decrypts them | rotate K2 (new passphrase; new backups) and K3; consider the data in existing backups exposed |
| **Physical theft** | one place gives at most 1 share; T3's PIN is kept apart (memorised, and a copy with holder 5) | burglary of LOC-1 and LOC-2 (the administrator's places) gives 2 tokens, which need the memorised PINs: still below 3 |
| **Loss of the PGP keys** | a token's key cannot be backed up by design, so its share is lost | covered by the 5/3 redundancy; rekey on loss |
| **Old snapshots cannot be recovered** | after the retired shares are destroyed, a pre-rekey snapshot cannot be unsealed | accepted only under §4.2 (after retention, a verified newer restore, and an administrator decision) |
| **Rekey goes wrong** (new shares broken) | the running Vault cannot be unsealed with the old shares after a restart | the new shares are tested on an isolated copy before any production restart (E); D.2 verification; the old shares are kept until G |
| **Safe access hours** | recovery outside the provider's hours needs holders 4 and 5 | longer RTO at night or on weekends; accept, or move toward Model 3 |
| **Test identities** | the current keys are test keys on the host until stage G | R49 open |

---

## 8. Decisions needed from the administrator

| # | Decision | Needed for |
|---|---|---|
| D1 | Approve this plan as written | everything |
| D2 | Name holders 4 and 5 and the successor; sign the escrow agreement | B |
| D3 | Choose LOC-1 to LOC-5, LOC-T6, the safe provider; register the successor with the provider | B |
| D4 | Budget and purchase: 6 tokens (5 + spare T6 without a key), envelopes, encrypted media, a safe | A |
| D5 | Bring the pilot back with the current shares (H1) | D |
| D6 | Optional code change: rekey verification in `vaultctl.py` | D (recommended) |
| D7 | Move the retired set and the DR kit off the host before the migration (temporary, sealed) | reduces R49 now |
| D8 | Plan for an independent off-host archive (K7, R38) | F (without it, DR after host loss is impossible) |
| D9 | Date of the ceremony (stages C–F) | C–F |
| D10 | Accept in writing that Model 2 gives **no dual control against the administrator** (§2.2) | C |
| D11 | Choose the holder of T3's PIN copy (holder 5 proposed, §2.3) and LOC-T6 (§2.4) | B |
| D12 | Define the unavailability trigger (`PLACEHOLDER-UNAVAILABILITY-PERIOD`) and the succession letter's location | B |

The registers to fill and the full list of requirements before stage C are in
`VAULT_CUSTODY_REGISTERS.md`.

No stage starts without its decision. Sprint 07 is not started. The product is **not
production-ready**.
