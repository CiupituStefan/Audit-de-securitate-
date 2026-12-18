# Vault custody — Model 2 implementation plan (pilot stage)

> **Superseded in detail** by `VAULT_CUSTODY_IMPLEMENTATION_PLAN.md` (Sprint 06.9). That
> plan holds the share distribution, key protection, retired shares, the DR kit and
> migration stages A–H. This file keeps the decision record and the approvals table.

**Decision:** on 2026-12-18 the platform administrator approved **Model 2** for the pilot
stage:

- single administrator, with controlled recovery;
- Shamir **3 of 5 kept**;
- the copies are physically separated.

The assessment and the reasons are in `VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md`.

**Status: NOT EXECUTED.** This plan is documentation only. Nothing is done until the
holders, the hardware and the ceremony date are confirmed, and the administrator gives a
separate go-ahead for the ceremony. No key, share or token value appears here or in
any log. The threshold, the policies, the raft settings and break-glass do not change.

## 1. Target custody

| Share | Holder | Location | Protection | Released to |
|---|---|---|---|---|
| 1 | administrator | carried by the administrator | OpenPGP hardware token 1 (PIN, key generated on the card, not exportable) | administrator |
| 2 | administrator | second location (home safe) | hardware token 2, in a tamper-evident envelope | administrator |
| 3 | bank | safe-deposit box | hardware token 3 + PIN in a separate sealed envelope; a box visit leaves a bank record | administrator, or a successor with the succession letter |
| 4 | independent holder A (e.g. notary or lawyer, under a written escrow agreement) | holder's office safe | hardware token 4 or encrypted share + token, sealed | only under the escrow conditions (§5) |
| 5 | independent holder B (e.g. company officer, co-founder or external security advisor) | holder's own safe | hardware token 5, sealed | only under the escrow conditions (§5) |

Properties:

- No location and no person holds 3 shares.
- The administrator alone can recover within hours with shares 1 + 2 + 3. A visit to
  the bank box is needed, and it is recorded.
- If the administrator is unavailable, a successor can recover with shares 3 + 4 + 5.
- A theft from one location gives at most 1 share. Two locations still give fewer
  than 3.
- **Accepted limitation, approved with Model 2:**
  - there is no dual control against the administrator;
  - compensations:
    - the `VaultRootTokenGenerated` alert;
    - the Vault audit log copied to the WORM archive;
    - the bank visit record;
    - the twice-yearly review by holder B.

## 2. Prerequisites (all required before the ceremony)

| # | Prerequisite | Owner | Status |
|---|---|---|---|
| P1 | Names of holders A and B, and their written acceptance | administrator | **NOT EXECUTED** |
| P2 | Escrow agreement for shares 4 and 5: release conditions, identity checks, notification duty | administrator, legal advice | **NOT EXECUTED** |
| P3 | 5 OpenPGP hardware tokens (plus 1 spare), with serial numbers recorded | administrator | **NOT EXECUTED** |
| P4 | Bank safe-deposit box | administrator | **NOT EXECUTED** |
| P5 | Tamper-evident envelopes with serial numbers | administrator | **NOT EXECUTED** |
| P6 | Pilot running and Vault unsealed with the current shares (H1) | administrator | **NOT EXECUTED** (pilot stopped) |
| P7 | Verified backup just before the ceremony (`backup-verify` ok) | operator | after P6 |
| P8 | Succession letter (named successor, holders, steps of the recovery procedure) | administrator, legal advice | **NOT EXECUTED** |
| P9 | Optional tooling change: `vaultctl.py rekey` with Vault rekey **verification** (`require_verification`), so the new shares become active only after they are proven to work | development, separate approval | **NOT IMPLEMENTED** |

If any of P1–P7 is missing, the ceremony does not start.

## 3. Ceremony (proposed steps)

**Who is present:** the administrator. Holders A and B, or their delegates, receive
their sealed envelopes in person or by registered hand delivery.

### 3.1 Key generation, on the tokens and off the host

1. On each token, generate an OpenPGP encryption key **on the card**; the private key
   never leaves the card.
2. Export only the public keys.
3. Record each token's serial number and key fingerprint in the share register (§4).

### 3.2 Rekey on the pilot

1. Unseal with the current shares (P6).
2. Run `vaultctl.py rekey <3 current shares> --pgp token1.pub … token5.pub`:
   - it keeps 5 shares and threshold 3;
   - each new share is encrypted to one token's public key;
   - the plaintext never exists on the host.
3. If P9 is implemented, each token holder decrypts their share on their own token
   and submits it to the rekey verification before the new shares become active.

### 3.3 Proof before anything is destroyed

1. Restart the three Vault nodes.
2. Unseal them with 3 of the new token shares: for example tokens 1, 2 and 3. Do it
   once more with a different set that includes 4 or 5, when the holders are
   available.
3. Run `vaultctl.py cluster`: 3 peers, one leader.
4. Run `backup-verify` (it must report ok), then take a new backup and a new raft
   snapshot.

### 3.4 Distribution

1. Put the share files and tokens 2, 3, 4 and 5 in sealed envelopes; record the
   envelope serial numbers.
2. Take them to their locations (§1).
3. Hand tokens 4 and 5 over against a signed receipt.

### 3.5 Off-host material, only after 3.3 has succeeded

1. Remove the custodian private keyrings (`secrets/custodians/pgp/custodian-N/`) from
   the host.
2. Remove the on-host share files (`unseal_key_N.pgp`). Their copies now sit with the
   holders.
3. Move the **pre-ceremony** shares off the host to the bank box, as a sealed archive.
   - This covers both the retired plaintext set and the set the ceremony replaces.
   - The snapshots taken before the ceremony need these shares until those backups
     expire (35 days).
   - Destroy that archive after the last such backup set has expired. Write the
     destruction date in the register.
4. Move the DR kit (backup passphrase, archive reader credential) and a copy of the
   share register to the bank box. Remove the DR kit from the host.
5. Move the administrators' TOTP seeds and passwords to the administrator's own
   devices or password manager, and remove them from the host. Remove the expired
   session tokens.

**Rollback:**

- If step 3.3 fails, nothing has been destroyed yet. The old shares are still in
  escrow, the new ones are not used, and the rekey can be repeated.
- Do not run a second rekey without 3 shares that are proven to work.

## 4. Share register (template, values never recorded)

| Share | Holder | Location | Token serial | Key fingerprint | Envelope serial | Sealed on | Last proof (date, how) | Next proof |
|---|---|---|---|---|---|---|---|---|
| 1 | | | | | — | | | |
| 2 | | | | | | | | |
| 3 | | | | | | | | |
| 4 | | | | | | | | |
| 5 | | | | | | | | |

Keep this register:

- with the administrator;
- in the bank box;
- with holder B (fingerprints and serial numbers only).

## 5. Release conditions for the independent holders (template)

A holder releases a share only when all of these hold:

1. **The request is valid.** It is either:
   - a written, signed request from the administrator, or
   - the succession letter plus an identity document of the named successor.
2. **The identity is checked** against the agreement: an identity document plus a
   call to a number registered in advance.
3. **The release is recorded.** The holder notes the date, the person and the reason,
   and informs the other independent holder.
4. **The share is not copied.** The holder hands over the token or envelope and does
   not copy the share.

## 6. Drills and reviews

- **Every 6 months:** each holder proves that their token decrypts their share.
  - Use an **isolated test Vault**: a throw-away Vault restored from a snapshot, as in
    the DR drill.
  - Never use the production unseal.
- **Every year:** an unseal drill with shares 3 + 4 + 5, without the administrator,
  to prove that the succession path works.
- **After any holder change, a lost or damaged token, or a suspected exposure:** run a
  rekey ceremony (it needs 3 working shares).

## 7. Path to SaaS (Model 3 + Model 1)

Model 2 is accepted for the pilot stage only. Before enterprise use:

- auto-unseal with a cloud KMS in an account whose administrator is not the host
  administrator;
- the recovery keys (3 of 5) held by independent holders;
- raft across 3 hosts in separate failure domains (R39).

The seal migration needs 3 working shares, so Model 2 has to be kept healthy until
then.

## 8. Approvals still needed

| # | Approval | Status |
|---|---|---|
| A1 | Model 2 for the pilot stage | **Given** (2026-12-18) |
| A2 | Names of holders A and B, and the escrow agreement (P1, P2) | pending |
| A3 | Purchase of tokens, envelopes and the bank box (P3–P5) | pending |
| A4 | Restart the pilot with the current shares (P6 / H1) | pending |
| A5 | Ceremony date and go-ahead (§3) | pending |
| A6 | Rekey verification in `vaultctl.py` (P9) | pending (optional, a code change) |
| A7 | Correction of `docs/OPERATIONS.md` §15: the DR kit holds no shares (H7) | pending |
