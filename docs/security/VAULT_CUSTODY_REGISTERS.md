# Vault custody — registers and requirements before stage C (Model 2)

**Sprint 06.9, preparation of stages A–B only.** Conditional approval D1.

**Status:** every register below is **empty (PLACEHOLDER)**.

- No person, institution, agreement or location has been chosen or invented.
- No key, share, token, certificate or configuration has been created or changed.
- Vault was not started; no unseal and no rekey were run.

Related documents:

- `VAULT_CUSTODY_IMPLEMENTATION_PLAN.md`: distribution (§2), administrator risk (§2.2),
  successor access (§2.3), spare token T6 (§2.4), stages A–H (§6).
- `VAULT_SINGLE_ADMIN_RECOVERY_ASSESSMENT.md`: recovery procedure (§5).

## 0. Rules for filling in these registers

1. **Only the administrator fills them in, with real data, on paper.**
   - The signed paper copy is the original.
   - Copies are kept at `PLACEHOLDER-LOC-2` and in the safe at `PLACEHOLDER-LOC-3`.
2. **What goes into this repository.**
   - Real names, addresses and contacts go here only with the written consent of each
     person named.
   - Otherwise the repository keeps only the placeholder and a reference such as
     "filled in on paper, version N, date".
3. **What never goes into any register:**
   - PINs, passphrases, shares or keys;
   - safe combinations;
   - safe access codes.
4. **Allowed values.** Each field is one of:
   - a real, confirmed value;
   - `PLACEHOLDER-…`;
   - `NOT DECIDED`.
   An estimate or an example is never entered as a value.
5. **Change log.** Every change is recorded in §9, with the date and a signature.

## 1. Summary of the distribution (target, not executed)

| Share | Holder | Location | Token | PIN |
|---|---|---|---|---|
| 1 | administrator (`PLACEHOLDER-ADMIN-NAME`) | `PLACEHOLDER-LOC-1` | T1 | memorised by the administrator |
| 2 | administrator | `PLACEHOLDER-LOC-2` | T2 | memorised by the administrator |
| 3 | administrator, as the safe's renter | `PLACEHOLDER-LOC-3` (safe of `PLACEHOLDER-SAFE-PROVIDER`) | T3 | memorised by the administrator; a sealed copy with `PLACEHOLDER-T3-PIN-HOLDER` (holder 5 proposed) |
| 4 | `PLACEHOLDER-HOLDER-4` | `PLACEHOLDER-LOC-4` | T4 | memorised by holder 4 |
| 5 | `PLACEHOLDER-HOLDER-5` | `PLACEHOLDER-LOC-5` | T5 | memorised by holder 5 |
| — (spare) | administrator | `PLACEHOLDER-LOC-T6` (not LOC-3) | T6, **no key** | none (factory state) |

**Who can reach 3 shares:**

- **The administrator, alone:** 1 + 2 + 3.
- The administrator with one holder: 1 + 2 + 4, or 1 + 2 + 5.
- The succession path: successor (3) + holder 5 (share 5 and T3's PIN) + holder 4 (4).
- **Nobody else, alone.**

**There is no dual control against the administrator** (plan §2.2).

## 2. Register: holder of share 4

| Field | Value |
|---|---|
| Name | `PLACEHOLDER-HOLDER-4` |
| Type (person or role, chosen by the administrator) | `NOT DECIDED` |
| Independence from the administrator (not a family member, not a subordinate who can be ordered, not living at LOC-1/LOC-2) | `NOT CONFIRMED` |
| Contact (2 channels) | `PLACEHOLDER-HOLDER-4-CONTACT` |
| Location of T4 | `PLACEHOLDER-LOC-4` |
| Written escrow agreement (reference, date, signatures) | `PLACEHOLDER-AGREEMENT-4`, not drafted |
| Release conditions accepted (plan §2.1) | `NO` |
| Accepts the duty to notify the other holder of any release | `NO` |
| Accepts the twice-yearly presence check (plan §2.1) | `NO` |
| Identity check method on release | `PLACEHOLDER-ID-CHECK-4` |
| Deputy, if holder 4 is unavailable | `NOT DECIDED` (a replacement is made by rekey, not by handing over T4) |
| Date of acceptance | — |

## 3. Register: holder of share 5

| Field | Value |
|---|---|
| Name | `PLACEHOLDER-HOLDER-5` |
| Type (chosen by the administrator) | `NOT DECIDED` |
| Independence from the administrator and from holder 4 | `NOT CONFIRMED` |
| Contact (2 channels) | `PLACEHOLDER-HOLDER-5-CONTACT` |
| Location of T5 | `PLACEHOLDER-LOC-5` (different from LOC-4) |
| Written escrow agreement | `PLACEHOLDER-AGREEMENT-5`, not drafted |
| Release conditions accepted | `NO` |
| **Also keeps the sealed envelope with T3's PIN** (plan §2.3) | `NOT DECIDED` (`PLACEHOLDER-T3-PIN-HOLDER`) |
| Accepts releasing T3's PIN only to the registered successor, on the trigger, with a record | `NO` |
| Twice-yearly review (audit log, alerts) | `NO` |
| Date of acceptance | — |

**Note:** holder 5 with T3's PIN still has a single share. The PIN without T3 is
useless; T3 is in the safe.

## 4. Register: successor

| Field | Value |
|---|---|
| Name | `PLACEHOLDER-SUCCESSOR` |
| Role after succession (new administrator, or appoints one) | `NOT DECIDED` |
| Contact (2 channels) | `PLACEHOLDER-SUCCESSOR-CONTACT` |
| **Registered with `PLACEHOLDER-SAFE-PROVIDER` as an authorised person for the safe** | `NO`, a precondition of stage C |
| Evidence of registration (provider document, date) | — |
| Succession letter: location | `PLACEHOLDER-SUCCESSION-LETTER` (not at LOC-1/LOC-2 alone) |
| Succession letter: contents (procedure, holder contacts, plan §2.3); no secrets | not written |
| Unavailability trigger | `PLACEHOLDER-UNAVAILABILITY-PERIOD`, or documented incapacity |
| Who confirms the trigger | holders 4 and 5 together |
| Briefed on the procedure (date) | — |
| Has Vault and Linux skills, or a named technical helper | `NOT CONFIRMED` |

**Successor's path to share 3:**

1. The safe, as a registered authorised person.
2. T3's PIN from `PLACEHOLDER-T3-PIN-HOLDER`.
3. Shares 4 and 5 from their holders, under plan §2.1.

Without advance registration with the provider, access to the safe depends on the
provider's procedure, possibly through legal channels, with an **unknown duration**.

## 5. Register: locations LOC-1 to LOC-5 (and LOC-T6)

| Location | Purpose | Who controls it | Address / description | Physical protection | Different building from | Status |
|---|---|---|---|---|---|---|
| `PLACEHOLDER-LOC-1` | T1 (share 1) | administrator | `NOT DECIDED` | `NOT DECIDED` | LOC-2, LOC-3 | not chosen |
| `PLACEHOLDER-LOC-2` | T2 (share 2); copy of the registers; K2 copy | administrator | `NOT DECIDED` | locked container `NOT DECIDED` | LOC-1, LOC-3 | not chosen |
| `PLACEHOLDER-LOC-3` | T3 (share 3); DR kit K1–K9 (plan §5) | `PLACEHOLDER-SAFE-PROVIDER` (administrator is renter) | `NOT DECIDED` | provider's access control + visit record | LOC-1, LOC-2 | not chosen |
| `PLACEHOLDER-LOC-4` | T4 (share 4) | holder 4 | `NOT DECIDED` | `NOT DECIDED` | LOC-1, LOC-2, LOC-3, LOC-5 | not chosen |
| `PLACEHOLDER-LOC-5` | T5 (share 5); envelope with T3's PIN, if holder 5 accepts it | holder 5 | `NOT DECIDED` | `NOT DECIDED` | LOC-1 to LOC-4 | not chosen |
| `PLACEHOLDER-LOC-T6` | spare T6, no key | administrator | `NOT DECIDED` (must not be LOC-3) | sealed envelope | — | not chosen |

**Rule:** no location holds more than one share. T3 and its PIN are never in the same
place.

## 6. Register: the safe (LOC-3) and its access conditions

| Field | Value |
|---|---|
| Provider | `PLACEHOLDER-SAFE-PROVIDER` (type not chosen) |
| Safe / contract reference | `PLACEHOLDER-SAFE-ID` |
| Renter | administrator |
| Authorised persons (as registered with the provider) | administrator; `PLACEHOLDER-SUCCESSOR` (**not registered**) |
| Access rules, in writing from the provider | `PLACEHOLDER-SAFE-ACCESS-RULES`, not obtained |
| Access hours | `PLACEHOLDER-SAFE-HOURS` |
| Identification required on entry | `PLACEHOLDER-SAFE-ID-REQUIREMENTS` |
| Visit record kept by the provider, and how the administrator can obtain it | `NOT CONFIRMED` |
| Procedure if the renter dies or is incapacitated | `PLACEHOLDER-SAFE-SUCCESSION-RULES`, not obtained |
| Procedure if a key, card or code is lost | `PLACEHOLDER-SAFE-LOSS-RULES` |
| Contract term, cost, renewal date | `NOT DECIDED` |
| Where the safe's key or card is kept (never with T1 alone) | `NOT DECIDED` |
| Contents (planned) | envelope `PLACEHOLDER-ENV-3` (T3); DR kit K1–K9; copy of the registers |

## 7. Register: hardware tokens T1–T6

| Token | Model | Serial number | Purchase evidence | Key fingerprint | Share | Holder | Location | Status |
|---|---|---|---|---|---|---|---|---|
| T1 | `NOT DECIDED` | — | — | — (generated at stage C) | 1 | administrator | LOC-1 | not bought |
| T2 | `NOT DECIDED` | — | — | — | 2 | administrator | LOC-2 | not bought |
| T3 | `NOT DECIDED` | — | — | — | 3 | administrator (safe) | LOC-3 | not bought |
| T4 | `NOT DECIDED` | — | — | — | 4 | holder 4 | LOC-4 | not bought |
| T5 | `NOT DECIDED` | — | — | — | 5 | holder 5 | LOC-5 | not bought |
| T6 | `NOT DECIDED` | — | — | **none: spare, factory state, no key** | none | administrator | LOC-T6 | not bought |

**T6 rules (plan §2.4):**

- No key is generated on T6, and none is imported, until it replaces a lost or broken
  token.
- The replacement is made at a ceremony, followed by a rekey.
- T6 never receives a copy of another token's key.

## 8. Register: sealed envelopes

| Envelope | Contents (no secrets written on the outside) | Serial number of the seal | Location | Sealed by / witness | Date | Last check |
|---|---|---|---|---|---|---|
| `PLACEHOLDER-ENV-2` | T2 | — | LOC-2 | — | — | — |
| `PLACEHOLDER-ENV-3` | T3 | — | LOC-3 | — | — | — |
| `PLACEHOLDER-ENV-3-PIN` | T3's PIN (paper) | — | LOC-5 (proposed) | — | — | — |
| `PLACEHOLDER-ENV-4` | T4 | — | LOC-4 | — | — | — |
| `PLACEHOLDER-ENV-5` | T5 | — | LOC-5 | — | — | — |
| `PLACEHOLDER-ENV-T6` | T6 (no key) | — | LOC-T6 | — | — | — |
| `PLACEHOLDER-ENV-DR` | DR kit K1–K9 (plan §5) | — | LOC-3 | — | — | — |

## 9. Change log

| Date | Change | Register version | Signature |
|---|---|---|---|
| 2026-12-18 | Placeholder registers created (Sprint 06.9, stages A–B preparation) | 0 (empty) | — |
| 2026-12-23 | The administrator wrote "Aprob etapa C" (in the work session, not on paper). Under §12 this authorisation takes effect only when C-01 to C-17 are PASS with evidence. They are not, so stage C stays **NOT EXECUTED**. Nothing was generated, bought or changed, and nobody was named. | 0 (empty) | pending, paper copy |

## 10. Decisions the administrator must provide

| # | Decision | Status |
|---|---|---|
| D2 | Name holders 4 and 5 and the successor; drafts of the escrow agreements | NOT PROVIDED |
| D3 | Choose LOC-1 to LOC-5, LOC-T6 and the safe provider | NOT PROVIDED |
| D4 | Budget and token model (6 tokens: T1–T5, plus T6 without a key); envelopes with serial seals | NOT PROVIDED |
| D5 | Bring the pilot back with the current shares (needed only from stage D) | NOT PROVIDED |
| D7 | Temporarily move the retired shares and the DR kit off the host, sealed | NOT PROVIDED |
| D8 | Independent off-host archive (K7, R38) | NOT PROVIDED |
| D9 | Ceremony date (stages C–F) | NOT PROVIDED |
| D10 | Written acceptance: **no dual control against the administrator**; the administrator alone can obtain 1 + 2 + 3 | NOT PROVIDED |
| D11 | Who keeps the copy of T3's PIN (holder 5 proposed); where T6 is kept | NOT PROVIDED |
| D12 | Unavailability trigger and location of the succession letter | NOT PROVIDED |

## 11. Requirements and evidence before stage C

Stage C (preparing tokens, generating keys on them, media) may be authorised **only
when every line below is PASS**, with the evidence named.

The evidence:

- is kept on paper, at LOC-2 and LOC-3;
- goes into the repository only as a reference, without personal data unless the
  person consents.

| # | Requirement | Evidence required | Status |
|---|---|---|---|
| C-01 | D1 confirmed without conditions, or the conditions met | administrator's written approval, dated | INCOMPLETE (conditional) |
| C-02 | D10 signed: acceptance that the administrator alone reaches 1 + 2 + 3 | signed statement | NOT EXECUTED |
| C-03 | Holder 4 named, independent, has accepted | §2 complete; signed escrow agreement | NOT EXECUTED |
| C-04 | Holder 5 named, independent of the administrator and of holder 4, has accepted | §3 complete; signed escrow agreement | NOT EXECUTED |
| C-05 | Copy of T3's PIN: holder decided and has accepted | §3 line "T3's PIN" = YES; mention in agreement 5 | NOT EXECUTED |
| C-06 | Successor named and has accepted | §4 complete; signed acceptance | NOT EXECUTED |
| C-07 | **Successor registered with the safe provider** | provider's document naming the successor as an authorised person | NOT EXECUTED |
| C-08 | Safe access rules obtained in writing (hours, identification, visit record, renter death or incapacity, loss) | provider's document | NOT EXECUTED |
| C-09 | LOC-1 to LOC-5 and LOC-T6 chosen; one share per location; T3 and its PIN apart | §5 complete, signed by the administrator | NOT EXECUTED |
| C-10 | Six tokens bought, of a model that generates keys on the card with no export (OpenPGP, RSA-3072 or stronger) | invoices; serial numbers in §7; model documentation | NOT EXECUTED |
| C-11 | Tokens checked as factory-new (no keys present) | a check record per token, made at the ceremony | NOT EXECUTED |
| C-12 | Envelopes with serial seals, encrypted media for the DR kit | inventory with seal numbers in §8 | NOT EXECUTED |
| C-13 | Succession letter written, no secrets, stored at `PLACEHOLDER-SUCCESSION-LETTER` | the letter (content checked by the administrator); its location | NOT EXECUTED |
| C-14 | Unavailability trigger defined (D12) | written text in agreements 4 and 5 and in the letter | NOT EXECUTED |
| C-15 | Ceremony planned: date, place, participants, procedure (plan §6 C), witness if any | ceremony plan signed | NOT EXECUTED |
| C-16 | A machine for the ceremony that is not the pilot host, with no network, or a written decision on the machine used | description and decision | NOT EXECUTED |
| C-17 | Pilot status known; a plan to bring it back for stage D (D5) | decision D5 | NOT EXECUTED |
| C-18 | No secret is in the repository, and the registers hold no secrets | the repository's secret scan; a check of the registers | PASS (for this commit) |
| C-19 | The material on the host is unchanged until stage G (shares, retired set, DR kit) | metadata listing before C (names, sizes, permissions, no content) | PASS (Sprint 06.9, read-only) |

## 12. Criteria for authorising stage C

The administrator authorises stage C explicitly, in writing, only when:

1. **C-01 to C-17 are PASS**, with the evidence present. C-18 and C-19 are checked
   again on the day.
2. **Nobody is invented.** Every holder, the successor, the provider and every
   location is real, has accepted in writing, and is in the registers on paper.
3. **The administrator risk is accepted in writing (D10).** No document claims dual
   control against the administrator.
4. **The succession path is possible on paper.**
   - The successor can open the safe (C-07) and obtain T3's PIN (C-05).
   - Holders 4 and 5 can release their shares under the agreements.
5. **Stage C stays reversible.**
   - It generates keys only on the new tokens. It does not touch Vault, the current
     shares, the retired set or the DR kit on the host.
   - Before stage D, the new keys can be thrown away without loss.
6. **No production action in stage C.** No unseal, no rekey, no pilot restart. Those
   belong to stages D–E, each with its own authorisation.

Until then, stage C is **NOT EXECUTED**, and so are stages D–H. Sprint 07 is not
started. The product is not production-ready.
