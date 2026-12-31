# Personal data on the platform — what is held, why, and what happens to it

Sprint 19. For whoever answers a person's request, and for whoever changes the code. The map
itself is code, `apps/api/app/core/personal_data.py`: every text and JSON column of the database
has a class there, and `tests/test_personal_data_map.py` fails when a new column has none.

This is not legal advice and claims no compliance with any law. How long a name must stay in the
records of an audit is for the organisations and a qualified person to decide. **A removal is not
a complete erasure**, and the pages say so.

## What a removal does

| Where | What is there | Why it is held | At a removal |
|---|---|---|---|
| Account | name, address, language | to sign in, to say who did what | the row stays; "Former user `<code>`" and `former-<code>@removed.invalid` take the place of the name and the address |
| Sign-in | password hash, authenticator secret, recovery codes, last sign-in, failed attempts | to sign in | deleted |
| Passkeys and security keys | public key, identifier, counter, the name the person gave it, last use | to sign in | deleted |
| Sessions | IP address, browser, times, how the sign-in was completed | to show and end them | deleted |
| Links | invitations, password resets (only a hash of the link) | single use | deleted |
| Changes of address | the old and the new address, hashes of the two links | to carry out or stop the change | deleted; otherwise after `CA_TECHNICAL_DATA_DAYS` |
| Proposal of a platform administrator | name and address, only until there is an account; a reason | to decide | name and address emptied; who decided and when stay |
| Company accounts | address and identifier at the company's sign-in service | to recognise the person | address and identifier emptied; that a link existed stays |
| Notifications and preferences | what the person was told | to inform | deleted. In others' notifications that name the person, the name is replaced |
| Records that point to the account | tasks, decisions, reviews, histories, signatures | proof of who did what, and when | stay; the name is read from the account, so the code appears |
| Audit log | the address used, the actions | proof; the database lets nobody change it | **stays**, name and address included where they are written. Earlier names and addresses are not shown any more |
| Published reports, their snapshots and signatures | names as they were signed and sent | proof | **stay** |
| Fields made for a person | owners of assets and fixes, signatories, people interviewed | contact, proof | **stay**; changed on their own page where that is still possible |
| Texts written by people | messages, descriptions, notes, reasons | content of the audit | **stay**, not searched |
| Uploaded files | whatever they contain | content of the audit | **stay**, not read |
| Backups, central archive of logs | copies of the above | recovery, proof | **stay** until they expire |

The page "Where the person appears" (Administration, "People's data") and the person's own page
(Settings, "My data") show the same list with the number of places.

An address that bounced stays only as a hash in the list of addresses the platform does not write
to: it does not say whose it is, and without it the platform would write to that address again.

## Technical data with a term

Deleted every hour once older than `CA_TECHNICAL_DATA_DAYS` (90 days): ended or expired sessions,
used or expired links. The unused link of an invitation stays, because it is the only sign that
nobody accepted it. Attempts to sign in with a company account have a shorter term of their own
(Sprint 13). The audit log keeps that a sign-in took place.

## Leaving is not a removal

Whoever leaves an organisation loses the access at once; their account, and what they did, stay.
An invitation nobody accepted can be taken back; the account goes with it completely when it was
invited nowhere else and no record names it.

## A person without an account

An organisation's administrator searches a name or an address under "Members", a platform
administrator under "People's data". Only the fields made for a person are searched. An
organisation finds only what its own pages show: a client does not see whom the auditors spoke with,
nor a vulnerability nobody confirmed yet. The audit firm and the platform administrator do. The answer
says where the record is and whether it can still be changed there. The words searched are sent in
the body of the request and are not written to the audit log.

## The person's own copy (`my-data.zip`)

| Path | Content |
|---|---|
| `README.txt` | what is in it and what is not |
| `data/*.json` | profile, organisations, sessions, passkeys and keys (name and dates), company accounts, notifications (kind and dates), preferences, removal requests, own actions (what, when, from where; without details) |
| `places.json` | the other places where the person appears, with figures |
| `tables/*.csv` | the same, one row per record; a cell that could be read as a formula starts with an apostrophe |

Not included: texts of audits, texts of notifications, other people, passwords and keys. The data
of an organisation is asked for by its administrator (`docs/DATA_EXPORT.md`).

## For developers

- A new text or JSON column: give it a class in `COLUMNS`. A field made for a person's name or
  address (`Held.PERSON`) also needs an entry in `app/services/people/search.py`.
- A new table that points to `users`: put it in `AREAS`, or in `DELETED_ROWS` if its rows go with
  the person.
- A new kind of work somebody can own: add it to `app/services/people/open_work.py`, or a
  departure will not show it and a removal will not be stopped by it.
- Never write a person's name or address into a record of a removal, of a search or of a
  departure. Name the request or the account's identifier.
