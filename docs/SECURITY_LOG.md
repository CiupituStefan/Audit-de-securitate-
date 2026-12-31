# The security log

Who did what, on which record, when and with what result. The log is the table `audit_events`:
the application only adds to it, and database triggers refuse any change or deletion. This page
says who reads what, what is told by itself, and how a file of it is checked.

It is **not** an intrusion detection system: it says what happened, not whether it was expected.

## Who reads what

| Reader | Sees |
|---|---|
| The client's administrator (`client_admin`, `org_admin`) | what the client's people did; what the audit firm and the platform administrators did with the client's data |
| The audit firm's administrators and lead auditors | what the firm's people did, in all its audits |
| Platform administrators | administrative events: organisations, links, people, removals. Not what happens in a client's audits |
| Everybody else | nothing (403, or 404 for another organisation) |

Rules that the server applies to every event, on the page and in the file:

- **The audit team's own work is not shown to the client.** Internal conversations and tasks,
  drafts, and vulnerabilities not yet confirmed stay with the firm. What is shown is what touches
  the client's data, a downloaded file for instance.
- **Somebody from another organisation** is shown by name and firm, without e-mail address, IP
  address or browser. Free text they wrote (a reason, a note) is left out.
- **A platform administrator** is shown as "platform administrator", without a name.
- **A person's sign-ins** are shown only for the time they had access to the organisation. What
  they do about their own account ("My data", a removal) is shown to no organisation.
- **An event of an unknown kind** is recorded and shown to nobody. Every kind is described in
  `app/core/security_log.py`; a new one without a rule, or without words in both languages, fails
  `tests/test_security_log_kinds.py`.

## Names

An event is shown with the name the person had **then**, and today's name beside it when it is
another. Changes of name and of address are themselves events of the person's organisations, with the
old and the new value. Where the name changed before the log kept such changes (Sprint 21), only
today's name is known, and the page says so. For somebody removed from the platform no earlier name is
shown.

A person sees the events of their own account in Settings, "What happened to the account".

## From when it is complete

From the upgrade to revision `0025` on, each event also says which organisations it is about. The
page shows that date. Earlier events were not changed. A client sees those that name it or one of
its audits; an earlier event that names neither is not shown, because the platform cannot know
whose it was.

## What administrators are told

In the application, and by e-mail for those who chose it. All administrators of the organisation
are told, including the one who did it: if their account was taken over, they are the one who has
to know.

| Notice | When |
|---|---|
| New administrator | somebody is invited as, or becomes, an administrator |
| Authenticator reset | a platform administrator reset a member's authenticator |
| Account locked | too many wrong attempts; once a day for each person |
| Many downloads | 30 files in 60 minutes by one person (settings); once a day for each person |
| New name, new e-mail address | a member changed theirs; in the application only, unless e-mail was chosen (Sprint 21) |
| Company sign-in turned on or off | since Sprint 13 |

## Keys and sessions (Sprint 22)

A key added, removed or perhaps copied, codes turned off or on, a sign-in with a passkey and a session
ended after five wrong answers are events of the person's own account: the person sees them in
Settings, and the administrators of an organisation under the same rule as other sign-ins. The name a
person gave a key is not written to the log.

## Stored files (Sprint 23)

When the regular check finds a file missing, damaged or without its key, the organisation it belongs to
gets an event with the kind and name of the file; another when the problem is over. Nobody gets one for
every file that is fine. A download refused for that reason is an event too. Platform administrators see
"files encrypted again" with numbers, and get a notice about problems without names of files or clients.

## The log as a file

"Prepare a file" on the page. It asks for the password and a new authenticator code or a key, keeps the
search of the page, and is itself recorded in the log with its checksum. At most 366 days and
200 000 events at a time; a longer period is refused, never cut short.

- **CSV** for a spreadsheet. A cell can never start a formula. Checked as a whole, by its SHA-256.
- **JSON lines** (`.jsonl`), oldest first. Each line is `{"event", "prev", "hash"}`: `prev` is the
  hash of the line before (64 zeros for the first), and `hash` is the SHA-256 of the line without
  `hash`, written with sorted keys and without spaces.

To check a JSON file, run `python -m app.cli audit-verify FILE`, or without the platform:

```python
import hashlib, json, sys
prev = "0" * 64
for number, line in enumerate(open(sys.argv[1], encoding="utf-8"), 1):
    row = json.loads(line)
    told = row.pop("hash")
    text = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    prev_ok, prev = row["prev"] == prev, hashlib.sha256(text.encode()).hexdigest()
    if not prev_ok or prev != told:
        sys.exit(f"line {number}: changed, or a line before it is missing or moved")
print("chain intact; last hash", prev)
```

The chain shows a line that was changed, taken out or moved. **It does not show that the end was
cut off, or that the whole file was written again.** For that, compare the SHA-256 of the file
with the one the page showed; the log keeps it too ("Security log downloaded", details).

The file is a copy for one reader. The platform's own full export is `python -m app.cli
audit-export` (`OPERATIONS.md` §12).

## Not done here

- The log is not sent by itself to a monitoring system.
- No event is ever deleted, and there is no term for keeping them (a decision for a qualified
  person; R110).
- Opening a page is not recorded; downloads and changes are.
- Nothing is blocked because of a notice.
