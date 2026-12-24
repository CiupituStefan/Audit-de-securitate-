# User guide — audit operations (Sprint 07)

This guide covers the day-to-day work of an audit: the team, the calendar, tasks,
client requests, remediation, notifications and conversations. The platform checks
every action on the server. The buttons you see depend on your role, but the server
has the final say.

## Audit team (the "Team" tab)

- **Who manages it.** The lead auditor (or the provider organization's administrator)
  adds members and picks their role: auditor, technical specialist, compliance
  specialist, reviewer or observer.
- **Details.** Under "Details", fill in for each member:
  - responsibilities;
  - technical domains;
  - start date and deadline.

  Team rights apply only within that period.
- **Suspend, withdraw, reinstate.** Each one needs a reason. Rights stop
  immediately.
- **The team history** keeps every change; nothing is rewritten.
- **The client** sees the team but cannot change it.
- **Four eyes.** The lead auditor cannot approve their own report; the reviewer must
  be someone else.

## Operations (the "Operations" tab)

### Tasks

- **Create.** "New task": title, description, owner (an active team member),
  priority, deadline.
- **Client visibility.** Tick "Visible to the client" to show the task in the client
  portal.
- **Statuses:** To do, In progress, Blocked, Waiting for client, Waiting for review,
  Done, Cancelled.
  - "Blocked" and "Cancelled" need a reason.
  - A task waiting for review is closed by someone other than its owner.
- **Owners** move only their own tasks.
- **Filters:** status, search, "Overdue only"; results are paginated.
- **Important.** Closing a task never validates a vulnerability or changes the
  audit's conclusions.

### Calendar

- **Event types:**
  - opening, technical, results or other meetings;
  - milestones, delivery deadlines, remediation deadlines.
- **The time zone** is explicit (for example `Europe/Bucharest`). Times are always
  shown with their zone.
- **Overlaps.** A person cannot attend two meetings at the same time; the platform
  refuses the booking.
- **Visibility.** "Audit team only" or "Team and client". Client people can be invited
  only to events the client can see.
- **Reschedule and cancel.** "Reschedule" keeps the duration if you change only the
  start. "Cancel event" needs a reason. Both stay in the history.
- **Reminders** go out the chosen number of minutes before the start.
- **The global calendar** (the "Calendar" menu) has these views:
  - general;
  - my agenda;
  - per auditor;
  - per client.
- There is no synchronisation with external calendars.

### Client requests

- **The audit team** creates a request (document, clarification or evidence) with a
  response deadline and, optionally, a responsible person on the client side.
- **The client:**
  - uploads files (antivirus-scanned, type checked from the content, size limited;
    new versions are possible);
  - and/or writes an answer.
- **The team** starts a review, then accepts or rejects.
  - A document is accepted only with a clean file.
  - A rejection needs a note.
- **Expiry.** Unresolved requests expire after their deadline and can be reopened
  with a new deadline.
- **Download.** Files can be downloaded only once the antivirus scan marks them
  clean.
- Uploads never change risk scores or the audit verdict.

### Conversations

- **Subject.** Each conversation is linked to the audit, a request, a vulnerability,
  a remediation, a report or (team only) a finding or a task. The subject is chosen
  from a list that holds only what you are allowed to see.
- **Internal conversations** are visible to the audit team only.
- **Messages** cannot be edited or deleted.
- **Attachments.** Files can be attached (antivirus-scanned).
- **Acknowledgement.** You can ask for one on a message; the recipient clicks
  "Acknowledge".

## Remediation (vulnerability page)

The "Remediation lifecycle" card shows the current stage:

| Stage | Who reaches it |
|---|---|
| Open | required by the auditor |
| Planned | the client describes the measure and the deadline |
| In progress | the client reports progress |
| Implemented | the client declares the fix |
| Retest required | requested by the auditor |
| Verified | only after the auditor's retest, with evidence |
| Accepted risk | through the four-eyes approval; the finding is kept |
| Reopened | failed retest or revoked acceptance |

The client can never declare a vulnerability remediated on their own.

## Notifications

- **In the application** (the bell):
  - tasks assigned, deadlines approaching;
  - documents requested or received, evidence rejected;
  - findings confirmed, remediations overdue, retests required;
  - reports ready, approvals required;
  - new messages;
  - meetings scheduled or cancelled.
- **Preferences** per kind: in-app and e-mail.
- **E-mail.** Without a configured e-mail server, notifications are delivered in the
  application only, and the platform reports e-mail delivery as unavailable.

## Operations dashboard (the "Operations dashboard" menu)

Each user sees only the dashboards of their role, computed by the server:
- **Platform administration:** active or blocked audits, clients, auditors, team
  load, failed notifications and jobs, operational risks;
- **Lead auditor:** assigned audits, progress, tasks, deadlines, client answers to
  review, findings to review;
- **Reviewer:** reports awaiting approval, decisions, findings needing review;
- **Client:** progress, open requests, missing documents, remediations, published
  reports.

## Known limitations

- There is no formal contestation workflow for findings.
- There is no external calendar and no push notifications.
