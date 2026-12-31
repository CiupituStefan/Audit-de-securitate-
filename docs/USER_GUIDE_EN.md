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

### Questionnaires

- **Templates** (the "Questionnaires" menu; organisation administrators and lead
  auditors of the provider): create a template, blank or from the platform's starter
  questionnaire. The starter is a synthetic example written for this platform; adapt it
  before use.
- **Editing.** A draft has sections and questions in Romanian and English. Question
  types: yes / no / not applicable, single choice, multiple choice, short text, long
  text, number, date, file upload. A question can be required, have help text, a
  display condition on an earlier question, and links to compliance controls.
  "Preview" shows the questions in either language.
- **Publishing.** "Publish" freezes the version: it can no longer be changed, only
  retired. To change it, create a new version. Questionnaires already sent keep the
  version they were sent with.
- **Sending** (the audit's "Operations" tab, "Questionnaires"): choose a published
  version, a due date and, optionally, one respondent of the client. "Send to the
  client now" sends it at once; otherwise it stays a draft until "Send".
- **The client** answers question by question; each answer is saved on its own. A
  question appears only while its condition holds; an answer that no longer applies is
  cleared. File answers are scanned by the antivirus first; a rejected file does not
  count. "Submit answers" checks that every required visible question is answered.
- **Review** (audit team): each answer is "Accepted", "Clarification needed" or "Not
  verifiable" (the last two need a note). A clarification can also open a
  clarification request. "Return" sends the questionnaire back with a note; the client
  sees only the answers that need clarification and their notes. When every answer is
  reviewed, "Mark review complete".
- **Important.** Answers are information from the client. They never set a compliance
  status, a risk score or the verdict. On the compliance page, "Client answers by
  control" shows them next to the assessment form; the status is always the auditor's
  decision. The compliance report has a section "Information provided by the client".

### Risk register

- **Methodologies** (the "Risk methodologies" menu; provider organisation
  administrators and lead auditors): a methodology defines the likelihood scale, the
  impact scale (3–5 levels, in Romanian and English), the matrix (the level of each
  likelihood × impact pair: low, medium, high, critical) and the acceptance threshold.
  A new methodology starts from the platform's synthetic 5×5 example; adapt it before
  use. "Publish" freezes the version.
- **The register** (the audit's "Risks" tab): choose a published version and create the
  register; an audit has one register. It stays internal until "Share with the client".
- **Risks** are added by hand (title, description, threat, vulnerability, consequence,
  impact categories). The platform never creates a risk by itself.
- **Rating.** Choose the likelihood and the impact; the level is read from the matrix
  and shown before you save. Every rating (inherent or residual) is kept with its
  rationale. The residual risk is rated once the treatment is planned.
- **Treatment.** "Treatment planned" needs a treatment (mitigate, transfer, avoid,
  accept), an owner from the client organisation, a due date and (except to accept) a
  plan.
- **Sources.** You can link confirmed vulnerabilities and findings, compliance gaps and
  reviewed answers as evidence, from the suggestion list. A source never changes the
  level, the treatment or the status of a risk.
- **The client** sees the assessed risks of a shared register. Anyone may comment; the
  risk owner may propose a treatment, report progress and ask to accept the risk. The
  audit team applies or declines proposals.
- **Acceptance.** Within the threshold, the owner's acceptance is recorded at once.
  Above it, only an independent reviewer of the team (not the lead auditor) approves or
  rejects it (a rejection needs a note). Any change to the risk withdraws a pending
  acceptance.
- **The "Risk register" report** contains the methodology, the inherent and residual
  heat maps, the risks and their treatment; the compliance report has a risk summary.

### The organisation's risks, from one audit to the next (the "Risks" menu)

For the members of a client organisation.

- **What it holds.** When an audit is completed, the open risks of its shared register enter
  the organisation's list, with a number of their own (`CRK-001`). For audits completed
  earlier, the organisation's administrator uses "Add to the list".
- **Between audits.** The owner of a risk records progress, proposes a new date or declares
  the treatment done. The administrator accepts or declines the proposed date and can
  change the owner, the date and the plan.
- **The level** changes only through an audit team. "Treatment declared done" means that the
  organisation says so; no auditor has verified it yet.
- **Accepted risks** expire at their review date. You get a message 30 and 7 days before. A
  new acceptance is given only in an audit.
- **The next audit.** The administrator ticks the risks, chooses the audit and presses
  "Share". A risk can be withdrawn until the team takes it over. The audit firm does not see
  the rest of the list, and another audit firm's name is not shown to it.
- **The level in each audit** is on the page of the risk, with the date and the methodology.
  When two audits described the same risk, the administrator can mark them as the same; the
  mark can be undone.
- **"Download the list"** saves it as an HTML file.

For the audit team: the risks shared by the client are in the "Risks" tab, under "From
earlier audits". "Take into this audit" creates an unrated risk, which you rate with the
audit's methodology. Before completion, the audit's page shows which risks stay open and
which ones you did not take over; the list informs, it does not block.

### To fix: technical problems, from one audit to the next (the "To fix" menu)

For the members of a client organisation.

- **What it holds.** When an audit is completed, the confirmed technical findings and
  vulnerabilities that are not fixed enter the organisation's list, with a number of their
  own (`REM-001`). For audits completed earlier, the organisation's administrator uses "Add to
  the list". The same problem found by two audits appears once.
- **Owner, plan and due date** are set by the administrator. The owner records progress,
  proposes a new date, uploads files and declares the problem fixed.
- **"Declared fixed, not verified"** means that the organisation says so. Only an audit team,
  with evidence, records "verified as fixed". You cannot change the severity.
- **For vulnerabilities**, the page in the audit keeps working; what you write there appears in
  the list, and the other way round. The temporary acceptance of a vulnerability is requested
  there too. When an acceptance ends, the problem is open again.
- **Known to be exploited.** When a vulnerability of the list enters the CISA list of exploited
  vulnerabilities (KEV), the administrators and the owner get a message. The priority and the
  due date do not change by themselves.
- **The next audit.** The administrator ticks the problems, chooses the audit and presses
  "Show problems". The team sees the plan, what you declared and the files. A problem can be
  withdrawn until the team checks it. An audit that does not find the problem again does not
  close it.
- **"Download the list"** saves it as an HTML file.

For the audit team: the problems shown by the client are in the audit under "Technical audit" →
"From earlier audits". For each one record "Fixed" (with evidence of this audit or a file of
the team), "Not fixed" or "Could not be verified". After completion the same page shows the
problems this audit left, which the team may still verify. Before completion, the audit's page
shows what stays unfixed; the list informs, it does not block. **After completion the findings
can no longer be changed.**

### Compliance: lists, assessments and what follows

**Lists of controls** (menu "Lists of controls", for administrators)

- Import a list from a CSV or JSON file: one row per control. "Check the file" shows what will
  be imported and names every row with an error. Nothing is saved until "Import the list".
- Say who wrote the list, where it comes from and why you may use it. The platform does not
  check this statement.
- An administrator records whether the list was compared with its source: verified, not
  verified or rejected. A rejected list can no longer be chosen in new audits.
- **A client's list** is used only in the audits its administrator offers it to. The offer can
  be withdrawn until the audit starts to use the list.

**Scope.** A framework without a list may stay in the scope, but a warning tells the lead and
the client that it cannot be assessed. The report says it too.

**The team's pages** (audit, "Reports", "Compliance")

- One page per framework shows progress and filters. Several controls that do not apply for
  the same reason can be marked together.
- One page per control shows linked documents and answers, the history and the form.
- "Compliant" and "Partially compliant" need at least one source: technical evidence, an
  accepted document, a reviewed answer, or an interview or inspection you describe (who, when,
  what you found). "Partially compliant" and "Non-compliant" need a recommendation.
- The first assessment fixes the list for the audit. A source that is no longer valid is
  marked; the conclusion stays until you assess again.
- Before completing, the audit's page lists what was not assessed, what has no source and
  which non-compliances will reach the client. Completion stays possible.

**After the audit.** Non-compliances enter the client's list "To fix" once the audit is
completed **and** the compliance report is published. The client plans, works and declares, as
for the other problems. In a later audit, the page of the control shows what the client
shared; after a new assessment the team can record it as the verification. An assessment
closes nothing by itself.

**The client's page "Compliance"** shows the published conclusion of each control, audit by
audit. Different versions of a framework are shown apart. There is no score, and it is not a
certification.

### Document library

- **The library** (the "Documents" menu; client administrators and client users): keep
  your policies, procedures, plans, certificates, contracts, reports and records once and
  reuse them across audits. Each document has a reference (`DOC-001`), a type, a
  classification, an owner, tags and optional review and expiry dates.
- **Versions.** Upload a file to add a version; it is scanned by the antivirus before it
  can be used. Versions cannot be changed or deleted. Activate the document once it has
  a clean version. A document is never deleted: archive it instead (you can restore it).
- **Restricted documents** are visible only to administrators, the owner and the person
  who created them. Sharing one needs the approval of a second administrator (not the
  one who asked). On the auditor's side only the lead auditor and the reviewers can
  download it, and every download is recorded.
- **Sharing with an audit.** The owner or an administrator chooses an open audit and a
  version. The auditor sees exactly that version, even if you upload a newer one later.
  While the audit is open you can revoke the share (with a note); the auditor then sees
  only that it was revoked.
- **Choose from library.** When answering a request or a file question, "Choose from
  library" uses a library version instead of a new upload: the version is shared with
  the audit, copied and scanned again. A restricted document must first be shared and
  approved.
- **The auditor** (the audit's "Documents" tab) reviews a shared version (accepted,
  outdated or insufficient, with a note for the client and an internal note) and links
  it to a compliance control, a finding, a vulnerability or a risk. A document never
  sets a compliance status, a risk level or the verdict.
- **Reminders.** The owner is reminded two weeks before the review and expiry dates;
  the lead auditor is told when a shared document has expired. The dashboard shows
  documents to review, documents expiring and shares waiting for your approval.
- **Reports.** The compliance and risk-register reports list the client documents the
  audit relied on (reference, version, SHA-256, review result); the files themselves are
  not included.

### Contesting a finding

- **When.** If you disagree with a confirmed finding or vulnerability, press "Contest" on
  it. Client administrators can contest any of them; the owner of a remediation can
  contest that vulnerability. After the report is approved nothing can be contested.
- **What to write.** Choose a reason, explain it (at least 20 characters; the text cannot
  be changed later) and, if you like, the result you propose. Then add evidence: files
  or versions from your document library.
- **What happens.** Nothing changes yet, and the remediation continues. The audit team
  responds within 10 days and may ask once for more evidence. An independent reviewer
  then decides within 5 days. The lead auditor can extend each date once, with a reason.
- **The decision.** Upheld or partially upheld: the item is rejected, its severity or
  remediation priority is lowered, or an exception is requested for your compensating
  control (your side still approves it). Dismissed: the item stays as it was. The
  decision is final. You can withdraw a contestation until it is decided.
- **The auditor** (the audit's "Contestations" tab) sees the open contestations with
  their due dates. The lead, auditors and compliance specialists respond. A team
  reviewer decides, but not one who confirmed the item or wrote the response.
- **Reports.** A report cannot be approved while a contestation is open. After a
  decision, generate a new version. The technical report lists the contestations.

### Data retention (the "Data retention" menu)

The page is for the provider's administrators and the client's administrator.

- **The policy.** A provider administrator writes how long each kind of file is kept, and
  **another administrator** approves it. The period starts when the audit closes. The
  suggested values are examples, not legal advice. Without an approved policy nothing is
  deleted under one. The platform also has its own minimum, shown on the page: no file is
  deleted before it.
- **Legal hold.** For litigation or an investigation, any provider administrator can block
  deletion for an audit or a whole client. It applies at once. Lifting it takes two
  administrators: one asks, another approves.
- **The disposal list.** Built monthly or on request, with the files whose period has ended.
  1. An administrator reviews it and may exclude files, with a reason.
  2. They submit it for approval.
  3. Another administrator approves or rejects it. **Once approved, deletion is
     permanent.**
- **After deletion** the name, size, dates and SHA-256 hash remain, and "Content deleted
  on…" replaces the download. The record is downloaded from the list's page. Older backups
  may contain the file until they expire.
- **Never deleted:** reports, history and the audit log.
- **The client** sees the periods, the files whose period ends within 90 days, the holds
  (without the reason) and what was deleted. Download in time what you want to keep.

### A copy of the data (the "Our data" menu)

The page is for the administrators of the client organisation. The audit firm and the platform
administrator can neither ask for the copy nor open it.

- **Asking.** Choose the language, enter your password and a new code from your authenticator
  app. If you sign in only with the company account, only the code is asked for. Recovery codes
  are not accepted. The other administrators are told.
- **Preparing** happens in the background. You can close the page; you get a notification.
- **Contents.** Everything your organisation sees in the platform, with the files in their
  original form. No passwords, codes or keys. Files that could not be included are named, with
  the reason.
- **Using it.** Unpack all parts into the same folder and open `index.html`; no internet access
  is needed. The same data is there as CSV tables and JSON files. Its section "How to check it"
  shows how to confirm that the files are whole.
- **How long.** The copy can be downloaded for 7 days, then it is deleted for good. You can
  delete it earlier. A new copy replaces the old one. Every download appears under "The steps of
  this copy".
- **The archive has no password.** Once downloaded, protecting it is up to you.

If the platform administrator announces a date for the end of access, you get a notification and
the date appears on this page. After the organisation is deactivated, the copy can no longer be
asked for or downloaded.

### Ending the relationship with a client (platform administrator)

In "Administration", under the client's name, "Ending the relationship" shows what is left to
do: the announced date, the copy of the data, audits, authorisations, agents, tests and links.
The list deletes nothing and blocks nothing. Nothing happens by itself on the announced date:
you deactivate the organisation on the same page, after seeing what is affected.

### Somebody leaves the organisation ("Members")

"End access…" next to a person shows what is open in their name: tasks, requests, questionnaires,
risks, problems to fix, documents, meetings, places in audit teams.

1. Choose who takes over: one person for everything, one for each kind, or nobody.
2. Press "End access". The access ends at once. The page shows what went to whom.
3. The usual rules stay, so something may be left without an owner. The people responsible are told
   and choose somebody. What stays in the person's name is under "Open work…".

The histories keep who did what. The only administrator of an organisation cannot be removed; in an
emergency a platform administrator can, with a reason.

"Withdraw the invitation…" takes back an invitation nobody accepted. The account is deleted
completely if the person was invited nowhere else and is named nowhere.

### Account security (the "Settings" menu)

One place for everything about your account.

- **E-mail address.** "Change the address…": write the new address and confirm with the password and a
  code. A link goes to the new address, valid for 24 hours. Until you open it and press "Confirm the
  address", nothing changes. Then you sign in again with the new address and the same password. The old
  address does not have to work any more.
- **A notice about a change you did not ask for?** Open the link in the message and press "Stop the
  change". All sessions are closed. A new password also stops a change that waits. Then choose a new password, because somebody knows the old one.
- **Recovery codes.** You see how many are left and can make new ones; the old ones stop working. They
  are shown once. When one is used, you get an e-mail.
- **Authenticator app.** To replace it you need the password and a code from the old one, or a key. Lost
  the phone? Sign in with a recovery code; for 15 minutes no code is asked for.
- **Too many wrong answers.** After five wrong passwords or codes in the same session it is closed and
  you get an e-mail. The account is not locked; sign in again.
- **What happened to the account.** Sign-ins, failed attempts and changes, with the time and the device.
- **Your name.** You can change it at any time. The organisation's administrators are told, and the log
  keeps the name of the moment of each event.

### Passkeys and security keys (the "Settings" menu)

A false page can learn your password and code, but it cannot use a key. A key lives in your phone, your
computer or a password manager (a passkey), or is a USB device. Nobody has to add one.

1. "Add a key…": give it a name, confirm with the password and a code, then follow the browser's window.
2. Add another one, on another device. If you lose the first, you have the second.

- **When signing in:** "Sign in with a passkey" (no password, for keys marked "Signs in without a
  password") or, after the password, "Use a passkey or a key".
- **When confirming** (a copy of the data, a new address…): "Confirm with a key", in place of the code.
- **"Synced"** means that Apple, Google or the password manager copies it to your other devices. It is
  as safe as that account.
- **"Turn codes off…"** needs at least two keys. From then on you sign in only with a key or a recovery
  code, and a false page has no code to ask for. Keep the recovery codes in a safe place and do not type
  them into a page you reached from a message.
- **Lost a key?** Remove it from the list; your other sessions are closed. Lost all of them? Sign in with
  the password and a recovery code, then add another one or turn codes on again.
- If the address of the platform changes, keys have to be added again.

### Platform administrators (Administration, "Administrators")

1. An administrator presses "Propose an administrator…" and writes the reason. The address must not have
   access to any organisation.
2. **Another** administrator presses "Approve…". If there is no account, the person gets an invitation.
3. The person accepts in Settings, with the password and the authenticator. Only then do they have the
   right.

Each step waits at most 7 days. "Take the role back…" and "Give up the role…" leave the account, without
administration rights. The last active administrator cannot be removed. All administrators are told of
every change. If you are the only administrator, the second one is created on the server
(`docs/OPERATIONS.md` §41). The platform may ask administrators for a passkey or a key; until you sign
in with one, only the settings open.

### Stored files (Administration, "Stored files")

Whether the platform's files are still whole, and which keys they are encrypted with. There are only
numbers: no names of files or clients. Every night a part of the files is read and compared with its
fingerprint, so that each is checked at least once in 30 days (setting).

A red message means that files are missing, damaged or need a key the application does not have. Nothing is
repaired by itself: whoever administers the server follows `docs/OPERATIONS.md` §43.4. You are told once,
when a new problem is found. The organisation sees its own files in its security log. The key is changed
only on the server.

### My data (Settings, "My data")

For every user signed in with their own password:

- **Where I appear:** each place, how often, and whether it would be deleted, replaced or kept if you
  were removed.
- **A copy of my data:** an archive with your profile, organisations, sessions and actions. It asks
  for the password and a new code. It holds no text from audits.
- **Removal from the platform:** give a reason, without your name or address. Two platform
  administrators check the request. After the approval 14 days pass; until then you can stop it on
  the same page. You are told by e-mail at each step.

**It is not a complete erasure.** Published reports, signatures, signed authorisations, histories, the
audit log, texts, files and backups keep what is written in them.

### Requests for removal, and people without an account

**An administrator of an organisation:** under "Members", "Removal from the platform…" asks for a
member or former member. For somebody who only leaves, ending the access is enough. "People without
an account" searches a name or an address in the fields made for a person and says where it can be
changed.

**A platform administrator:** Administration, "People's data".

1. The request shows what stands in the way: access, open work, a legal hold, the last platform
   administrator. Settle these first.
2. One administrator presses "Prepare", **another** "Approve the removal". Each confirms with the
   password and a new code. Nobody decides about themselves.
3. After the waiting period the removal is carried out. "Former user" and a code stand in place of
   the name. It cannot be undone.

### The security log (the "Security log" menu)

The page is for the organisation's administrators and, in an audit firm, for lead auditors too. It
shows who did what, when and with what result.

- **A client** sees what its own people did, and what the audit firm and the platform
  administrators did with its data: who downloaded a document, for instance. The audit team's
  internal work is not shown. The page says from which day the list is complete.
- **Search** by period, person, kind, audit and result. "Details" shows the technical data of an
  event.
- **The log as a file.** "Prepare a file": choose the period (at most 366 days) and the format,
  then confirm with your password and a new code. Write down the SHA-256 shown at the end and keep
  it apart: the file is checked against it. The download appears in the log too.
- **Notices.** Administrators are told about a new administrator, a reset authenticator, a locked
  account, and many files downloaded by one person in a short time. The message says what
  happened, not that it is an attack. If you did not expect it, ask the person or end their access
  under "Members".

The platform administrator has the same page under "Administration", "History", for administrative
events only.

## Signing and publishing a report

**Once (administrator of the audit firm).** Under **Signing of reports**, register the number in the qualified certificate
of each auditor who signs (the field "serialNumber", for example `PNORO-…`). Another administrator registers
the certificate of an administrator. Here you also choose who may sign.

**For each report:**

1. After the approval, press **Request signature** and confirm your identity.
2. Download the approved PDF and sign it on your own computer, in the application of your certificate provider
   or in Adobe Acrobat Reader: PAdES format, **with a time stamp**. Do not change it or print it again.
3. Upload the signed file. The check takes a few minutes.
4. Press **Publish to client**.

If the file is refused, the page says why: it is not the approved report, it has other changes, the visible
signature covers text, the certificate is not qualified or not yours, the time stamp is missing. You can
withdraw the request ("Cancel the request to sign") and start again.

**"Download the signed report (PDF)"** gives the file with the signature inside. This is the one the client keeps: the
signature can be checked in any PDF reader. Your certificate and PIN never reach the platform.

## Signing in with the company account (SSO)

### For everybody

- On the sign-in page enter your work e-mail address and press **"Sign in with your company
  account"**. After your company's provider, the platform asks for the code from your
  authenticator, every time.
- **Do you already have an account?** The first time you also sign in with the password and
  confirm the link ("Link the account"). Once only.
- **Is an invitation waiting?** Go straight in with the company account; no password needed.
- Such a session covers **that organisation only**. For other organisations sign in with the
  password.
- **Settings → My sessions** shows where you are signed in and lets you close the other
  sessions. You can also remove the link with a company account there.

### For administrators (the "Single sign-on (SSO)" menu)

1. **Prove the e-mail domain:** generate the token, publish the DNS TXT record, then press
   "Check now". Public domains (gmail.com and so on) are not accepted.
2. **At the identity provider** create an OpenID Connect web application with the redirect
   address shown on the page:
   - *Microsoft Entra ID:* App registrations → New registration, platform "Web"; the secret
     under Certificates & secrets; add the optional claim `email` to the ID token. Issuer:
     `https://login.microsoftonline.com/<tenant id>/v2.0`.
   - *Google Workspace:* Google Cloud → OAuth client ID, "Web application". Issuer:
     `https://accounts.google.com`.
   - *Okta:* Applications → Create App Integration → OIDC, "Web Application". The issuer is
     the address of your Okta organisation.
   - *Keycloak:* an OpenID Connect client with "Client authentication". Issuer:
     `https://<server>/realms/<realm>`.

   Only Keycloak was verified by us. For the others, the test in step 4 shows whether the
   settings are right.
3. **Write the connection:** issuer, client ID, secret and domains. The secret is never shown
   again.
4. **Test it** with a company account. If the test fails, the page says why.
5. **Another administrator approves it.** With a single administrator a connection cannot be
   put into use.

- **SSO required** is ticked in the connection and applies after approval. Members no longer
  open the organisation with a password. Administrators can, as a fallback; the other
  administrators are told.
- **Disabling** takes one administrator, applies at once and closes the sessions the
  connection opened.
- The platform creates no accounts and takes no roles from the provider: invite people as
  before. **When somebody leaves**, end their access under "Members" too.
- Invite people shortly before they start: whoever administers the company's provider could
  complete an invitation nobody has used yet.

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
  - meetings scheduled or cancelled;
  - for administrators: accounts and downloads (see "The security log").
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

- Only the person can change their e-mail address, not an administrator. Two accounts of one person cannot be joined.
- The log is not sent by itself to a monitoring system, does not record every page opened, and its events are never deleted.
- Removing a person is not a complete erasure: reports, the log, texts and files keep the name
  where it is written.
- The copy of the data is for the client organisation only; the audit firm has none. A copy cannot be imported back into the platform. A published report is included with its signature inside (the file ending in `-signed.pdf`).
- There is no external calendar and no push notifications.
- Questionnaire templates cannot be imported or exported; answers are not scored.
- The client organisation cannot add problems to fix by itself, without an audit, nor start scans. A problem is closed only when an audit team verifies the fix.
- The platform has no lists of controls for DORA, PCI DSS and SOC 2, and only identifiers for ISO standards. An organisation imports its own list and answers for the right to use it.
- The list of controls of an audit cannot be changed after the first assessment. Questionnaires and risks can be linked only to controls of the platform's lists.
- There is no compliance score, certificate or statement of applicability, and a compliance conclusion cannot be contested in the platform.
- The same problem is recognised only when it is identical (the same asset and rule, or the same asset, product and CVE). One server registered as two assets gives two entries.
- The client organisation cannot add risks by itself, without an audit; there is no quantitative risk analysis (monetary loss).
