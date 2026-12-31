# The client's data export — structure of the archive

Format `cyberaudit-client-export`, version **1** (Sprint 18). For whoever reads an export with
a program. How to ask for one is in the user guides; how it is run is in `docs/OPERATIONS.md`
§38.

## What it is

Everything the client's administrator can see on the client's pages, at one instant, and the
files in their original form. The export asks the same routes as the pages, so there is no
second set of rules about what a client may see.

One or more ZIP files, `<organisation>-<date>-<n>.zip`. All parts unpack into one folder. Every
part is a complete ZIP; no file is split between two parts.

| Path | Content |
|---|---|
| `index.html` | the starting page: contents, what is missing, how to check |
| `pages/<section>.html` | the same data to read; long sections continue in `-2`, `-3`, … |
| `pages/files.html` | every file, included or not, with the reason |
| `tables/<section>.csv` | UTF-8 with BOM, comma, one row per record; nested values as JSON in a cell |
| `data/<section>.json` | the complete records |
| `files/…` | the files, by audit and purpose, under names safe on any system |
| `manifest.json` | what the archive holds |
| `SHA256SUMS` | the sum of every other file, for `sha256sum -c SHA256SUMS` |

Pages have no scripts, load nothing from the network and carry a policy that forbids both.
A CSV cell that could be read as a formula starts with an apostrophe.

## `manifest.json`

| Field | Meaning |
|---|---|
| `format`, `format_version` | the name above and `1`; the version changes when a field is removed or changes meaning, not when one is added |
| `organization` | `id`, `name` |
| `snapshot_at` | the instant of the data (UTC) |
| `requested_by`, `language`, `parts` | who asked, `ro` or `en`, number of ZIP files |
| `sections[]` | `section`, `records`, and the paths `json`, `csv`, `pages` |
| `files[]` | one entry per file recorded on the platform: `name` (the original), `path` in the archive or `null`, `status`, `kind`, `sha256`, `size_bytes`, `part` |
| `entries[]` | every file of the archive except `manifest.json` and `SHA256SUMS`: `path`, `size_bytes`, `sha256`, `part` |

`status` of a file:

| Status | Meaning |
|---|---|
| `included` | in the archive, and its content is the one recorded at upload |
| `disposed` | deleted at the end of its retention period |
| `not_scanned` | in quarantine: nobody can open it on the platform either |
| `infected` | refused by the antivirus scan |
| `missing` | recorded, but its content was not found in the store |
| `altered` | its content is not the one that was recorded |

## `data/<section>.json`

```json
{"format": "cyberaudit-client-export", "format_version": 1, "section": "audits", "records": [ … ]}
```

A record has the fields of the page it comes from (`docs/API.md`), without the hints meant for
buttons. Records of an audit carry `audit_id` and `audit_reference`. A record with files names
the place of each in `archive_path`, or `null` when the file is not included. Times are UTC in
ISO 8601.

| Chapter | Sections |
|---|---|
| Organisation | `organization`, `members`, `sign_in`, `assets`, `software`, `software_collections`, `domains`, `ip_ranges`, `agents`, `agent_enrolments`, `retention` |
| Audits | `audits`, `team`, `team_history`, `scope_versions`, `authorizations`, `test_approvals`, `calendar`, `tasks`, `requests`, `messages`, `questionnaires`, `answers`, `shared_documents`, `tests_run`, `test_stops` |
| Results | `findings`, `vulnerabilities`, `vulnerability_exceptions`, `contestations`, `risk_registers`, `risks`, `reports`, `compliance` |
| Followed across audits | `control_lists`, `client_risks`, `client_fixes`, `library` |
| History | `audit_history`, `audit_log` |

## What is never in it

- passwords, authenticator and recovery codes, session and enrolment tokens, keys, the secret
  of a single sign-on connection;
- what the client's pages do not show: internal conversations and tasks, findings nobody
  confirmed yet, unpublished reports, evidence files, storage locations;
- data of any other client, also when the person who asks belongs to both.

A published report signed with a certificate (PAdES) is included three times: as PDF, as HTML,
and with its signature inside (`…-signed.pdf`), which any PDF reader can check.

A published report can itself mention a finding that was not confirmed; it is included as it
was published.

## How completeness is kept

`tests/test_export_coverage.py` fails when a database table or a page of the API is neither
exported nor listed, with a reason, as left out. `tests/test_data_export.py` opens every page
as the client's administrator and compares ids and texts with the archive, in both directions.
