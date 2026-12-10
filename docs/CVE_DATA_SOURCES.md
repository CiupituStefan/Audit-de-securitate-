# CVE data sources

CYBERAUDIT PRO uses only official, public vulnerability data. The data is **global**
(shared by all tenants, read-only for users); nothing about a client is ever sent to a
source. Feeds never start a scan.

| Source | What it provides | Endpoint (default) | Format |
|---|---|---|---|
| **NVD** (NIST) | CVE descriptions, CWE, references, CVSS metrics (v2, v3.0, v3.1, v4.0), CPE applicability, NVD status (incl. `Rejected`) | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NVD CVE API 2.0 (`format: NVD_CVE`, `version: 2.0`) |
| **CISA KEV** | Known Exploited Vulnerabilities: date added, due date, required action, known ransomware use | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | KEV catalogue JSON (`catalogVersion`, `count`, `vulnerabilities[]`) |
| **FIRST EPSS** | Exploit Prediction Scoring System probability and percentile, model version, date | `https://api.first.org/data/v1/epss` | EPSS API JSON (`data[]`) |

All URLs are configurable (`CA_NVD_API_URL`, `CA_KEV_URL`, `CA_EPSS_API_URL`), e.g. for a
mirror.

## Usage rules and limits

| Rule | Implementation |
|---|---|
| NVD rate limit (public: 5 requests / 30 s; with key: 50 / 30 s) | client-side minimum interval **6 s** between NVD requests, **0.6 s** with an API key |
| NVD API key | optional `CA_NVD_API_KEY` (secret), sent only in the `apiKey` header; never logged, never stored in a sync run, never returned by the API |
| NVD date window ≤ 120 days | incremental window starts at the last successful window end (first run: last 7 days) and is capped at 120 days |
| Bounded volume | ≤ 2000 results per page, ≤ 10 pages per run (`CA_NVD_MAX_PAGES_PER_RUN`), then status PARTIAL with the next `startIndex` kept; EPSS in batches of 100, ≤ 5000 CVEs per run; every response size-capped (64 MiB) while streaming |
| Retries | only on 429 / 5xx / timeout / transport error, at most 3, exponential backoff (1, 2, 4 s) or `Retry-After` capped at 60 s |
| KEV conditional download | `If-None-Match` / `If-Modified-Since`; HTTP 304 or an unchanged `catalogVersion` → run SKIPPED, nothing rewritten |
| Logs | host, path, status and attempt only (no query string, no key) |
| Attribution | "This product uses data from the NVD API but is not endorsed or certified by the NVD." — shown on the vulnerability intelligence page, in each CVE's provenance card and in this document. CISA KEV and FIRST EPSS are cited by name next to each value. |

## Synchronisation

| Trigger | Who | Notes |
|---|---|---|
| Scheduled (Celery beat, every 6 h at :23) | system | runs **only** if `CA_VULN_FEEDS_ENABLED=true` (default **false**); KEV, then NVD incremental, then NVD backfill of KEV-only CVEs (20 per run), then EPSS for known CVEs; each source independent of the others |
| Manual | **platform administrator only** (`POST /api/v1/admin/vulnerability-feeds/sync`) | NVD incremental / single CVE / CPE product / backfill of KEV-only CVEs; KEV; EPSS. Recorded in the audit log. Regular users have no access. |
| Offline file import | operator (CLI) | `python -m app.cli vuln-import --source nvd|kev --file PATH` for installations without outbound access (see below) |

Only one run per source at a time (partial unique index); a run left `running` by a
crashed worker for more than 2 h is closed as `failed/abandoned`.

Every run is a `feed_sync_runs` row: source, trigger, mode, parameters (never the key),
status (`succeeded`, `partial`, `failed`, `skipped`), counters (fetched, created, updated,
unchanged, rejected, invalid, removed, requests), dataset version, cursor (window,
`next_start_index`, ETag, SHA-256 of the response) and a short error code. The API
(platform administrators only) returns the error code; the bounded error detail (≤ 300
characters, never a key or query string) stays in the database for operators.

### Freshness

The UI shows each source as **current**, **out of date** or **never synchronised**,
computed only from runs that refresh the source as a whole: NVD `incremental`, KEV
`catalog`, EPSS `batch`. A targeted NVD fetch (one CVE, one product) or a file import
does not make a source "current" — the age of a saved file is unknown. Thresholds: NVD
30 days, KEV 7 days, EPSS 7 days. Dashboards built on out-of-date or never-synchronised
data are labelled **incomplete** with the reason.

## Raw and normalised data

For NVD, the raw CVE object is stored unchanged (`vulnerabilities.nvd_raw`) with the
SHA-256 of its canonical JSON; normalised columns, CVSS metrics
(`vulnerability_cvss_metrics`) and CPE ranges (`vulnerability_cpe_ranges`) are derived
from it and rebuilt when the hash changes. For KEV the raw entry is kept in `kev_raw`.
EPSS values are stored as published (decimal text, 9 digits).

Values from a source are **never edited**. The selected CVSS score is the published
base score; the platform's own computation from the vector is stored next to it as a
check, never as a replacement.

## History and removals

`vulnerability_history` records: first import, NVD status change, rejection, CVSS
change, KEV addition/update/removal, first EPSS value and EPSS changes ≥ 0.1. A change
that affects existing correlations flags them **needs review** (it never changes their
status).

Nothing is deleted when a source stops listing a CVE: a CVE removed from KEV keeps its
history with `kev_listed = false` and `kev_removed_at`; a CVE rejected by NVD keeps its
data with status `Rejected`. If a new KEV catalogue is more than 10 % smaller than the
known list, removals are **not applied** and the run is PARTIAL (`kev_shrink_guard`) —
a truncated download cannot silently de-list entries.

## Offline import (air-gapped)

```bash
uv run python -m app.cli vuln-import --source nvd --file nvd_page.json
```

```bash
uv run python -m app.cli vuln-import --source kev --file known_exploited_vulnerabilities.json
```

The NVD file must be an NVD CVE API 2.0 response; the KEV file the full catalogue. They go
through exactly the same validation, history and shrink guard as an online sync and are
recorded as a run with mode `file_import`, the file name and its SHA-256. EPSS file import
is **not implemented**.

## Availability

Sources are not assumed to be available. A timeout, 5xx, invalid JSON, wrong
format/version or inconsistent pagination ends the run as `failed` (nothing half-applied
for the failing page) or `partial` (earlier pages kept, cursor saved). A CVE missing from
EPSS keeps `epss_score = null` (shown as "unknown", never 0). Risk assessments record
missing and stale inputs and lower their confidence (see RISK_SCORING_METHODOLOGY.md).

## Tests

- Deterministic tests use **real responses** downloaded on 2026-12-10 and versioned in
  `apps/api/tests/fixtures/vuln/` (see its README), served through `httpx.MockTransport`.
  This replaces the network only — parsing, validation and storage are the real code.
- `apps/api/tests/test_vuln_live.py` calls the real NVD, CISA KEV and FIRST EPSS services
  (opt-in: `CA_TEST_LIVE_FEEDS=1`). Last run: 2026-12-10, 3 passed. It is not part of CI
  (external availability and rate limits must not make CI flaky).
- The e2e stack imports the NVD record of CVE-2021-41773 and the KEV extract with the
  offline import command.
