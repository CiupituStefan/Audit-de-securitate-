# Vulnerability-intelligence test fixtures (Sprint 05)

Real records downloaded on 2026-12-10 (UTC) from the official sources. No value was
edited. Where several records are combined, only the response *envelope* was assembled
(`totalResults`, `resultsPerPage`, `startIndex`, `count`); every CVE / KEV / EPSS record
inside is byte-for-byte the source's content (re-serialised as indented JSON).

| File | Source request | Notes |
|---|---|---|
| `nvd_cve_2021_41773.json` | NVD CVE API 2.0 `?cveId=CVE-2021-41773` | unmodified response; Apache httpd 2.4.49, CVSS v3.1 + v2, OR configurations |
| `nvd_cve_2021_44228.json` | NVD `?cveId=CVE-2021-44228` | unmodified; many configurations incl. `AND` nodes and version ranges |
| `nvd_page_mixed.json` | records from NVD `lastModStartDate` windows (2026-12-01..03, 2026-12-08) | assembled envelope; CVE-2026-129346 (v4.0 only), CVE-2026-111881 (v3.1 + v4.0), CVE-2026-143484 (`Received`, no metrics), CVE-2026-6991 (`Rejected`), CVE-2008-2066 (v2 only) |
| `nvd_nginx_p0.json`, `nvd_nginx_p1.json` | NVD `?virtualMatchString=cpe:2.3:a:f5:nginx&resultsPerPage=3&startIndex=0/3` | unmodified pages (totalResults 41) — pagination and page-cap tests |
| `cisa_kev_subset.json` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (catalogVersion 2026.12.09) | assembled envelope with 3 real entries |
| `epss_batch.json` | FIRST EPSS API `?cve=CVE-2021-41773,CVE-2021-44228,CVE-2026-111881,CVE-2026-129346,CVE-2008-2066,CVE-1999-0000` | unmodified; note CVE-1999-0000 is absent from the answer (no EPSS score) |

Live tests against the real services are separate (`tests/test_vuln_live.py`, opt-in
with `CA_TEST_LIVE_FEEDS=1`).
| `epss_scores_subset.csv` / `.csv.gz` | FIRST EPSS daily file `epss_scores-current.csv.gz` downloaded 2026-12-10 (model `v2026.06.15`, score date 2026-12-10, 424 895 rows) | metadata line and header unmodified; rows unmodified, reduced to the CVEs used by the other fixtures plus the first 50 rows of the file (Sprint 05.1 offline import). The full downloaded file was also parsed by `epss_import.parse` (424 895 rows accepted) |
