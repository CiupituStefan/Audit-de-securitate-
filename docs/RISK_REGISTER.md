# Risk register — CYBERAUDIT PRO platform (technical / operational)

Maintained since Sprint 04.2. Covers risks of the platform itself (not the client
risk-register feature of Phase 5). Likelihood (L) and impact (I): Low / Medium / High.
The product is **not production-ready**; this register lists what blocks or conditions
a production deployment.

| ID | Risk | L | I | Current mitigation | Status / owner action |
|---|---|---|---|---|---|
| R1 | Task-signing key and agent CA key held as environment secrets (no KMS/HSM): whoever reads the API environment can sign tasks / issue agent certificates | M | H | `KeyProvider` interface; production refuses dev, malformed, mismatched, expired or reused key material; keys never logged; agents keep their own profile registry, network guard, executor binding, nonce store; platform re-authorises every phase | **Open.** Implement a KMS/HSM provider before production. Not a blocker for Sprint 04.2 acceptance (documented) |
| R2 | A DNS query in flight cannot be aborted on stop | H | L | bounded to 5 s; result reported `incomplete`, never as absence of records | Accepted (library limit) |
| R3 | An operation ignores cancellation (stuck worker thread) | L | M | 10 s grace, then the agent process exits (status 4) and systemd restarts it; `halt_state=operation_abandoned` | Mitigated |
| R4 | ZAP writes its API key in its own start-up log | H | M | ZAP API not published, internal network only; random key per deployment/run; CI masks it | **Open** (third-party behaviour): restrict access to ZAP container logs |
| R5 | ZAP resolves names itself (resolver mismatch / rebinding between agent check and ZAP fetch) | M | M | agent validates the address before and after; change → `incomplete`; ZAP must share the scanner's resolver; egress-restricted network | Mitigated, residual risk documented |
| R6 | ZAP "calls home" (update/news/telemetry) from a client-facing network | M | L | `-silent` in Compose and CI (verified: no more lookups) | Mitigated |
| R7 | Linux agent only verified in a container with systemd, not on a VM or physical host | M | M | install/systemd lifecycle verified in Debian 13 container; hardened unit (exposure 1.2) | **Open:** run on an independent VM before client deployment |
| R8 | No production deployment validated (Compose run used dev CA/keys, SeaweedFS, Mailpit) | H | H | Compose technical run from zero, outages, persistence verified | **Open:** production installation with real secret manager, TLS, backups |
| R9 | Greenbone/OpenVAS absent | — | M | flag refused at start-up; UI states "not implemented"; no results produced | INCOMPLETE by decision |
| R10 | Container logs lost on recreation | H | M | durable audit log in PostgreSQL | **Open:** central log shipping in production |
| R11 | Third-party infrastructure containers run with image defaults (root, capabilities) | M | M | not exposed publicly in Compose; app containers non-root | **Open:** harden in the deployment |
| R12 | `/health/ready` checks only the database | M | L | container health checks for Redis/ClamAV/storage | Open (monitoring to add) |
| R13 | Redis outage blocks logins (rate limiter fails closed) | M | M | explicit 503 within 2 s; automatic recovery | Accepted (security over availability) |
| R14 | Manual key rotation | M | M | procedure in OPERATIONS.md §6; new signing key id distributed by heartbeat | Open (automate with KMS) |
| R15 | Development object storage logs its access key ID; filer IAM gRPC unauthenticated | M | L | development component only, not published | Do not use SeaweedFS dev config in production |
| R16 | External vulnerability feeds (NVD, CISA KEV, FIRST EPSS) unavailable, rate limited, late or changed in format | M | M | bounded paging and timeouts, retries with back-off, envelope validation, `FAILED`/`PARTIAL` runs with error codes, freshness shown per source (`stale`/`never_synced`); offline file import for NVD and KEV; data never deleted when absent from a feed | Mitigated; EPSS offline import not implemented (Sprint 05) |
| R17 | Feed content is untrusted input (malformed vectors, inconsistent scores, oversized payloads) | M | M | raw and normalised values stored separately with SHA-256; CVSS vectors validated and recomputed, mismatches flagged instead of corrected; size caps; no score invented | Mitigated |
| R18 | Risk model `cyberaudit-risk/1` is an internal heuristic, not calibrated on real incident data | H | M | documented as internal (not a standard), versioned, explainable, reproducible; CVSS, EPSS, KEV, internal score and confidence stored separately; auditor decides | **Open:** calibrate with real engagements before relying on the score for prioritisation commitments |
| R19 | Business context and software versions are declared by the client (may be wrong or stale) | H | M | source and verification state recorded; client-declared data never yields CONFIRMED without auditor decision; unknown context → `INSUFFICIENT_DATA`; criticality history | Accepted (process control: auditor verification) |
| R20 | No automated software inventory (agent collection not implemented); scanner banners only give POTENTIAL matches | — | M | manual / document / verified entries; banner matches always need review | INCOMPLETE by decision (Sprint 05) |
| R21 | Live feed integration tests are opt-in and not run in CI (deterministic fixture tests are) | M | L | `CA_TEST_LIVE_FEEDS=1` suite, last run recorded in `docs/sprints/SPRINT_05.md` | Open: schedule a periodic live run |
