# Operations guide (Sprint 03)

This guide covers platform administration procedures, antivirus and object-storage
configuration, retention, and configuration per environment. All settings are
environment variables (`CA_*`); secrets come from the secret manager, never from files in
the repository.

## 1. Platform administration procedures

Platform administrators (`users.is_platform_admin`) use **Administration** in the web app
(`/app/admin`) or the `/api/v1/admin/*` endpoints. Every action is written to the audit
log and listed under *History*. Create the first administrator with
`python -m app.cli create-platform-admin --email … --name …` (password from prompt/env).

| Task | How | Safeguards |
|---|---|---|
| Create an organisation (audit firm = `provider`, client = `client`) | Administration → Organizations → *New organization* | slug unique; kind is immutable |
| Deactivate / reactivate an organisation | Organizations → *Deactivate* | members of an inactive organisation lose access to it on the next request |
| Link an audit firm to a client | Links → *New link* | only `provider` → `client`; re-creating a revoked link reactivates it (logged as `organization.client_link_reactivate`) |
| Revoke a link | Links → *Revoke link* (reason required) | all active authorizations between the two organisations are revoked; audits stay visible but **read-only** |
| Deactivate / reactivate a user | Users → *Deactivate* | all sessions revoked immediately; you cannot deactivate yourself; the last active platform administrator cannot be deactivated |
| Review administrative history | History tab / `GET /admin/audit-events` | append-only log (PostgreSQL triggers block UPDATE/DELETE) |

Organisation administrators (`org_admin`, `client_admin`) manage their own members under
**Members** (`/app/members`):

* **Invite** a person: an email with a single-use link (`#token=…`, valid
  `CA_INVITATION_TOKEN_HOURS`, default 72 h) lets them set a password. Only roles allowed
  for the organisation kind can be granted, and a `client_admin` can never grant
  `org_admin`.
* **Change role / deactivate / reactivate membership**: nobody can change their own
  membership; only an `org_admin` can change or deactivate another `org_admin`; the last
  active administrator of an organisation cannot be demoted or deactivated.
* Users recover access with **Forgot password** (`/forgot-password`): the response is
  always the same (no account enumeration), the link is valid
  `CA_PASSWORD_RESET_TOKEN_MINUTES` (default 30), single use, and resetting revokes all
  sessions.

Audit teams are managed by the audit's lead auditor (or an `org_admin` of the firm) in the
audit's **Team** tab; see the role matrix in `SECURITY.md`.

## 2. Antivirus (ClamAV)

Every uploaded document goes through: **quarantine → scan → clean storage**.

1. The upload is validated (type by content, size, active PDF content), encrypted and
   stored under `org/<client>/quarantine/…` with `scan_status=pending`.
2. clamd scans it over TCP (`INSTREAM`). Only an `OK` answer makes it `clean`; the object is
   then moved to `org/<client>/authorizations/…`.
3. `FOUND` → `infected`: the object is deleted, the signature, engine version and date are
   recorded, the uploader and the audit's managers are notified (`document_infected`).
4. Anything else (clamd down, timeout, size limit, unexpected reply) → `error`: the file
   stays in quarantine. It is **never** treated as safe. It is retried by the worker
   every 10 minutes (`rescan-quarantined-documents`) or manually (*Rescan*).

A document can be downloaded, or count as evidence for approving an authorization or an IP
attestation, only when `scan_status=clean`. Downloads of infected files return 410; of
pending/error files 409 `document.scan_pending`.

| Variable | Default | Notes |
|---|---|---|
| `CA_AV_BACKEND` | `clamd` | `disabled` is refused in staging/production (documents would stay quarantined forever anyway) |
| `CA_AV_CLAMD_HOST` / `CA_AV_CLAMD_PORT` | `localhost` / `3310` | keep clamd on a private network; it has no authentication |
| `CA_AV_TIMEOUT_SECONDS` | `60` | |
| `CA_AV_SCAN_MODE` | `async` | `async`: Celery task after upload (production). `inline`: during the request (tests, e2e) |

clamd's `StreamMaxLength` must be ≥ `CA_UPLOAD_MAX_BYTES` (10 MB default); the
`clamav/clamav` image default (100 MB) is sufficient. Keep `freshclam` running (included in
the official image) and alert when the worker logs repeated scan errors.

## 3. Object storage (S3)

### Protections implemented by the application

* **Encryption at rest, application side:** AES-256-GCM with a fresh data key per object,
  wrapped by `CA_STORAGE_ENCRYPTION_KEY` (envelope encryption). The storage key is bound
  as associated data, so an object copied under another tenant's prefix does not decrypt.
  Optional additional server-side encryption: `CA_S3_SERVER_SIDE_ENCRYPTION=AES256|aws:kms`
  (+ `CA_S3_KMS_KEY_ID`).
* **Tenant separation:** every key is `org/<organization_id>/<area>/…`, generated by the
  server (never from file names). The store refuses any access outside the caller's
  organisation prefix (in addition to the database checks).
* **Integrity:** the SHA-256 of the plaintext is stored in the database and verified on
  every read; a mismatch returns 409 `document.unavailable` and is written to the audit log.
* **No public access:** objects are only served through the API (authenticated,
  authorised, rate limited, `Content-Disposition: attachment`, `CSP: sandbox`). When the
  app manages the bucket (dev only) it applies a Public Access Block.
* **Retention:** see section 4.

### Key rotation

1. Generate a new key: `python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`.
2. Set `CA_STORAGE_PREVIOUS_KEYS` to a JSON object with the old key under its id, e.g.
   `{"k1": "<old key>"}`, set the new key in `CA_STORAGE_ENCRYPTION_KEY` and a new
   `CA_STORAGE_ENCRYPTION_KEY_ID` (e.g. `k2`). New objects use `k2`; old ones still decrypt.
3. Keep previous keys until every object written with them has passed its retention.

### Least-privilege IAM policy (AWS S3; adapt for other providers)

The application needs object read/write/delete and the retention headers on **one
bucket**, nothing else. It must not create buckets (`CA_S3_MANAGE_BUCKET=false`, the
default) or change bucket policies.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CyberauditObjects",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteObject",
        "s3:PutObjectRetention"
      ],
      "Resource": "arn:aws:s3:::cyberaudit-documents/org/*"
    },
    {
      "Sid": "CyberauditHead",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::cyberaudit-documents",
      "Condition": {"StringLike": {"s3:prefix": ["org/*"]}}
    }
  ]
}
```

Create the bucket out of band with: Block Public Access (all four settings), default
encryption (SSE-KMS recommended), versioning, and — if you enable
`CA_S3_OBJECT_LOCK=true` — Object Lock enabled at creation. Prefer workload identity
(IAM role) over static keys; if static keys are used they live only in the secret manager
(`CA_S3_ACCESS_KEY` / `CA_S3_SECRET_KEY` are `SecretStr` and are never logged).

## 4. Retention policy

| Data | Retention | Mechanism |
|---|---|---|
| Authorization documents (clean) | `CA_DOCUMENT_RETENTION_DAYS` (default 3650 days = 10 years) from upload | `retain_until` stored per document; deletion before it is refused by the app; with `CA_S3_OBJECT_LOCK=true` the storage enforces it (COMPLIANCE mode) |
| After retention | object deleted by the daily `purge-expired-documents` job (03:41); metadata and SHA-256 are kept for the audit trail | logged as `document.purge` |
| Infected uploads | deleted immediately after detection; the record (signature, engine, date) is kept | |
| Quarantined files in `error` | kept until a scan succeeds | |
| Audit log | unlimited (append-only) | export/archival is an infrastructure task |
| Notifications | unlimited in this release | |
| Password-reset / invitation tokens | stored hashed, single use, expire after the configured TTL | |
| DNS challenge tokens | expire after `CA_DNS_VERIFICATION_TOKEN_HOURS` (72 h); a verified domain stays valid `CA_DNS_VERIFICATION_VALIDITY_DAYS` (90 days) | |
| IP range attestations | valid `CA_IP_ATTESTATION_VALIDITY_DAYS` (365 days) after confirmation | |

Set the retention to your contractual and legal requirements before production; Object
Lock COMPLIANCE retention cannot be shortened once applied.

## 5. Configuration per environment

| Variable | development | test (pytest / e2e) | staging / production |
|---|---|---|---|
| `CA_ENVIRONMENT` | `development` | `test` | `staging` / `production` |
| `CA_ENCRYPTION_KEY` (Fernet, MFA secrets) | any | any | **required**, valid Fernet key |
| `CA_STORAGE_ENCRYPTION_KEY` | dev placeholder allowed | dev placeholder / test key | **required**, 32-byte urlsafe base64 |
| `CA_STORAGE_BACKEND` | `s3` (SeaweedFS in compose) | `local`; S3 tests via `CA_TEST_S3_*` | `s3` |
| `CA_S3_MANAGE_BUCKET` | `true` (SeaweedFS) | `true` in S3 tests | `false` |
| `CA_S3_OBJECT_LOCK` / `CA_S3_SERVER_SIDE_ENCRYPTION` | off | off | recommended on |
| `CA_AV_BACKEND` / `CA_AV_SCAN_MODE` | `clamd` / `async` | `clamd` / `inline` (fake clamd or real via `CA_TEST_CLAMD_*`, `E2E_CLAMD_*`) | `clamd` (disabled refused) / `async` |
| `CA_APP_BASE_URL` (links in emails) | `http://localhost:3000` | `http://localhost:3100` (e2e) | **https required** |
| `CA_RATE_LIMIT_BACKEND` | `redis` | `memory` | `redis` |
| `CA_RATE_LIMIT_WRITE_PER_MINUTE` | 120 | 120 | tune |
| `CA_RATE_LIMIT_UPLOAD_PER_HOUR` | 60 | 60 | tune |
| `CA_RATE_LIMIT_DOWNLOAD_PER_MINUTE` | 120 | 120 | tune |
| `CA_RATE_LIMIT_ADMIN_PER_MINUTE` | 60 | 60 | tune |
| `CA_RATE_LIMIT_SENSITIVE_PER_MINUTE` | 20 | 20 | tune |
| `CA_RATE_LIMIT_RECOVERY_PER_HOUR` | 5 | 5 | tune |
| `CA_LOGIN_RATE_LIMIT_PER_MINUTE` | 10 | 10 (60 in the e2e run only, all browsers share 127.0.0.1) | 10 |
| `CA_DNS_RESOLVERS` | system resolver | mocked in tests | optional JSON list of resolver IPs |
| `CA_SMTP_*` | Mailpit | not configured (emails logged as not sent) | real relay with TLS |

Each rate-limit budget is counted per user **and** per client IP (the IP budget is 5× the
user budget to tolerate shared NAT). Exceeding one returns 429 with `Retry-After` and an
audit event `rate_limit.exceeded`.

Required processes in production: `api`, `worker` (Celery, queue `default`), `beat`
(Celery beat: rescans, expiry warnings at 06:17, retention purge at 03:41), `clamav`,
PostgreSQL, Redis, S3, SMTP relay.

## 6. Technical audit engine — intervention and emergency stop (Sprint 04)

Every stop requires a written reason, is recorded in the audit log
(`technical.emergency_stop`, `technical.emergency_stop_lift`) and is visible to both
parties. Lifting a stop allows **new** tasks only; stopped tasks are never restarted.

| Situation | Who | Action (UI → API) |
|---|---|---|
| One check must stop now | lead / technical specialist / client admin | Task details → *Stop task* → `POST /audits/{a}/technical/tasks/{t}/stop` |
| Client reports an incident or a maintenance window | client admin or lead | Audit → Technical audit → *Stop all technical execution for this audit* → `POST /audits/{a}/technical/stop` |
| An agent behaves unexpectedly | client admin | Local agents → agent → *Stop this agent* (`/stop`) or *Revoke agent* (`/revoke`, permanent) |
| Client wants everything stopped | client admin | Local agents → *Stop all technical execution for this organization* → `POST /organizations/{org}/technical/stop` |
| Platform-wide incident (bad release, key compromise) | platform administrator | Technical audit → Cloud scanner → *Stop all technical execution on the platform* → `POST /admin/technical/stop` `{scope:"platform"}` |
| Disable the engine durably | operations | set `CA_TECHNICAL_ENGINE_ENABLED=false` and restart the API (gate check `engine_enabled`) |

Effect: active tasks in the scope become `STOPPED`; executors learn it at their next
progress call (≤ 3 s while running) or at claim/start, abort the running check (open
sockets closed, nmap process group killed; a DNS query in flight runs to its 5 s bound)
and report the partial results. The task page shows `halt_state`: wait for
`executor_confirmed` before treating the activity as stopped (`awaiting_executor` means
the executor has not confirmed yet; `operation_abandoned` means the agent process had to
be restarted). Partial results are stored as `incomplete` evidence and
never produce findings. During a platform stop heartbeats return `stop_all` and
executors stop claiming.

**Key compromise.**
* Task-signing key: platform stop → generate a new key with a new id
  (`technical-keys-init`) → deploy → executors receive the new public key with the next
  heartbeat (authenticated channel) → lift.
* Agent CA key: platform stop → new CA → re-enrol every executor (new tokens) → revoke
  the old agents → lift.
* Gateway secret: rotate in the API and the gateway at the same time.

**Agent host interventions.** Run agent commands as the agent user
(`sudo -u cyberaudit-agent cyberaudit-agent renew|status`): `enroll`, `run` and `renew`
refuse other users. A manual `renew` is picked up by the running service without a
restart. After a revocation the service stays stopped (exit 3) until the agent is
re-enrolled with a new token. Cloud scanner in Compose: stop/start the services by name
(`docker compose --profile technical stop|start agent-gateway cloud-scanner`).

**Executor unresponsive.** A claimed task whose lease lapses returns to the queue with a
new nonce (max. 3 deliveries); a running task whose lease lapses becomes `FAILED`
(`executor_unresponsive`). Tasks not started before `expires_at` become `EXPIRED`. The
beat job `technical_maintenance` (every minute) applies this and purges old request
nonces.

**Investigating.** Technical audit → Execution history (filter by status), task details
(events with reasons), Evidence repository (*Verify integrity* recomputes SHA-256 from
storage), audit log actions `technical.*` and `agent.*` (`agent.auth` records every
refused executor request with a reason: `gateway_secret`, `certificate_missing`,
`certificate_superseded`, `agent_unknown`, `agent_revoked`, `signature_headers`,
`timestamp_skew`, `replayed_nonce`, `request_signature_invalid`).

## 7. Docker Compose operation and dependency outages (Sprint 04.2)

Verified on an isolated Compose project with fresh volumes and temporary random secrets
(no real secrets). This is **not** a production deployment: the stack used the
development agent CA and task-signing key (Compose passes no key material), SeaweedFS
and Mailpit. A production deployment has not been installed or validated.

**Start from zero / stop / start again.**

```bash
docker compose --profile technical up -d
```

Migrations run once (`migrate`, 0001→0004), then `api` waits for a healthy database. To
stop without losing data, then start again:

```bash
docker compose --profile technical stop
```

```bash
docker compose --profile technical up -d
```

`down` **without** `-v` keeps the named volumes (PostgreSQL, Redis, object storage,
ClamAV signatures, scanner identity); verified: tasks, evidence (raw object still
downloadable with a valid SHA-256), audit events and the enrolled scanner all survived a
`down` + `up`. `down -v` deletes all data, including the scanner identity (re-enrol).
After `stop`, prefer `up -d` over a bare `start` (see §6: `start` needs every service
of the profile to exist already).

**Health.** `GET /api/v1/health/ready` checks the database only (503 `degraded` when it
is unreachable); `/health/live` checks the process. Redis, ClamAV and object storage have
their own container health checks but are not part of `ready`.

**Behaviour when a dependency is down (observed).**

| Dependency down | Effect | Recovery |
|---|---|---|
| PostgreSQL | requests answer **503 `server.unavailable`** with `Retry-After: 5` (before Sprint 04.2: connection dropped with no response); `ready` = 503 | automatic when the database is back |
| Redis | login and rate-limited routes answer **503 `server.unavailable`** within 2 s — the limiter **fails closed**, nothing is let through unlimited (before: bare 500); Celery workers reconnect | automatic |
| ClamAV | uploads are accepted and stay unscanned (`error`); download and authorization submission are refused | the Celery scan job retries with back-off and marks the file `clean` once ClamAV is back (observed ≈ 1 min); the beat job also rescans every 10 min |
| Object storage | uploads/downloads fail; metadata stays consistent | automatic |
| Agent gateway | executors log `platform unreachable` and back off; nothing is claimed; `agent.offline` is recorded by the beat job (offline threshold + ≤ 1 min) | `agent.online` recorded at the next heartbeat (observed ≈ 20 s) |
| API recreated | the gateway re-resolves `api` (Sprint 04.2 fix); before, agents got HTTP 502 until the gateway was restarted | automatic |

**Container privileges.** `api`, `worker`, `beat`, `web` run as `app` (uid 10001); the
cloud scanner runs as `scanner` (uid 10002), read-only root filesystem, all capabilities
dropped, `no-new-privileges`; `zap` runs as `zap` with all capabilities dropped. The
third-party infrastructure images (PostgreSQL, Redis, ClamAV, nginx gateway/edge,
SeaweedFS, Mailpit) run with their image defaults; harden them in the deployment.

**Logs.** A search of all container logs for every temporary secret found two values,
both written by third-party components: ZAP's API key (ZAP logs `-config` values —
**fixed in Sprint 05.1**, see §8 and risk R4) and SeaweedFS's S3 access key **ID** (not
the secret key). No application log contained a
password, token, private key or the gateway secret. Container stdout is lost when a
container is recreated; ship logs centrally — the PostgreSQL audit log is the durable
record of technical activity.

## 8. Sprint 05.1 procedures

**Software inventory.** Create a technical task with profile
`SOFTWARE_INVENTORY_READONLY` on a `server` asset served by a local agent; it needs a
valid authorization, consent and the additional approval. Follow it on audit → Technical
→ *Software inventory* (status, batches, errors). A `partial` or `unknown` collection
retires nothing; re-run after fixing the cause (permissions, missing package manager).

**EPSS offline import** (air-gapped installations). Download
`epss_scores-YYYY-MM-DD.csv.gz` from FIRST on a connected machine, verify it, then either
upload it on Vulnerabilities → *EPSS import* (platform administrator) or run:

```
python -m app.cli vuln-import --source epss --file epss_scores-YYYY-MM-DD.csv.gz
```

A refused file is recorded as a failed run with its SHA-256 and reason; the source's
freshness is unchanged. Importing an older file never replaces newer current values.

**Risk model v2.** Seeded inactive. Before activating it (`POST
/admin/risk-models/2/activate`), review the *Risk model validation* page (all scenarios
must match) and record the decision; activation affects only future assessments.

**ZAP API key (R4).** Put the key in `ZAP_API_KEY` of the Compose environment (or a file
mounted at `/run/secrets/zap_api_key`); it reaches ZAP and the agent only as a secret
file. After starting ZAP, check the logs:

```
sh infra/zap/zap-log-check.sh <zap-container> <key-file> http://127.0.0.1:8090
```

The check fails if the key appears in the container logs or if ZAP answers without the key.

## 9. Sprint 05.2 procedures

**Agent validation on a Linux VM** (`apps/api/tests/test_vm_agent.py`, opt-in). The
test starts the API, an nginx mTLS gateway (a temporary prefix: the directory is 0711
and the `tls` and `secrets` subdirectories are 0700, so that nginx workers can buffer
request bodies) and drives a VM over SSH. It covers:

- `install.sh` from the wheel;
- enrolment and mTLS heartbeat;
- file permissions, process user and `systemd-analyze security`;
- an inventory compared with `dpkg-query` / `rpm -qa` run on the VM;
- an unreadable source (`partial`);
- stop, start and restart;
- a network cut through the QEMU monitor (offline, then reconnect);
- reboot;
- revocation (the agent exits with status 3 and does not restart);
- `uninstall.sh`;
- a canary check that no secret placed on the VM appears in the stored evidence.

Environment:

| Variable | Meaning |
|---|---|
| `CA_TEST_VM_SSH` | `user@host:port` of the VM (sudo without password) |
| `CA_TEST_VM_KEY` | SSH private key |
| `CA_TEST_VM_PLATFORM` | address of the test host as seen from the VM |
| `CA_TEST_VM_WHEEL` | agent wheel to install |
| `CA_TEST_VM_MONITOR` | QEMU monitor socket (network cut, optional) |
| `CA_TEST_VM_PROXY`, `CA_TEST_VM_PROXY_CA` | HTTPS proxy for `pip` on the VM (optional) |
| `CA_TEST_VM_EVIDENCE` | where to write the JSON evidence |

The test changes the VM hostname for the run (the asset must be in the approved scope)
and restores it at the end. Run it only against a disposable VM.

**CVSS v3.1 FIRST comparison.** See `apps/api/scripts/first_cvss31/README.md`:

1. Download `cvsscalc31.js` and check the pinned SHA-256.
2. Generate the vectors and compute our scores.
3. Run `node --permission --allow-fs-read=<dir> first_runner.mjs …`.
4. Run `compare.py`. Any difference fails the run.

CI runs these steps on every push.

**CPE map maintenance.** Edit `CANDIDATES` in `scripts/verify_distro_cpe_map.py`, then
run:

```
python scripts/verify_distro_cpe_map.py <cache-dir> > verification.json
python scripts/build_distro_cpe_map.py verification.json > app/services/vuln/distro_cpe_map.json
```

Then increase `DISTRO_CPE_MAP_VERSION` in `app/core/vuln.py` and review the diff: an
identity is only kept when the NVD dictionary and a CVE configuration confirm it. Never
add an entry by hand.

**EPSS history.** Rows of `vulnerability_epss_scores` cannot be modified or deleted, not
even by a database operator using the application role. To correct a wrong file, import
the corrected file (a new score date or a new run); the old rows remain as history. A
migration that must change the table has to drop the triggers explicitly (reviewed DDL).


## 10. Sprint 06.1 procedures

### 10.1 PostgreSQL roles (R27)

The procedure is in `docs/DATABASE.md`, under "PostgreSQL roles". In short:

1. Run `db-roles-bootstrap` once per database, with the administrator.
2. On every deployment, as the migrator, run in order:
   - `alembic upgrade head`
   - `db-grants`
   - `compliance-seed`
3. Point the API at the runtime role, and the worker and beat at the worker role.

Docker Compose does this through the `db-roles` and `migrate` services. Add
`CA_DB_MIGRATOR_PASSWORD`, `CA_DB_RUNTIME_PASSWORD` and `CA_DB_WORKER_PASSWORD` to
`.env` (see `.env.example`).

**Upgrading an existing Compose volume** (one created before Sprint 06.1):

1. Set the three passwords.
2. Run `docker compose up db-roles migrate`. The bootstrap gives every existing object
   to `cyberaudit_owner`.
3. Start the other services.

In staging and production, `CA_DB_OWNER_ROLE` is required, and the services refuse to
start with an over-privileged role. If one does:

1. Run `python -m app.cli db-check-privileges` with the same URL; it lists the problems.
2. Fix the role with the bootstrap, never by hand-granting ownership.

### 10.2 Report rendering workers (R29)

- Rendering needs a Celery worker on the `default` queue. Without one:
  - approval jobs stay QUEUED;
  - the version stays `REVIEWER_APPROVAL`;
  - nothing is lost.
- Beat runs `app.worker.report_render_maintenance` every minute. It:
  - requeues jobs whose lease expired (a lost worker) until `max_attempts`;
  - fails them after that;
  - purges draft outputs older than `CA_REPORT_DRAFT_TTL_MINUTES`.
- Settings (defaults in brackets): `CA_REPORT_RENDER_MODE` (`worker`),
  `CA_REPORT_RENDER_ISOLATION` (`subprocess`), `CA_REPORT_RENDER_TIMEOUT_SECONDS`
  (300), `CA_REPORT_RENDER_MEMORY_MB` (1536), `CA_REPORT_RENDER_CPU_SECONDS` (240),
  `CA_REPORT_RENDER_MAX_ATTEMPTS` (3), `CA_REPORT_RENDER_MAX_ACTIVE_PER_ORG` (4),
  `CA_REPORT_RENDER_MAX_ACTIVE_TOTAL` (16), `CA_REPORT_DRAFT_TTL_MINUTES` (60).
- A FAILED approval job shows its error code on the version page. Common codes:
  - `pdfa.not_compliant`: a rendering defect; report it with the failed rules;
  - `pdfa.validator_unavailable` or `pdfa.validator_timeout`: check veraPDF on the
    worker. These are retried;
  - `timeout` (the wall-clock limit), or `render_exit_<code>` (the child process was
    killed, for example by the memory or CPU limit): raise the limit or split the
    report;
  - `version_changed` or `snapshot_mismatch`: the version moved on;
  - `attempts_exhausted` or `lease_expired`: the worker was lost too often.
  The approver can request approval again.

**Measured limits.** These come from `tests/test_report_concurrency.py::test_load`, run
on 2026-12-11 on PostgreSQL 16, 4 CPUs, development container. They describe this
machine, not a production sizing.

| Measurement | Value |
|---|---|
| Admission: 16 simultaneous draft-render requests (8 versions × PDF and HTML) for one organisation | 4 accepted (202); 12 refused with 429 `report.render_busy`; request p50 0.357 s (second run: 0.366 s) |
| Throughput: the same 16 draft jobs, 4 worker processes, subprocess isolation | 7.76 s in total, **2.06 jobs/s** (second run: 7.38 s, 2.17 jobs/s) |
| Render time per job (test audit report, draft, no PDF/A step) | p50 1.393 s, p95 1.621 s, max 2.604 s (second run: 1.393 / 1.524 / 1.628 s) |
| Deadlocks / 5xx under mixed load | 0 / 0 |

Notes for sizing:

- The jobs measured were drafts. An approval adds the PDF/A conversion and a veraPDF
  run, which starts a JVM per final PDF. On the same machine one veraPDF run on a
  15-page PDF took 1.39–1.49 s (3 runs, while the test suite was also running). Plan an
  approval at roughly twice the cost of a draft of the same report.
- Large reports render proportionally longer.
- Each render may use up to `CA_REPORT_RENDER_MEMORY_MB` (1536 MB by default), so
  provision memory per worker concurrency accordingly.
- Repeat the measurement on the target hardware:

  ```bash
  CA_RUN_CONCURRENCY=1 CA_CONCURRENCY_REPORT=out.json pytest tests/test_report_concurrency.py -k load
  ```

### 10.3 veraPDF

- The API image installs veraPDF 1.30.4 in `/opt/verapdf`, using
  `apps/api/infra/verapdf/install.sh`. The installer's SHA-256 is pinned and checked.
- The installer needs Java 21: the image ships `openjdk-21-jre-headless`.
- On another host, run the same script, then set `CA_REPORT_PDFA_VALIDATOR_PATH`.
- `CA_REPORT_PDFA_VALIDATION=off` is accepted only in the test environment. The stored
  result then says `NOT_EXECUTED`, and such a version is never presented as PDF/A
  validated.
- To upgrade veraPDF:
  1. change `VERSION` and `SHA256` together, after reading the release notes;
  2. run `tests/test_report_pdfa.py` with `CA_REQUIRE_VERAPDF=1`.

### 10.4 PDF verification procedure (for a recipient or an auditor)

1. **Integrity of the download.** Download the final PDF from the version page, then
   compute its SHA-256 (`sha256sum report.pdf`). It must equal:
   - the "PDF SHA-256" shown on the version page;
   - the `X-Content-SHA256` header of the download;
   - the `result_pdf_sha256` of the approval render job.
2. **Platform check.** `GET /api/v1/audits/{a}/reports/{r}/versions/{v}/verify` must
   return:
   - `snapshot_hash_ok: true` (the stored snapshot still has its hash);
   - `artifacts_stored_ok: true` (the stored bytes match the hashes in the database);
   - `reproducible: true` (re-rendering the snapshot gives the same bytes);
   - `artifact_profile: pdfa-2b/1` and `pdfa_status: PASSED`.
   Versions approved before Sprint 06.1 have no profile and are plain PDFs.
3. **Independent PDF/A check.** Run:
   `verapdf --flavour 2b --format text report.pdf`
   It must answer `PASS`. The result stored by the platform contains the validator
   version and the SHA-256 of the full veraPDF report.
4. **Signature.**
   - PDF/A is **not** a signature.
   - Until a qualified provider is integrated (R24, INCOMPLETE), outside tests no
     report carries a signature with legal effect.
   - Once one is integrated, validate the signed PDF independently, for example with
     the European Commission's DSS demonstration validator or the signing QTSP's
     validator. Check that:
     - the signature is a qualified electronic signature;
     - the signer is the approving auditor;
     - the signed revision is byte-identical to the approved PDF (step 1 hash).
   - A `sandbox` signature has no legal effect and exists only in test environments.

### 10.5 Compliance catalogues (R25)

- `compliance-seed` (run by `migrate`) loads the committed official bundle. It is
  idempotent and append-only:
  - unchanged content is skipped;
  - changed content becomes a new revision that supersedes the old one;
  - nothing is ever updated in place.
- To refresh the bundle from the official sources:
  1. download the source documents listed in `SOURCES` of
     `apps/api/infra/compliance/build_official_bundle.py`;
  2. run the builder (`--sources DIR --retrieved-at …`);
  3. review the diff;
  4. run it again with `--check`;
  5. commit;
  6. deploy, so that `compliance-seed` loads the new revision.
  If any identifier or title is missing from a source, the builder stops and writes
  nothing.
- **Licensed standards.** ISO/IEC 27001/27002 and CIS Controls text may be imported
  only by an organisation that holds a licence:
  - use `POST /organizations/{org}/compliance/catalogs` with content class `LICENSED`
    and a licence attestation;
  - the catalogue is visible to that organisation only;
  - it starts `UNVERIFIED`.
  Never put licensed text into the global bundle.
- Review (`POST /compliance/catalogs/{id}/review`) records VERIFIED or REJECTED with a
  note, as an event. VERIFIED requires a recorded source hash.
