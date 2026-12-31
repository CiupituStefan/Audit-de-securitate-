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
| Deactivate / reactivate an organisation | Organizations → *Deactivate* | members of an inactive organisation lose access to it on the next request; its queued and running tests are stopped, its agents are refused and no test of its audits can start (R98). What is affected is shown before confirming. After a reactivation tests are requested again, and an agent service that stopped is started again on its machine |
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

Since Sprint 23 every stored file can be moved to a new key, and the earlier key taken out: the steps
are in section 43. Until then this place said that earlier files stay on the old key, and the steps did
not work with our own Compose files (R141).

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
        "s3:GetObjectVersion",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutObjectRetention",
        "s3:GetObjectRetention",
        "s3:GetObjectLegalHold",
        "s3:PutObjectLegalHold"
      ],
      "Resource": "arn:aws:s3:::cyberaudit-documents/org/*"
    },
    {
      "Sid": "CyberauditHead",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::cyberaudit-documents",
      "Condition": {"StringLike": {"s3:prefix": ["org/*"]}}
    },
    {
      "Sid": "CyberauditVersions",
      "Effect": "Allow",
      "Action": ["s3:GetBucketVersioning", "s3:ListBucketVersions"],
      "Resource": "arn:aws:s3:::cyberaudit-documents"
    }
  ]
}
```

The version permissions (Sprint 12) are needed to delete a file for good on a versioned
bucket. Without them nothing is lost, but no file can be disposed of (section 32).
`GetObjectVersion`, `GetObjectRetention`, `GetObjectLegalHold` and `PutObjectLegalHold` (Sprint 23) are
needed by `storage-status` and `storage-reencrypt` (section 43): a file written again keeps its term and
its hold. They can be given only for the time of the change.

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
| Working files, library versions, vulnerability documents, technical evidence | the provider's retention policy, from the closing of the audit; never before their own `retain_until` (`CA_DOCUMENT_RETENTION_DAYS`) | only from a disposal list approved by a second administrator (section 32); without an approved policy they are kept |
| Anything under a legal hold | until two administrators lift the hold | blocks lists and the automatic purge |
| Reports, signed reports, snapshots, histories | unlimited | never deleted by the platform |
| Infected uploads | deleted immediately after detection; the record (signature, engine, date) is kept | |
| Quarantined files in `error` | kept until a scan succeeds | |
| Audit log | unlimited (append-only) | export/archival is an infrastructure task |
| Read notifications | the provider's policy (example: 12 months) | removed by `retention-daily`; unread ones are kept |
| Password-reset / invitation tokens | stored hashed, single use, expire after the configured TTL | |
| DNS challenge tokens | expire after `CA_DNS_VERIFICATION_TOKEN_HOURS` (72 h); a verified domain stays valid `CA_DNS_VERIFICATION_VALIDITY_DAYS` (90 days) | |
| IP range attestations | valid `CA_IP_ATTESTATION_VALIDITY_DAYS` (365 days) after confirmation | |

Set the retention to your contractual and legal requirements before production; Object
Lock COMPLIANCE retention cannot be shortened once applied.

## 5. Configuration per environment

| Variable | development | test (pytest / e2e) | staging / production |
|---|---|---|---|
| `CA_ENVIRONMENT` | `development` | `test` | `staging` / `production` |
| `CA_ENCRYPTION_KEY` (Fernet, MFA and SSO client secrets) | any | any | **required**, valid Fernet key |
| `CA_ENCRYPTION_PREVIOUS_KEYS` (comma separated; only while the key is replaced, §35) | empty | empty | empty, or valid keys other than the current one |
| `CSP_REPORT_ONLY` (web; §35) | `false` | `false` | `false`; `true` only for a short investigation |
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

## 11. Sprint 06.2 procedures — pilot environment

The pilot (`infra/pilot/`) is a separate Compose project (`cyberaudit-pilot`) with its
own networks, volumes and secrets. It runs with `CA_ENVIRONMENT=staging`, so every
production safeguard of the application applies. It is **not** a production
deployment and holds **synthetic data only** (no client data, ever).

### 11.1 Start, stop, components

```
infra/pilot/init-secrets.sh cyberaudit-pilot-api:local   # once; writes infra/pilot/secrets (git-ignored)
docker compose -f infra/pilot/compose.yml up -d
```

| Component | Pilot implementation | Status |
|---|---|---|
| HTTPS | nginx edge, TLS 1.2/1.3, HSTS, only `127.0.0.1:8443` published | PASS (verified) |
| Certificate | private pilot CA (P-384, 90 days, `keyUsage` + `basicConstraints`), edge certificate 30 days | private CA only — a publicly trusted certificate needs a real domain: NOT EXECUTED |
| Secrets | Sprint 06.3: HashiCorp Vault, injected at start-up per service (§15) | PASS (06.3); the 06.2 file secrets are only imported once by `vaultctl.py init` |
| PostgreSQL | 16, SCRAM, `log_statement=ddl`, four application roles + read-only backup role, internal network | PASS |
| Redis | password (`requirepass`), internal network, non-root | PASS (NOAUTH without the password) |
| Worker + beat | separate containers, worker DB login, JSON logs | PASS |
| Object storage | SeaweedFS, internal network; bucket created by `storage-init`; application identity scoped to the bucket with Read/Write/List/Tagging only (no Admin, no WriteAcp); objects are AES-GCM ciphertext from the application | PASS (create/delete bucket, `public-read` ACL and anonymous GET refused) |
| ClamAV | `clamd`, internal network | PASS (clean → clean, EICAR → infected) |
| Monitoring | Sprint 06.3: Prometheus, Alertmanager (e-mail), blackbox probes, exporters, Loki ruler (§18) | PASS (06.3) |
| Central logs | Sprint 06.3: Vector → Loki (tenants, RBAC) + WORM archive (§17) | PASS (06.3) |
| Backup | `backup-scheduler` service + WORM archive (§21) | PASS (06.3) |
| Signing | `report_signature_provider=disabled`; sandbox refused in staging | as designed — no QTSP integrated (R24) |

### 11.2 Secrets: rotation and recovery

* **Generation:** `init-secrets.sh` (random 32-byte values, Fernet keys, technical keys
  generated by the API image, pilot CA). Never committed (`infra/pilot/.gitignore`).
* **Database login passwords:** write the new value to the secret file, run
  `docker compose run --rm db-roles` (sets the passwords of migrator/runtime/worker
  from the files), then restart api, worker, beat. The backup role's password is
  changed by the administrator (`ALTER ROLE cyberaudit_backup PASSWORD ...`) and both
  files (`db_backup_password`, `db_backup_password_job`) updated.
* **Field encryption key:** section 35. **Storage encryption key:** section 43. In both, the new key is
  added, made current, and the old one kept until everything was encrypted again.
* **Technical keys (task signing, agent CA):** §6.
* **Edge certificate:** re-issue before day 30 (`init-secrets.sh` block "Private pilot
  CA"), `docker compose up -d --force-recreate edge`.
* **Backup passphrase:** a new passphrase applies to new sets only; keep every old
  passphrase as long as sets encrypted with it are retained (35 days), in the
  break-glass store, never on the backup host.
* **Recovery of a lost secret:** database passwords — reset with the administrator;
  Redis — new value + restart; encryption keys — **not recoverable**: data encrypted
  with a lost key is lost, which is why keyrings and the break-glass copy exist.

### 11.3 PostgreSQL administration, break-glass, MFA (R27)

* The API and the workers connect as `cyberaudit_runtime` / `cyberaudit_worker`
  (own nothing; start-up privilege self-check in staging/production). The
  administrator credential is mounted **only** into the one-shot `db-roles` job
  (`pg_admin_password_bootstrap`), never into api/worker/beat (verified:
  `env-from-secrets.sh` sets `CA_DB_ADMIN_URL` only when that file exists).
* **Break-glass:** the administrator password is held outside the hosts (two-person
  sealed copy / vault). Use it only for: role bootstrap, restore (§14), an incident.
  Every use is logged by PostgreSQL (`log_statement=ddl`, connections) and must be
  recorded in the incident log with the reason; rotate it after use.
* **MFA for administrators:** platform administrators must enrol TOTP at first login
  (verified on the pilot over HTTPS: before enrolment `/audits` → 403; wrong code →
  401; after enrolment → 200; 10 recovery codes; logout → 401). MFA for the database
  administrator is the responsibility of the access path (bastion/VPN with MFA, or
  the managed database's IAM); in the pilot the database has no published port.
* **Privileged-change detection:** the `db-integrity-watchdog` beat task (every 15 min)
  fingerprints functions, triggers, event triggers, table owners/ACLs/RLS and role
  attributes/memberships against the last baseline (`db-integrity-baseline`, recorded
  by the `migrate` job after migrations). A drift logs CRITICAL and records
  `db.integrity_drift`. Verified on the pilot: `ALTER TABLE audit_events DISABLE
  TRIGGER ...` as superuser → task result `ok: False`, CRITICAL log line, audit event
  `db.integrity_drift`; after re-enabling → `OK ... matches baseline`.
* After an intentional change (a migration): the `migrate` job records a new baseline;
  a manual change requires `python -m app.cli db-integrity-baseline` by the migrator,
  with the change ticket.

### 11.4 EU trusted lists

* `python -m app.cli trusted-lists-sync` (beat daily at 05:13 and 17:13 UTC) downloads
  the LOTL, verifies its XAdES signature against the six LOTL signing certificates
  pinned from OJ C/2026/1944, then each national list against the certificates the
  LOTL publishes for it; refuses expired lists (`next_update` in the past), sequence
  regressions and unsigned/altered documents; stores every accepted version (SHA-256,
  sequence, issue/next-update) and every rejection, each as an audit event.
* Offline import (no egress, or an incident): `trusted-lists-sync --lotl-file F
  --tl-file RO=F2`. Pilot run: LOTL sequence 399 and RO sequence 86 (190 services)
  ACCEPTED; an altered RO list REJECTED `signature_invalid: InvalidDigest` (exit 1);
  re-import → UNCHANGED.
* `trusted-lists-services --territory RO --type RemoteQSigCDManagement/Q` lists the
  services by type and **status**. A provider name in the list proves nothing about its
  other products: only a service with the right type, a `granted` status and the
  qualifiers needed counts (docs/QTSP_EVALUATION.md).
* The Trusted List Browser is a viewing aid, not a validator; validation uses the DSS
  validator with the verified lists.

### 11.5 Signing operations: QTSP outage, credential expiry, stale requests

Signing is disabled in the pilot. When a QTSP is integrated:

* **QTSP outage:** a poll or callback that cannot reach the provider records
  `provider_unavailable`, audits `report.signature_provider_error`, logs ERROR and
  answers 503 `report.signature_provider_unavailable`; nothing changes state; the
  maintenance task retries (every 5 min).
* **Expired/revoked API credentials:** recorded as `provider_auth_error`, logged
  CRITICAL (alert §13). Replace the credential in the secret store, restart workers.
* **Requests left pending:** after `CA_REPORT_SIGNATURE_PENDING_TIMEOUT_HOURS` (72)
  the request is cancelled at the provider and marked `expired_pending`; the version
  stays APPROVED and can be signed again.
* **Validator (EU DSS):** `cyberaudit-validator` in the API image; its trusted-list
  cache in the `dsscache` volume. An unavailable validator blocks publication (never a
  fallback to the provider's verdict).

## 12. Logs (R10)

* **Format:** every Python service (api, worker, beat, CLI) writes one JSON object per
  line to stdout: `ts` (UTC, ms), `level`, `logger`, `message`, `service`,
  `environment`, `stream` (`audit` for audit-event mirrors, else `app`),
  `correlation_id` (the request's `X-Request-ID`, carried into Celery task headers),
  extras, `exception`. The edge writes JSON access logs without query strings. The
  backup job writes JSON lines. PostgreSQL logs DDL and connections.
* **Masking:** a filter on every handler redacts private keys (PEM), bearer/basic
  credentials, JWTs, `key=value` secrets, URL credentials, and fields named like
  password/secret/token/api key/authorization/cookie/credential/signature value/document
  content. Document content and private keys are never logged by the code; the filter
  is the second line (tests: `tests/test_logging.py`).
* **Audit vs technical:** the authoritative audit trail is the append-only `audit_events`
  table (protected by triggers and roles; the table itself is **not** hash-chained, only the
  exported file is). `python -m app.cli audit-export --after-id N --prev-hash H`
  exports it as a hash-chained JSONL file for an external, write-once store. It waits for
  whoever is writing an event and ends below them, so that none is left out (R117);
  `audit-verify FILE` re-checks the chain (any altered, removed or reordered line fails).
* **Retention (pilot):** container logs 20 MB × 10 files per container (local only).
  Target for production: technical logs 90 days, audit export ≥ the retention of the
  audit records (§4), write-once storage, separate access (operators read technical
  logs; only the security officer reads the audit store).
* **Sprint 06.3: central shipping, tamper-evident storage and log alerting are
  implemented — see §17 and §18.** Historical note (06.2): The application side (structured JSON, correlation, masking, audit
  export with hash chain) is ready for a collector (e.g. a log agent reading the
  Docker JSON files and shipping to a store with object lock). Scanner, agent and QTSP
  logs follow the same format when they run on the platform side; the agent's local
  journald logs are not shipped.

## 13. Alert rules

Sprint 06.2 list of signals; Sprint 06.3 implements the alerting (§18):

| Signal | Source | Severity |
|---|---|---|
| `database integrity drift` (logger `cyberaudit.worker`, audit `db.integrity_drift`) | watchdog | page |
| `provider_auth_error` (logger `cyberaudit.reports.signature`, CRITICAL) | signing | page |
| `provider_unavailable` repeated > 30 min | signing | ticket |
| `trust.list_sync` with `REJECTED` or a list past `next_update` | trusted lists | ticket (page if the LOTL is rejected) |
| backup job exit ≠ 0, or no new set in 26 h | backup | page |
| `backup-verify` not ok | restore test | page |
| privilege self-check failure at start-up (API/worker refuses to start) | api/worker | page |
| container unhealthy (api, worker, postgres, redis, clamav, edge) | Docker health | page |
| ClamAV signature database older than 3 days | clamav | ticket |

## 14. Backup, restore and disaster recovery (R8)

**Backup** (`infra/backup/backup.sh`, pilot: `docker compose -f infra/pilot/compose.yml
--profile backup run --rm backup`):

* database: `pg_dump -Fc` as `cyberaudit_backup` (`pg_read_all_data`, CONNECT granted by
  `db-roles-bootstrap` through `CA_DB_BACKUP_ROLE`; it cannot write);
* object storage: pilot — cold copy of the SeaweedFS volume, mounted read-only (stop
  `object-storage` during the copy); production S3 — bucket versioning + replication
  to another account/region with object lock (the script does not copy S3);
* each file encrypted (`openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha512`);
  `MANIFEST` with Alembic revision and plain + cipher SHA-256 of every file;
  `MANIFEST.hmac` keyed from the passphrase; sets older than 35 days deleted;
* schedule: Sprint 06.3 `backup-scheduler` and off-host WORM archive (§21).

**Restore** (never over an existing database or a non-empty directory):

1. break-glass administrator: `restore.sh <set> <new database> <new storage dir>` with
   `CA_RESTORE_ROLE=cyberaudit_owner` — verifies the HMAC, then every cipher and plain
   hash, before anything is restored;
2. `db-roles-bootstrap --database <new>` and `db-grants` (roles and grants);
3. `db-integrity-check` (must match the baseline);
4. start an object store on the restored volume; `backup-verify --expected-revision
   <rev>` (re-hashes every authorization document, technical evidence, report PDF/HTML
   and signed report against the database; a missing protected object fails);
5. switch the services to the restored database/storage only after 3 and 4 pass.

**Drills executed (synthetic data):**

| Drill | Result |
|---|---|
| Development e2e database (3 authorization documents, 1 PDF, 1 HTML, 1 signed report, 258 audit events) | backup 2.8 s, restore 1.7 s; `backup-verify` ok; row counts identical; append-only trigger active; altered signed object → `StorageIntegrityError`; altered backup file → "ciphertext hash mismatch"; wrong passphrase / altered manifest → "MANIFEST authentication failed"; overwrite refused — **PASS** |
| Pilot (staging; DB with trusted lists, catalogues, audit events; object volume with a synthetic encrypted canary) | backup 1.6 s, restore 2.0 s into `cyberaudit_restore` + new volume; overwrite of `cyberaudit` refused; roles/grants re-applied; `db-integrity-check` OK; row counts identical (7 tables); append-only triggers enabled; restored SeaweedFS served the canary, SHA-256 verified; `backup-verify` ok (no application documents in the pilot yet) — **PASS** |
| Worker killed (SIGKILL) and restarted | healthy again in < 10 s; interrupted render jobs are reclaimed after their lease (Sprint 06.1 tests `tests/test_report_jobs.py`) — **PASS** |

**Sprint 06.3:** full DR on new infrastructure with measured RPO/RTO — §21. Still not
measured: production-size data, a physically different host, S3 versioning/replication.

## 15. Secret manager — HashiCorp Vault (Sprint 06.3)

The pilot keeps **no static secret** in Compose files, images or versioned
configuration. Every service obtains its secrets from Vault 1.21 at start-up.

| Piece | Implementation |
|---|---|
| Vault | single node, integrated (raft) storage, TLS (pilot CA), no published port; reachable only on the internal `secrets` network (172.31.250.0/24) |
| Unseal | Shamir, 5 shares, threshold 3 (`vaultctl.py unseal KEY KEY KEY`). A restarted Vault is sealed and **every service refuses to start** (fail-closed) |
| Audit | two audit devices (stdout → central logs, file `/vault/logs/audit.log`); values are HMAC'd by Vault, never in clear |
| Service identities | one AppRole per service (api, worker, beat, migrate, db-roles, secrets-agent, archive-agent, archive-init, backup), each with its own policy and its secret ID bound to the service's fixed address (`token_bound_cidrs`/`secret_id_bound_cidrs`) |
| Injection | `app.core.vault_env` (`VAULT_SPEC_FILE`): AppRole login, KV v2 and database (static/dynamic) values put in the child process environment or in tmpfs files; on any failure: exit 78, one CRITICAL line without values (`secrets unavailable, refusing to start`, alert `SecretsUnavailable`) |
| Infrastructure secrets | `app.core.secrets_agent`: renders PostgreSQL/Redis/S3/edge/monitoring/log secrets and PKI certificates onto tmpfs volumes; renews certificates before expiry |
| Database | database secrets engine: static roles `migrator`, `runtime`, `worker`, `backup`, `monitor` (Vault holds and rotates the passwords); dynamic roles `bootstrap` (15 min, role job only), `dba` (1 h, individual), `breakglass` (1 h, quorum token only); `vault_root` known only to Vault |
| PKI | pilot CA in Vault; roles `internal` (service certificates) and `edge` |
| Administrators | userpass + **mandatory TOTP** (Vault login MFA), individual accounts: `infra-alice`, `infra-dan` (policy `admin-infra`), `dba-bob` (`admin-dba`); tokens 1 h, bound to the bastion address |

**Separation (verified, `063-vault-tests-1.txt`):** the infra administrator cannot read
database credentials or the break-glass role, rewrite policies, create administrator
accounts, disable the audit device, destroy secret versions or read the archive
administrator credential; the DBA cannot read application keys nor the break-glass role;
the api cannot read the backup passphrase or the migrator password; the worker cannot
read the PostgreSQL superuser; migrate cannot read SMTP. API credentials presented from
another address are refused.

**Operations** (`infra/pilot/vaultctl.py`, from the bastion):

* `login USER` — password + TOTP; session token 1 h.
* `rotate-db ROLE --user U` — controlled rotation of a database login: Vault sets a new
  password, consumers are recreated. Measured: runtime rotated, old password refused,
  `/health/ready` 200 after the restart.
* `secret-id SERVICE --user U` — new secret ID; every previous one destroyed (old ID
  refused afterwards).
* `snapshot OUT --user U` — raft snapshot (the scheduled backup takes one every run).
* `mfa-reset TARGET --user U` — lost TOTP device of another administrator (never on
  oneself); old device refused, new enrolment handed over separately.
* `finalize` — revokes the initial root token and deletes the legacy secret files. **Not
  yet run on the pilot** (kept until the DR drill was complete; manual step).

**Availability:** Prometheus scrapes Vault health; a sealed or unreachable Vault raises
`VaultSealed` / `ProbeFailed`; services keep running with the secrets they hold and refuse to
(re)start until Vault is unsealed.

**Pilot limitation:** the five unseal shares, the administrators' passwords and TOTP
enrolment URLs are written under `infra/pilot/secrets/custodians/` on the one pilot
host. In a real deployment each share goes to a different custodian (offline), each TOTP
secret only to its owner's authenticator, and Vault runs as an HA cluster with
auto-unseal by an HSM/KMS.

## 16. Break-glass and administrator MFA recovery

**Vault root (quorum):** `vaultctl.py generate-root KEY KEY KEY` (3 custodians) → a root
token in `secrets/custodians/breakglass_root_token`. Every attempt is in the audit log
and raises `VaultRootTokenGenerated` (critical, e-mailed to `security@`). Revoke it as
soon as the emergency is over: `vaultctl.py revoke-breakglass` (the token is refused
afterwards). One share alone: "quorum not reached; attempt cancelled".

**Database superuser:** only `database/creds/breakglass` (1 h), readable only with a
root token; issuing it raises `BreakglassDatabaseCredential`. Revoke the lease after use
(`sys/leases/revoke`); the role is dropped.

**Separate administrators:** application administrators (platform admins, MFA in the
application), infrastructure administrators (Vault `admin-infra`), database
administrators (Vault `admin-dba`, individual dynamic logins), archive administrator
(credential readable only by the archive init job, §17). Nobody holds two of these
roles in the pilot.

**Application users — lost MFA device (Sprint 06.3):**

1. *Device lost, recovery codes available:* sign in with a single-use recovery code,
   then **Settings → Security → Replace authenticator** (`POST /auth/mfa/replace`,
   password asked again). The current authenticator stays valid until the new one is
   confirmed (`/auth/mfa/enroll/confirm`): there is no moment without MFA. On
   confirmation: 10 new recovery codes (old ones invalid), other sessions signed out,
   audit `auth.mfa_replaced`, security e-mail (RO/EN).
2. *Device and recovery codes lost:* a platform administrator verifies the person's
   identity out of band (video call / known phone number / manager confirmation —
   recorded in the ticket), then **Administration → Users → Reset MFA** with the reason
   (`POST /admin/users/{id}/mfa-reset`). Removes the authenticator and every recovery
   code, closes every session, audit `admin.user_mfa_reset` with the reason, alert
   `MfaResetByAdministrator`, security e-mail to the user. Never on oneself. **Not an
   exemption:** a user the policy requires MFA from (platform administrators, privileged
   roles) can do nothing but enrol a new authenticator at the next sign-in. There is no
   permanent MFA bypass anywhere.

**Pilot test (HTTPS, 2026-12-12 16:59, `063-mfa-loss.txt`):** platform administrator
with the device "lost": recovery code → authenticated; replace with a wrong password →
400; replace + confirm → 10 new recovery codes; old authenticator and old recovery code
→ 401; new authenticator → authenticated; e-mail "Dispozitivul de autentificare
multi-factor a fost înlocuit". Reset of another user's MFA by the administrator: reason
too short → 422; reset → 200; second reset → 409 `admin.mfa_not_enabled`; old
authenticator refused; e-mail "…resetată de un administrator"; alert
`MfaResetByAdministrator` fired (17:00:23). The reset user was a client user, for whom MFA
is optional (R34): they signed in with the password alone, as before enrolment. A
platform administrator without MFA only reaches `mfa_enrollment_required` (demo step 1).

## 17. Central logs, WORM archive (R10)

```
docker logs (json-file, rotated) ─► Vector ─► loki-gateway (TLS, basic auth, RBAC) ─► Loki
                                        └────► archive-proxy ─► SeaweedFS archive (object lock COMPLIANCE)
```

* **Sources:** every container of the pilot (api, worker, beat, PostgreSQL, Redis,
  Vault + audit device, edge, object storage, ClamAV, mail relay, backup job and
  scheduler, secrets agent, exporters). The Local Agent and the scanners log in the same
  JSON format; the agent runs on the client's host and its local logs are not shipped
  (by design). QTSP calls log through the API/worker (no QTSP integrated).
* **Parsing:** JSON lines kept as they are; other formats wrapped with `ts` (UTC),
  `level`, `service`, `stream`. `correlation_id` is the request's `X-Request-ID`
  (edge → API → Celery).
* **Tenants:** `audit` (Vault audit device, application audit-event mirrors) and `tech`
  (everything else), separated at ingestion.
* **Masking:** Vector re-applies the masking rules (passwords, tokens, keys, URL
  credentials, bearer/basic) after the application's own filter. Secret scan over the
  exports, raw Docker logs and the Vault audit log: 56 secret values (and their URL- and
  base64-encoded forms) — **0 hits** (`063-secret-scan.txt`).
* **RBAC (gateway):** `ops` reads `tech` only; `audit` reads `audit` only; nobody can
  delete, change rules or push through the gateway; a forged `X-Scope-OrgID` is
  overwritten. Loki has `deletion_mode: disabled`.
* **Retention:** `tech` 30 days, `audit` 400 days (Loki overrides, configurable);
  archive: logs 400 days, backups 35 days, **COMPLIANCE** object lock (no identity,
  including the archive administrator, can delete or shorten a locked version).
* **Export with integrity:** `infra/pilot/logexport.py export --user ops|audit --query Q
  --since --until --out DIR` pages through Loki, removes duplicates on `event_id`,
  writes `events.jsonl` (sorted) and `MANIFEST.json` (counts, SHA-256);
  `logexport.py archive ...` reads the same window from the WORM archive (oldest locked
  version, reports overwritten objects); `verify DIR` and `compare A B`.
* **Delivery is at-least-once:** Vector checkpoints and its disk buffer survive restarts
  and outages; duplicates are possible after a crash and are removed at export.

**Tests (`063-log-tests.txt`, `063-volume.txt`, `063-worm*.txt`):**

| Test | Result |
|---|---|
| Collector stopped during 5 000 events | 5 000/5 000 delivered, 3.1 s after restart |
| Loki down 45 s | 5 000/5 000, 19.4 s after recovery |
| Network loss (collector disconnected) | 5 000/5 000, 27.3 s after reconnection |
| SIGKILL of the collector during 50 000 lines | 67 965 received → export: exactly 1..50 000 (17 978 duplicates removed) |
| Export integrity | Loki export SHA-256 = WORM archive export SHA-256 (50 000 events) |
| High volume | 200 000 events complete; burst of 300 000 over 3 rotated files complete in 17.3 s |
| Lost events | **defect found and fixed:** rotated Docker log files were not read (174 966 lines lost in the first volume test); Vector now reads `*-json.log.*` too |
| WORM | locked versions: delete / shorten retention / overwrite refused for every identity; writers cannot change the lock configuration or delete the bucket. **Finding:** the archive administrator could remove the *default* retention rule of the bucket (existing locked versions stay protected); mitigated: only the archive init job can read that credential, the infra administrator is denied it |

## 18. Monitoring and alerts

Prometheus (internal `mon` network, not published), Alertmanager → e-mail (pilot relay,
§19), blackbox probes, exporters for PostgreSQL, Redis, Vault, Vector; log-derived rules
evaluated by the Loki ruler. Neither metrics nor administration endpoints are published:
the edge forwards only the application.

| Alert | Source | Severity |
|---|---|---|
| `ProbeFailed` — blackbox probes: edge HTTPS, API readiness, Vault, object storage, WORM archive, Redis TLS, Loki gateway, mail relay STARTTLS, ClamAV, PostgreSQL | blackbox | critical |
| `ApiErrorRateHigh` (5xx > 5 %), `ApiLatencyHigh` (p95 > 2 s) | edge logs → Vector metrics | warning |
| `ScrapeTargetDown`, `PostgresDown`, `RedisDown`, `VaultSealed` | exporters | critical |
| `WorkerNotProcessing` (no task completed in 10 min), `JobQueueBacklog` (> 100) | worker logs / Redis exporter | critical / warning |
| `BackupFailed`, `BackupMissing` (26 h) | backup logs | critical |
| `CertificateExpiresSoon` (< 14 days), `CertificateExpired` | blackbox TLS | warning / critical |
| `LogDeliveryErrors`, `LogBufferGrowing` | Vector | warning |
| `CriticalLogEvent`, `SecretsUnavailable` | Loki ruler (tech) | critical |
| `VaultRootTokenGenerated`, `BreakglassDatabaseCredential`, `VaultPermissionDeniedBurst`, `DatabaseIntegrityDrift`, `MfaResetByAdministrator` | Loki ruler (audit) | critical / warning |
| `TrustedListRefused`, `TrustedListSyncMissing` (26 h) | Loki ruler (tech) | critical / warning |

Observed firing and e-mailed on the pilot: RedisDown (and resolved), ProbeFailed,
ScrapeTargetDown, CriticalLogEvent, BackupMissing (pending), BreakglassDatabaseCredential,
VaultPermissionDeniedBurst, VaultRootTokenGenerated (fired 22 s after the generation,
e-mailed 30 s later), CertificateExpiresSoon, TrustedListRefused (16 s after the refusal,
e-mailed 30 s later).

## 19. E-mail

* **Application side (implemented, tested):** SMTP with STARTTLS and certificate
  verification, authentication, idempotent `Message-ID` (retries reuse it), retry with
  backoff in the worker, rate limit (`CA_SMTP_RATE_LIMIT`), DKIM signing (rsa-sha256,
  key from Vault) verified by `dkimpy` in the tests, RO/EN templates; the delivery log
  records recipient domain, template, Message-ID and outcome — **never the content**.
* **Pilot relay:** Mailpit behind STARTTLS + authentication; it keeps every message for
  inspection and **delivers nothing outside**. Invitations, notifications, password
  reset (RO and EN), approvals, audit completion and MFA security notices were sent and
  inspected there (demo audit, `docs/sprints/SPRINT_06_3.md` §8).
* **Real provider: INCOMPLETE** — no provider account exists for the project. SPF, DKIM
  DNS record and DMARC need a real sending domain: **NOT EXECUTED**. Before production:
  provider with TLS-only submission, SPF `-all` for the provider, DKIM key in Vault and
  its public key in DNS, DMARC `p=quarantine` then `reject`, bounce/complaint handling.

## 20. TLS

* **Internal TLS (implemented):** PostgreSQL (`hostssl` only, `verify-full`), Redis
  (TLS + ACL), S3 (https), Vault, Loki gateway, archive, mail relay — certificates from
  the Vault PKI, rendered on tmpfs by the secrets agent and renewed before expiry.
* **Edge:** TLS 1.2/1.3, HSTS; certificate from the Vault PKI role `edge` (720 h,
  renewed 10 days before expiry, edge reloaded). Auto-renewal tested with a 10-minute
  TTL: serials rotated at 12:54:35, 12:56:35, 12:58:35 and the edge reloaded each time;
  `CertificateExpiresSoon` fired and was e-mailed (`063-cert-renewal.txt`).
* **Public CA certificate: NOT EXECUTED** — needs a real domain and an ACME client
  (e.g. Let's Encrypt via the edge). The renewal/alert chain above is the same.

## 21. Scheduled backup and disaster recovery (R8, Sprint 06.3)

**Schedule:** `backup-scheduler` (started by a plain `compose up`; interval
`CA_BACKUP_INTERVAL_SECONDS`, default 24 h, minimum 5 min; pilot: 15 min). Every run
logs in to Vault again (backup AppRole) and writes one set:

* PostgreSQL `pg_dump -Fc` (read-only role, credential from Vault);
* object storage hot copy (documents, evidence, reports) with an INDEX of SHA-256;
* Vault raft snapshot (all secrets, policies, PKI, identities);
* non-secret configuration (Compose, Vault config/policies/specs, observability,
  PostgreSQL configuration);
* each file encrypted, `MANIFEST` + HMAC; then uploaded to the **separate** WORM archive
  (other Compose project, other storage, object lock COMPLIANCE 35 days); the upload
  checks the lock mode and size of every object.

Monitoring: `BackupFailed`, `BackupMissing` (26 h). A failed run logs the failing step
and deletes the partial set.

**DR kit (custodians, offline):** 3 of the 5 unseal key shares, the backup passphrase and
the read-only archive credential (`vaultctl.py escrow`). These are the only secrets a
recovery needs: everything else is in the Vault snapshot. Without the kit, a lost Vault
cannot be recovered (the snapshot is encrypted with a passphrase stored in Vault).

**Procedure on new infrastructure** (empty hosts/volumes; the archive is intact):

1. `restore.sh --extract <set> <dir>` with the DR kit: verifies the HMAC and every hash,
   decrypts (nothing else needs to exist).
2. New Vault: `vaultctl.py dr-vault vault.snap --container <vault container>` (throw-away
   init, forced restore, **restart** of the Vault process), then `unseal` with 3 original
   shares; `generate-root` with 3 shares (break-glass). Without the restart Vault keeps
   the temporary 1-share seal configuration in memory and refuses the original shares
   (`invalid key size 33`) — found in the drill below.
3. Secrets agent, PostgreSQL (new cluster), Redis, object storage, `storage-init`.
4. `vaultctl.py dr-db --phase reconnect`; `db-roles` job; `dr-db --phase static` (new
   passwords for every static role).
5. Database: `restore.sh` with a break-glass database credential,
   `CA_RESTORE_ROLE=cyberaudit_owner`, `CA_RESTORE_INTO_EMPTY=1` (the new cluster's empty
   database); revoke the credential.
6. Objects: `s3_tool.py restore-bucket` into the new, empty bucket (hashes verified).
7. `compose up`: `migrate` (no-op upgrade, grants, catalogue, baseline), api, worker,
   beat, web, edge, backup scheduler, monitoring.
8. Verify: `db-integrity-check`, table fingerprints, document and signed-report hashes,
   MFA login, a worker job; revoke the break-glass root token.

**DR drill on new infrastructure — executed 2026-12-12 (`063-dr.txt`).** New Compose
project `cyberaudit-dr` with empty volumes (Vault, PostgreSQL cluster, Redis, object
storage, Loki); only the WORM archive and the custodian DR kit were reused.

| Step (UTC) | Duration | Result |
|---|---|---|
| 17:12:03 writers (api, worker, beat) stopped; fingerprint F0 (68 tables, count + content MD5) | — | reference |
| 17:15:01 **scheduled** backup `cyberaudit-20261212T171501Z` (scheduler, not manual) | 3 s | written + archived |
| 17:15:40 post-backup activity (admin login + MFA) — must be lost | — | 2 audit events, 2 sessions |
| 17:15:51.8 **disaster**: primary stopped, treated as lost | — | — |
| fetch: latest set from the archive, HMAC + hashes verified, decrypted (DR kit only) | 3.0 s | PASS |
| vault: new Vault, forced snapshot restore, unseal 2/4/5, break-glass root 1/3/5 | 31.3 s | PASS after a restart (**defect found, fixed** in `vaultctl.py dr-vault --container`) |
| base: secrets agent, PostgreSQL (new cluster), Redis, object storage, bucket | 17.2 s | PASS |
| db: DB engine reconnected + root rotated, db-roles, 5 static roles rotated, restore with a break-glass DB credential (revoked after) | 6.3 s | PASS |
| objects: 10 objects into the new bucket | 1.2 s | PASS |
| app: migrate (no-op, grants, baseline), api, worker, beat, web, edge, scheduler, monitoring | 57.2 s | PASS |
| 17:18:33.5 `/api/v1/health/ready` through the edge | — | 200 |

Verification:

* **Fingerprint:** 67 of 68 tables identical to F0 (row count and content hash, incl.
  `audit_events` 340, `users` 37, reports, documents); `db_integrity_baselines` +1 row
  written by the `migrate` job at start-up, same digest `86dfcc46…` as before.
  The 2 post-backup audit events are absent (expected loss).
* `db-integrity-check`: OK (triggers, functions, grants, role attributes match).
* `backup-verify --expected-revision 0010`: ok — authorization documents 3/3, report PDF
  2/2, report HTML 2/2 read back with matching SHA-256; technical evidence 0; **signed
  reports: none exist** (no QTSP, R24).
* Over HTTPS with the demo accounts: admin login + TOTP (authenticator replaced at 16:59,
  before the backup) → authenticated; lead auditor login + TOTP → authenticated; report
  v1 PDF downloaded, SHA-256 `de809abc…` = stored = recorded by the demo before the
  disaster; `verify` → snapshot hash ok, reproducible, PDF/A PASSED, `signature_ok: null`;
  another organisation → 404.
* Worker and scheduler resumed: a new evidence upload was scanned by ClamAV through the
  restored queue in 0.30 s (`clean`); beat tasks succeeded every minute.
* Break-glass root token revoked; DR environment torn down; primary restarted and unsealed.

**Measured:** **RPO 51 s** (last backup 17:15:01 → disaster 17:15:51.8; exactly the
post-backup activity was lost). The design RPO is the backup interval (pilot 15 min,
default 24 h). **RTO 2 min 42 s** to a healthy service, **4 min 0 s** to a verified one
(scripted steps by an operator who already holds the DR kit; custodian call-out time is
not included).

**Unplanned host restart (same day, 16:52).** Every container stopped uncleanly; nothing
restarts by itself (no restart policy; Vault must be unsealed by custodians anyway).
After a manual start: Vault sealed until 3 shares were entered; `CriticalLogEvent` alerts
for PostgreSQL and Redis (crash recovery); the WORM archive storage did not come up on the
first start and `ProbeFailed` (archive-storage) fired within a minute; a second start
was healthy and every archived set was listed and verified intact. Restart policies and an
unseal runbook for host reboots are a manual step for production.


## 22. EU trusted lists — online sync (Sprint 06.3)

* The worker fetches the LOTL and the configured national lists (`CA_TRUST_TERRITORIES`)
  twice a day (beat 05:13 and 17:13 UTC), **only** through the egress proxy given in
  `CA_TRUST_PROXY_URL` (process-wide proxy variables are ignored, `trust_env` off);
  `CA_TRUST_CA_BUNDLE` only for an intercepting proxy (`infra/pilot/egress-ca/`).
  Authenticity never depends on TLS: the LOTL must verify against the certificates
  pinned from the Official Journal, each national list against the certificates the
  verified LOTL announces.
* Kept: every accepted version (bytes gzip, SHA-256, sequence, issue / next update,
  signer, source URL, parent LOTL) and every refusal with its reason — append-only
  (`trusted_list_snapshots`); identical re-downloads are not stored twice.
* Refused automatically: bad or missing signature, unexpected signer, wrong
  territory/type, expired list, sequence lower than the last accepted one (rollback) or
  same sequence with other content. The last accepted version stays in use until its
  `next_update`; nothing unverified is ever used.
* Alerts: `TrustedListRefused` (critical), `TrustedListSyncMissing` (no completed run in
  26 h).
* Pilot (12 Dec 2026, real lists): LOTL 399 and RO 86 downloaded online and identical to
  the versions verified offline in 06.2 (UNCHANGED, same SHA-256); BG 65, HU 100, AT 76
  ACCEPTED; real RO list with one byte changed → REJECTED `signature_invalid:
  InvalidDigest`; egress cut → REJECTED `network: ConnectError`, alert fired and
  e-mailed. In this sandbox the only way out is an intercepting HTTPS proxy, relayed to
  the egress network (`.env`, not versioned).


## 23. Sprint 06.4 procedures — production-readiness gates

### 23.1 Vault: three raft nodes, custodians, rekey, host restart (R30)

* **Topology (pilot):** `vault` (172.31.250.10), `vault-2` (.11) and `vault-3` (.12),
  integrated storage (raft), each with its own data and audit volume, TLS from the pilot
  CA (`vaultctl.py tls-node`). The three nodes run on **one physical host**. This
  survives the loss of a node, not the loss of the host. Production needs three hosts
  in separate failure domains (§23.8).
* **Clients:** `vault-env` and the secrets agent are given all three addresses
  (`VAULT_ADDR`, comma-separated). They try them in order and follow a standby's redirect to the
  active node. A service that starts while one node is down still gets its secrets.
* **Key shares:** 5 shares, threshold 3, each **encrypted with its custodian's OpenPGP
  key** (`vaultctl.py rekey`, Sprint 06.4). Share files `secrets/custodians/unseal_key_N.pgp`
  are ciphertext only: one custodian cannot read another's. In the pilot, the custodians'
  private keys (`secrets/custodians/pgp/custodian-N`) are on the same host, **only to
  simulate the custodians**. In production each private key stays with its custodian,
  on a device of their own (smartcard or token), and the host holds no share in the
  clear. A rekey retires the old shares (`secrets/custodians/retired/<time>`), and the
  old shares are refused afterwards (tested).
* **Initial root token:** revoked (`vaultctl.py finalize`; checked against all three
  nodes). Routine administration uses named administrators with TOTP MFA. Root exists
  only as a **break-glass** token generated by 3 custodians (`generate-root`), which
  raises the `VaultRootTokenGenerated` alert. Revoke it right after use with
  `vaultctl.py revoke-breakglass`.
* **Host restart:** `infra/pilot/start-after-reboot.sh SHARE SHARE SHARE` (3 custodian
  `.pgp` shares). It starts the three nodes sealed, unseals each one, then starts the
  archive project (it renders its configuration from Vault), then the rest of the pilot
  with `--wait`. Nothing that needs a secret starts while Vault is sealed (fail-closed).
* **Lost node:** `vaultctl.py remove-peer <node>` (break-glass), recreate the node with
  empty volumes, then `unseal --node <node>`. It joins through `retry_join` and becomes a
  voter after autopilot stabilisation. Measured: 19 s to join; failure tolerance back to
  1 once it is a voter.
* **New service identity:** `vaultctl.py service-add <name>` (AppRole + policy from
  `vault/policies/svc-<name>.hcl`).
* **Alerts:** `VaultSealed`, `VaultNodeDown`, `VaultNoFailureTolerance`,
  `VaultNoActiveNode` (Prometheus), plus `SecretsUnavailable` for services that refused
  to start.

Tests on the pilot (evidence `docs/evidence/sprint-06-4/r30-*.log`):

| Test | Result |
|---|---|
| Active node stopped (graceful) | new leader in 14.4 s; api/worker restarted during the outage **healthy** (failover); edge 200 — PASS (the first attempt, before client failover, failed and led to the fix) |
| Active node killed (SIGKILL) | new active node in 3.8 s — PASS |
| Second node lost (quorum lost) | no leader; a worker restarted without quorum **refused to start** (CRITICAL `secrets unavailable`); running api kept serving; after the unseal everything recovered — PASS (fail-closed) |
| Node disk lost (volumes deleted) | peer removed, node rebuilt and joined in 19 s; tolerance 1 again — PASS |
| Rekey to OpenPGP shares | old shares refused; custodian 2 cannot decrypt share 1; 3 new shares unseal — PASS |
| Initial root token | revoked; refused by all three nodes — PASS |
| Break-glass token | generated by 3 custodians, alert raised, revoked after use — PASS |
| **Loss of the main host** | **NOT EXECUTED**: no second host is available. All three nodes are on the same host |

### 23.2 WORM archive: administration roles and retention (R31)

Separate Compose project `cyberaudit-archive` (SeaweedFS with object lock, COMPLIANCE
mode): bucket `cyberaudit-archive-logs` (400 days) and `cyberaudit-archive-backups`
(35 days).

| Identity | Can | Cannot |
|---|---|---|
| application administrators (platform admin, client admin) | nothing: they have no archive credential | — |
| `archive-agent` (Vector), backup writer | write new objects | delete, shorten a retention, change the lock rule |
| reader (DR kit, auditors) | list, read | write, delete |
| `archive-watch` (monitor) | write a canary, read locks | Admin, delete |
| **retention administrator** (`archive-init` job only; humans only through the Vault break-glass quorum; reading the credential raises `ArchiveRetentionAdminCredentialRead`) | create buckets, set the default lock rule, extend retentions | delete or shorten a locked version, governance bypass, downgrade to GOVERNANCE, suspend versioning, delete a non-empty bucket, administer any other bucket |
| storage administrator (host root of the archive host, SeaweedFS master) | **everything**: delete volumes or disks | — (not a protection the software can give) |

* **Residual power of the retention administrator:** they can **lower the default
  rule**. Existing locks are not affected (tested), but objects written afterwards
  would be locked for less time. `archive-watch` (every hour, `ARCHIVE_WATCH_INTERVAL`) writes a canary under
  the default rule and checks its effective lock. If it is lower than the policy:
  CRITICAL `archive.retention_check drift` → `ArchiveRetentionDrift`. A silent monitor
  → `ArchiveWatchSilent`.
* **Repair:** run the `archive-init` job. It restores the rule
  (`archive.default_rule_restored`). Then `archive-init --repair-since <time of the
  change>` extends the retention of objects written during the misconfiguration
  (`ArchiveLockRepair`). Extending is allowed in COMPLIANCE mode; shortening is not.
* **Expiry:** after the retain-until date, an identity with delete rights can delete
  the version; before it, nobody can (tested).
* **The WORM archive is not protected against every administrator:** whoever controls
  the archive host (root, disks, hypervisor) can destroy it. Production: the archive in
  another account or at another provider, with an independent administrator, plus
  replication. In the pilot, the archive shares the host with the application.

Tests `infra/archive/worm_test.py` (run `20261213T173641Z`): **30/30 PASS**
(`docs/evidence/sprint-06-4/r31-worm-test.json`).

### 23.3 MFA for every account and its recovery (R34)

* MFA (TOTP) is **mandatory for every interactive account**: platform administrators,
  provider staff and client users (`requires_mfa` always returns true; no setting,
  role or exemption skips it). A user without an authenticator can only enrol one
  (`mfa_enrollment_required`). Every other endpoint answers 403 until enrolment.
* Enrolment returns 10 single-use recovery codes, stored as hashes. A used code is
  refused the second time.
* **Lost device:** sign in with a recovery code, then enrol a new authenticator. The
  replacement requires a session that passed MFA. All other sessions are revoked, and
  the user receives an e-mail.
* **Every factor lost:** a platform administrator (with MFA) resets the user's MFA,
  with a reason. It is audited (`MfaResetByAdministrator` alert), the user is notified,
  and all their sessions are revoked. The reset has its own budget
  (`CA_RATE_LIMIT_MFA_RESET_PER_HOUR`, 10). Identity verification before a reset is an
  organisational procedure (call-back to a known number, or in person) and is recorded
  in the reason.
* Sessions can be revoked: by the user (log out everywhere), on a lockout, on an MFA
  reset, and on a password change.

### 23.4 Rate limits and lockout (R35)

| Flow | Per identity | Per IP | Justification |
|---|---|---|---|
| login | 10/min per e-mail (known sources: their own budget, Sprint 06.5); 5 wrong passwords → **source** blocked (§24.5) | 60/min | 40 colleagues behind one NAT sign in within a minute (tested); spraying from one IP is capped |
| MFA code | 5/min per user; 10 wrong per hour → lockout | 30/min | 10⁶ codes: 10/h makes guessing ≈ 1 in 10⁵ per hour |
| recovery code | 5/h per user (`CA_RATE_LIMIT_RECOVERY_PER_HOUR`) | — | codes are single-use; a legitimate user needs one |
| MFA reset (admin) | 10/h per administrator | — | resets are rare and alerted |
| password reset request | per e-mail and per IP; same answer for every address | yes | no enumeration |
| password reset token | per token, whatever the IP | yes | distributed guessing of one token is capped |
| invitations, admin actions | `CA_RATE_LIMIT_ADMIN_PER_MINUTE` 60, sensitive actions 20/min | — | administrative pace |
| e-mail webhook | 120/min | — | provider callbacks |

* **Progressive lockout:** 15 min, then 30, then 60 … within 24 h, capped at
  `CA_LOCKOUT_MAX_MINUTES` (1440). Since Sprint 06.5 (R42) wrong **passwords** block the
  source (account + address), not the account; the account lock (sessions revoked) is
  kept for wrong MFA codes. The owner is told by e-mail. The login answers **exactly like a wrong password**: same status, same
  body, and the same password-hash cost for an unknown address. So nobody learns whether
  the account exists or is locked.
* **Distributed attacks:** the per-account limits hold whatever the number of IPs
  (tested with 20 IPs: after 10 attempts on one address, 429 from every IP).
* Redis-backed and **fail-closed**: 503 if Redis is down.
* Alerts (Loki, audit tenant): `AccountLockoutBurst`, `LoginFailureSpike`,
  `MfaFailureSpike`, `RateLimitSpike`, `PasswordResetSpike`.

### 23.5 E-mail: provider, DNS, bounces (R32)

* Transport: SMTP submission with STARTTLS/TLS and authentication (credentials from
  Vault), a per-process rate limit (`CA_SMTP_RATE_LIMIT`), and Celery retries with
  backoff. Idempotency: every message gets its `Message-ID` once, when it is queued;
  a retry re-sends the same message with the same id. Templates are RO/EN. Logs carry the template, the recipient hash and the
  outcome, never the content.
* `CA_SMTP_RETURN_PATH`: envelope sender for bounces (a mailbox or domain of the
  provider).
* **DNS records:**
  `python -m app.cli mail-dns-records --domain D --selector S --dkim-key KEY.pem
  [--spf-include provider.example] [--spf-ip IP] --dmarc-rua mailto:… --dmarc-policy
  quarantine [--return-path-domain bounce.D]`. It prints SPF, DKIM (public key derived
  from the private key; RSA ≥ 2048 or Ed25519; split into 255-character strings) and
  DMARC as zone lines. `mail-dns-check` with the same arguments queries DNS and compares
  (two SPF records are an error).
* **Bounces and complaints:** `POST /api/v1/email/events`, signed with HMAC-SHA256 over
  `<timestamp>.<body>` (`X-CA-Timestamp`, `X-CA-Signature`, 5-minute window,
  `CA_EMAIL_WEBHOOK_SECRET`). The endpoint answers 404 while no secret is configured.
  The body is normalised JSON, an RFC 3464 DSN or an RFC 5965 ARF report. A permanent
  failure (5.x.x) or a complaint suppresses the address (only the SHA-256 is stored);
  delivery skips it. A transient failure is only logged. A rejected signature is
  audited (`email.webhook_rejected`). A platform administrator can look up or lift a
  suppression (`/admin/email-suppressions/lookup|lift`, with a reason, audited).
* **Real provider, domain, SPF/DKIM/DMARC validation: INCOMPLETE** — no provider account
  and no domain were provided. The pilot uses a local relay (Mailpit).

### 23.6 Public TLS through ACME (R36)

* Overlay `infra/pilot/compose.public.yml` (with `compose.yml`). The `acme` service
  (certbot 5.1, read-only, non-root, no capabilities) and the edge publish 80 and 443.
  Required: `CA_PUBLIC_DOMAIN`, `CA_ACME_EMAIL`, `CA_ACME_DIRECTORY` (for example the
  production directory of a public CA). Optional: `CA_ACME_PROFILE`,
  `CA_ACME_INTERVAL` (12 h).
* HTTP-01 through the edge: port 80 serves only `/.well-known/acme-challenge/`, and
  everything else gets a 301 to https. The edge starts with a temporary self-signed
  certificate. Issuance and renewal (certbot `renew`: 30 days before expiry, or when the
  CA's ARI asks) replace it atomically and reload nginx.
* Alerts: `AcmeRenewalFailed` (an ERROR line from acme), `CertificateExpiresSoon` /
  `CertificateExpired` (blackbox module `https_public`: system trust store only).
* Tested against **Pebble** (an ACME test CA): issuance in 8 s; served chain verified with
  Pebble's root, refused with another CA; natural renewal with a short-lived profile
  (new serial, edge reloaded); CA unreachable → ERROR and alert; certificate kept across
  a restart (`docs/evidence/sprint-06-4/r36-acme-pebble.log`). **A public domain and CA:
  INCOMPLETE** (none provided). The internal pilot CA expires 2027-03-12.

### 23.7 Log integrity — sources and the Local Agent (R10)

| Source | Path | Identity / order | Loss protection |
|---|---|---|---|
| api, worker, beat, CLI | stdout JSON → Vector → Loki (tenants `audit`/`tech`) + WORM archive (400 days) | `ts`, correlation id; audit events append-only in the DB, hash-chained when exported | Vector disk buffer (2 GiB, blocks when full), acknowledgements, retries; `LogDeliveryErrors`, `LogBufferGrowing` |
| PostgreSQL | stderr → Vector | DDL and connections | same |
| object storage, archive, Vault (audit device), edge, scanner, audit engine | container logs → Vector | — | same |
| **Local Agent** | opt-in; outbound mTLS `POST /agent/logs` → API → same pipeline | per-agent sequence + `event_id` (SHA-256); the platform deduplicates, reports gaps and drops | persistent SQLite spool, re-sent after a lost connection; `AgentLogGap`, `AgentLogDropped` alerts |

* Tamper evidence: the archive is WORM (COMPLIANCE); `audit-export` / `audit-verify`
  give a verifiable hash-chained export of the audit trail; `infra/pilot/logexport.py` exports a
  Loki or archive range, de-duplicated by `event_id`, with a hash manifest (`verify`).
* Local Agent policy (`docs/AGENT.md`): **off by default**. It needs both the host
  operator (`CA_AGENT_LOG_FORWARDING=on`) and a client administrator (Technical →
  Agents, reason required, audited). The agent opens no inbound ports. It forwards only
  its own operational log lines, masked, never task results or client data. The
  organisation can switch it off at any time, and the agent then empties its spool.

### 23.8 DR drill with a representative volume (R8) — executed 2026-12-13

Same procedure as §21. The DR steps are scripted in `infra/pilot/drill/dr_drill.sh`
(`fetch vault vault-ha base db objects app`), now with the **three-node Vault** and the
custodians' OpenPGP shares (unseal 2/4/5, break-glass 1/3/5). Recovery ran on **new
infrastructure on the same physical host**: a new Compose project `cyberaudit-dr`,
empty volumes, and only the WORM archive and the custodian DR kit reused.

**Volume** (synthetic, `infra/pilot/drill/synthetic_volume.py`; refuses to run without
`SET cyberaudit.synthetic_ok = 'pilot'`; every row is marked synthetic): +500 000 audit
events, +100 000 vulnerabilities, +100 000 vulnerability history rows, +20 000 assets,
+200 000 installed software rows, +50 000 notifications. That gives 975 633 rows in 70
tables, a **655 MB** database (644 MB after restore), plus 2 000 random objects
(199.8 MB) in the document bucket. The generation took 36 s, and the upload 26 s.

| Time (UTC) / step | Duration | Result |
|---|---|---|
| 18:43:07 writers (api, worker, beat) stopped; fingerprint F0 (70 tables: count + MD5 of rows) | 13 s | reference |
| 18:45:00 **scheduled** backup `cyberaudit-20261213T184500Z` (database, objects, Vault snapshot, configuration → WORM) | 35 s | written; set 215 MB |
| 18:45:46 writers restarted; 18:45:54 post-backup activity (admin login + MFA): must be lost | — | — |
| 18:45:59.7 **disaster**: primary project stopped and treated as lost (down at 18:46:22.9 = T0) | — | — |
| fetch: latest set from the archive, HMAC and hashes verified, decrypted with the DR kit | 4.4 s | PASS |
| vault: new node, forced snapshot restore, restart, unseal (3 custodians), break-glass root (3 custodians) | 16.5 s | PASS |
| vault-ha: two more empty nodes, each unsealed, joined → 3 voters | 21.3 s | PASS |
| base: secrets agent, PostgreSQL (new cluster), Redis, object storage, bucket | 16.3 s | PASS |
| db: DB engine reconnected + root rotated, db-roles, 5 static roles rotated, restore of 655 MB with a break-glass DB credential (revoked afterwards) | 21.8 s | PASS |
| objects: 2 012 objects (200 MB) into the new bucket, hashes verified | 25.7 s | PASS |
| app: migrate (no-op at 0011, grants, baseline), api, worker, beat, web, edge, scheduler, monitoring | 53.7 s | PASS |
| 18:49:02.9 `/api/v1/health/ready` through the edge | — | 200 |

Verification:

* **Fingerprint:** 69 of 70 tables identical to F0 (count and content hash; e.g.
  `audit_events` 500 354, `vulnerabilities` 101 826, `asset_software` 200 002).
  `db_integrity_baselines` has one more row: the baseline recorded by the `migrate` job
  at start-up, same digest `516e0437…`. The post-backup login events are absent, as
  expected.
* `db-integrity-check`: OK (matches the baseline). `backup-verify --expected-revision
  0011`: ok. Authorization documents 3/3, report PDF 2/2 and HTML 2/2 were read back with
  matching SHA-256. Technical evidence: 0. **Signed reports: none exist** (R24).
* Objects: 2 012 in the bucket; the 2 000 synthetic objects total 199 781 000 bytes,
  identical to what was uploaded.
* Over HTTPS: admin and lead auditor sign in with TOTP. The report v1 PDF SHA-256
  `de809abc…` equals the stored value and the value recorded before the disaster.
  `verify`: snapshot ok, reproducible, PDF/A PASSED. Another organisation → 403. A new
  evidence upload was scanned by the restored worker (ClamAV) at once.

| Measure | Value |
|---|---|
| **RPO (measured)** | **59.7 s**: from the backup's consistency point (dump start 18:45:00) to the disaster. Lost: only the post-backup activity (admin sign-in). Design RPO = backup interval (15 min during the drill; the pilot now backs up daily at 02:00 UTC → up to 24 h) |
| **Time to healthy** | **2 min 40 s** from T0 (3 min 03 s from the start of the disaster) |
| **Time to verified** | **3 min 12 s** from T0 (3 min 36 s from the start of the disaster). The scripted run reached the HTTPS checks at 2 min 54 s; `db-integrity-check` and `backup-verify` failed to start (the drill wrapper used the pre-Vault path `/pilot/env-from-secrets.sh`) and were re-run correctly 18 s later, before anything else changed |
| Backup duration at this volume | 35 s (scheduled, writers stopped) |
| Custodian call-out | not included (scripted; three custodians had to be present) |

Compared with 06.3 (a 21 MB database): restore 6.3 s → 21.8 s, objects 1.2 s → 25.7 s;
time to healthy 2 min 42 s → 2 min 40 s (Vault and application start dominate).

**Defect found and fixed:** `vaultctl.py generate-root` overwrote an outstanding
break-glass token file. The token generated on the primary before the drill (for the
synthetic volume) was then still valid but no longer known. Fix: `generate-root` now
refuses while a token is outstanding, and `revoke-breakglass --all-root` revokes every
other root-policy token by accessor. It was used on the restored Vault and then on the
primary: one lost root token (created 18:25:50) was revoked on each.

**Not executed:** recovery on **another physical host or site**. No second host was
available, and the cloud credentials in this environment were invalid. R8 stays
**open**.

### 23.9 After the drill

* Primary restarted with `start-after-reboot.sh` (three custodian shares); edge 200.
* `CA_BACKUP_INTERVAL_SECONDS=86400` in the pilot `.env` (not versioned). With 35 days
  of COMPLIANCE retention, sets every 15 minutes at this volume (≈ 215 MB each) would
  fill the archive disk.
* The synthetic volume stays in the pilot database (R41). Backup sets containing it
  expire from the archive after 35 days; nobody can delete them earlier.


## 24. Sprint 06.5 procedures — deployment verification and resilience

### 24.1 Release images and deployment from CI artifacts (R40)

* Base images are pinned by digest in every Dockerfile.
* CI job **`release-images`** (`.github/workflows/ci.yml`), on every commit:
  * checks out the exact commit;
  * builds `api`, `validator`, `pilot-api`, `pilot-web`, `pilot-backup` with
    `--no-cache --pull` and the OCI labels `org.opencontainers.image.revision` and
    `.source`;
  * writes `BUILD-RECORD.txt` (commit, run, image IDs, base digests);
  * for each pilot image: an SPDX SBOM (syft) and a vulnerability and secret scan
    (trivy, JSON and a HIGH/CRITICAL table). The gate fails on any secret or any
    fixable CRITICAL;
  * uploads the artifact `release-images-<sha12>` (14 days): the combined
    `pilot-images-<sha12>.tar.gz`, SBOMs, scans, `SCAN-SUMMARY.txt`, `SHA256SUMS` (the
    shipped files) and `SCANNED-ARCHIVES.sha256`.
* **Deploy** (pilot):
  1. **Verified backup first:** run `docker compose run --rm backup`, then
     `backup-verify`, and check the archive copy (its `retain_until` is printed).
  2. Download the artifact (`gh api repos/<repo>/actions/runs/<id>/artifacts`), run
     `sha256sum -c SHA256SUMS`, then `docker load -i pilot-images-<sha12>.tar.gz`.
  3. Compare `docker image inspect --format '{{.Id}}'` and the revision label with
     `BUILD-RECORD.txt`. Stop on any difference.
  4. Set `CA_IMAGE_TAG=<sha12>` in `infra/pilot/.env` (not versioned). Configuration
     stays outside the image: Vault specs, Compose, `.env`.
  5. Run `docker compose -p cyberaudit-pilot up -d --no-build --pull never --wait`.
     `db-roles` and `migrate` run first.
  6. Verify:
     * the edge answers `/api/v1/health/ready` with 200;
     * `alembic_version` is the expected head;
     * `db-check-privileges` passes for api and worker;
     * a login with MFA succeeds;
     * `celery inspect ping` answers;
     * `db-integrity-check` passes;
     * `backup-verify` reports 0 mismatches on report PDF/HTML.
* **Rollback:** set the previous `CA_IMAGE_TAG` and run `up -d` again. Images are not
  deleted; the database schema only moves forward, so a rollback across a migration
  needs a restore (§14).
* Executed 2026-12-17: artifact of `bf9e44b` (run 50117629635). All three image IDs
  were equal to the record. Evidence: `docs/evidence/sprint-06-5/r40-deploy-verify.txt`.
  The first `up` stopped at `db-roles` (see §24.3). The API was unavailable for about
  90 s while the backup role was corrected; then every check passed. Redeployed the same
  day from `264cdcb` (run 50120656633, without the system pip): verified backup first,
  `up --wait` 55 s, every check passed (`r40-deploy-verify-264cdcb.txt`).

### 24.2 Continuous WAL archiving and point-in-time recovery (R8)

* **PostgreSQL settings:**
  * `wal_level=replica`, `archive_mode=on`, `archive_timeout=60`, `wal_recycle=off`;
  * `archive_command` runs `/etc/cyberaudit/archive_wal.sh %p %f`. It copies the
    segment atomically into the volume `pgwal` (`/wal-archive/pending`). A name that
    already exists with different content is refused.
* **`wal-shipper`** (own AppRole `svc-walship`), every 20 s:
  * gzip, then AES-256 (the backup passphrase), then upload to
    `cyberaudit-archive-backups/wal/<segment>.enc`;
  * object metadata: SHA-256 of the plain and the encrypted file, plus an HMAC;
  * the COMPLIANCE lock is checked; the segment then moves to `shipped/` (7 days).
* **Each backup set** also contains a physical base backup (`pg_basebackup`, verified
  with `pg_verifybackup`).
* **RPO:** the open segment (≤ 60 s) plus the shipping delay (≤ 20 s and the upload).
  Measured worst case: **64.5 s** (`docs/evidence/sprint-06-5/r8-pitr-run2-worstcase.log`).
* **Alerts:**
  * `WalArchiveFailing` (archive_command), `WalShippingStalled` (no status for 5 min),
    `WalShippingLag` (oldest pending segment) — Loki, tech tenant;
  * `WalShippingFailed` — Prometheus.
* **Recovery** (`infra/pilot/drill/pitr_drill.sh`, with the DR kit only):
  1. `fetch SET [AS_OF]` takes the set and the WAL from its base backup onwards. Every
     WAL file is verified (HMAC, ciphertext hash, decryption, plain hash); a file that
     fails is not written and the command exits 3.
  2. `verify-wal` runs `pg_waldump` over the chain. It refuses a chain that ends before
     the last archived file. **Without a recovery target, PostgreSQL stops silently at
     a missing or corrupt segment**, so this check is mandatory (`restore` runs it
     unless `PITR_SKIP_VERIFY=1`).
  3. `restore NAME [TARGET_TIME]` creates a new volume and an isolated container
     (`--network none`) and replays. With a target the server stops with FATAL if the
     WAL does not reach it.
  4. Compare `sql NAME …` with the expected state, promote or dump as needed, then
     `drop NAME`.
* **Drills (2026-12-17):**
  * run 1: every marker recovered; targeted PITR exact; missing 5A and corrupt 5B
    detected;
  * run 2: worst case (RPO 64.5 s, replay 23 s);
  * forged WAL objects: 4/4 rejected;
  * documents bucket restored into an isolated store: 2015/2015 identical;
  * post-deploy run 3 (`r8-pitr-run3-post-deploy.log`): the demo audit created after
    the base backup was recovered from the WAL, with a replay of 24 s.

### 24.3 Base backup login (R27/R8)

`db-roles-bootstrap` refuses a backup role with any attribute beyond LOGIN (R27). The
REPLICATION that `pg_basebackup` needs therefore belongs to a separate login,
**`cyberaudit_basebackup`**:

* REPLICATION only, no CONNECT on any database;
* `pg_hba.conf`: replication protocol only, from the data network;
* Vault static role `basebackup`, readable by `svc-backup` only;
* the job gets it as `CA_BACKUP_REPLICATION_URL`.

`cyberaudit_backup` stays NOREPLICATION and keeps `pg_read_all_data`. Verified on the
pilot:

* the dump role is refused for replication by `pg_hba`;
* the replication login cannot connect to the database;
* the base backup works.

Existing clusters: `vaultctl.py db --existing-cluster` creates the role, or create it
by local peer login (see the commit). Vault changes (policy, `allowed_roles`, static
role) need the break-glass quorum: administrators cannot change policies or the
database engine.

### 24.4 WORM archive: roles and limits (R38/R31)

| Role | Holder | Can | Cannot |
|---|---|---|---|
| application administrator | platform admin, client admin | nothing on the archive (no credential) | read, write, delete |
| storage administrator | root of the archive host, SeaweedFS master | everything at the disk level | — **this is the limit of WORM in software** |
| retention administrator | `archive-init` job; humans only via the break-glass quorum (read alerted) | create buckets, set and extend locks, lower the default rule (detected hourly, repaired) | shorten or delete locked versions, bypass, downgrade, suspend versioning |
| key custodian | 5 custodians, OpenPGP shares (3 of 5 for unseal / root) | unseal Vault; generate a break-glass token (audited, revoked after use) | read the archive without the backup passphrase in Vault; act alone |
| auditor | archive reader identity (DR kit), audit log tenant | list, read, verify (`s3_tool archive-verify`, `logexport.py`) | write, delete |

**Tests (2026-12-17):**

* `worm_test` 30/30 (`r38-worm-test.json`): premature deletion, shortened retention,
  governance bypass, downgrade, versioning, bucket deletion, other buckets, lowered
  default rule (detected and repaired), expiry;
* `archive-verify` 23 sets, 0 failed: MANIFEST HMAC, SHA-256 of each encrypted file,
  lock present;
* hash verification of restored objects: 2015/2015;
* forged objects: 4/4 rejected.

**Archive unavailable** (`r38-archive-outage-*.log`):

* the backup keeps the set locally, logs ERROR `archive copy pending`, and uploads the
  set after the next successful run;
* WAL waits in `pending/`, `wal shipping failed` is logged within about 25 s, and the
  shipper catches up in 36 s after recovery.

**Compromise of an administrator:**

* an application administrator has no archive credential;
* the retention administrator cannot destroy locked data;
* the storage administrator (host root) can. In the pilot this is the same host as
  the application.

**Limits:**

* there is no second archive copy, so recovery after the loss of the archive is
  **NOT IMPLEMENTED**;
* production needs the archive in another account or provider with an independent
  administrator, plus replication.

### 24.5 Lockout without denial of service (R42)

* **Wrong password:** counted per **source**, meaning the account plus the IPv4
  address or the IPv6 /64.
  * 5 failures block that source for 15 min, then 30, 60 … (24 h cap);
  * audit `auth.source_locked`; mail `login_source_blocked`, at most one a day;
  * the account itself is **not** locked.
* **Distributed guessing:** ≥ `CA_LOGIN_DISTRIBUTED_THRESHOLD` (20) failures within an
  hour switch the account to **attack mode** for `CA_LOGIN_ATTACK_MODE_MINUTES` (60).
  * Only **known sources** are accepted: a source where the user completed a sign-in
    with MFA, or a password reset, within `CA_LOGIN_KNOWN_SOURCE_DAYS` (90).
  * Audit `auth.distributed_attack_detected`; mail `login_attack_detected`; alert
    `DistributedLoginAttack` (critical).
* **The same 401 `invalid_credentials`** is returned for a wrong password, an unknown
  address, a blocked source, or an unknown source in attack mode. The timing is
  equalised.
* **Recovery:**
  * the user signs in from a usual device, or resets the password, which makes the
    reset source known;
  * the blocks expire on their own;
  * an administrator can see the events in the audit log;
  * nothing needs to be unlocked by hand.
* **Pilot test** (`docs/evidence/sprint-06-5/r42-pilot-attack.log`, synthetic accounts,
  one container per source address):
  * 5 wrong passwords from .60 → source blocked; the right password from .60 → 401;
  * the owner from .50 at the same moment → signed in with MFA;
  * unknown address, blocked source and wrong password gave identical answers;
  * 24 sources × 1 wrong password on another account → attack mode after the 20th;
    the right password from a new source → 401; the owner from the known source →
    signed in;
  * the alert fired 5 s after detection, and both mails were delivered.

### 24.6 Monitoring fix (R43)

* `cyberaudit_job_runs_total{job=…}` (backup, wal_ship, celery) is derived from logs
  by Vector. Three defects made every rule on it ineffective:
  * Prometheus renamed the tag to `exported_job` — now `honor_labels: true`;
  * the exporter dropped a counter 60 s after its last update — now
    `flush_period_secs: 90000`;
  * the exporter stamped samples with the time of the last update, so Prometheus
    marked them stale after 5 min — now `suppress_timestamp: true`.
* `BackupMissing` is now a Loki rule: `absent_over_time` of `backup set … written` over
  26 h. A collector restart no longer raises it falsely or hides a missing backup.
* Verified: the backup counter is still present minutes after a backup, and
  `WorkerNotProcessing` evaluates on a real series.

### 24.7 Second host (R39) and synthetic data (R41)

* Second-host DR: `docs/DR_SECOND_HOST.md`. Status **PREPARED, NOT EXECUTED**.
* Synthetic data inventory and deletion plan: `docs/SYNTHETIC_DATA_PLAN.md`. Status
  **deletion NOT EXECUTED**.

## 25. Sprint 06.6 procedures — archive resilience, signed releases, CA rotation

### 25.1 Secondary WORM archive (R38)

`infra/archive-replica` is a second S3 Object Lock (COMPLIANCE) store. It has its own
TLS CA, its own identities and its own administrator credential: none of them is in
the pilot Vault. The replicator **pulls** from the primary with the primary's
read-only identity, so it can never write to or delete from the primary.

On the secondary site, run as its administrator:

```
infra/archive-replica/init-replica.sh                       # CA, server cert, identities
infra/archive-replica/init-replica.sh --import-primary DR_KIT/archive_reader.env PRIMARY_CA.crt
docker compose -p cyberaudit-archive-replica -f infra/archive-replica/compose.yml --profile init run --rm replica-init
docker compose -p cyberaudit-archive-replica -f infra/archive-replica/compose.yml up -d
```

* **Every run** (`REPLICA_INTERVAL`, default 300 s): new primary versions are copied
  with their metadata and a COMPLIANCE lock, read back, and recorded in the
  hash-chained ledger `_replica-ledger/`.
* **Every day** (`REPLICA_DEEP_INTERVAL`): both sides are re-hashed against the
  ledger.

Output is one `archive.replication_run` event per run (Loki tenant `audit`).

**Alerts:**

| Alert | Meaning | Response |
|---|---|---|
| `ArchiveReplicationFailed` | a side is unreachable or a credential was refused | restore connectivity or credentials; the next run catches up |
| `ArchiveReplicationIntegrity` | missing, modified or corrupt copy, delete marker, or broken ledger | investigate before anything else |
| `ArchiveReplicationStale` | no successful run for 1 h | check the replicator |
| `ArchiveReplicationLag` | the oldest unreplicated version is more than 1 h old | check the replicator and the network |

**Problems found by a run:**

* A damaged copy is written again from the primary as a new version, with a ledger
  entry marked `repair`. The problem is still reported.
* A ledger object that was injected (writer credential misuse) is reported as
  `ledger_broken`. Once investigated, set
  `REPLICA_LEDGER_QUARANTINE=<key>[,<key>]`: the object stays (it is locked) and is
  reported as quarantined.

**Interrupted runs:**

* `docker compose stop` sends SIGTERM. The replicator finishes the current object
  and writes the ledger batch before it exits (grace period 120 s).
* A copy left unrecorded by a harder interruption (SIGKILL, power loss) is adopted on
  the next run, i.e. recorded as known and never used for restore, only if:
  - its metadata names a primary version the replicator knows;
  - its re-hash matches.

  Otherwise it stays `replica_unrecorded`.
* Probe and test objects (`_watch/`, `_wormtest/`) are ignored on both sides.

**Restore from the secondary:**

* A backup set:
  ```
  docker compose -p cyberaudit-archive-replica -f infra/archive-replica/compose.yml run --rm replicator python /replica/replicate.py restore SET OUT
  ```
  Each file is checked against the ledger and its metadata (exit 3 on any mismatch).
  The set's MANIFEST HMAC is checked afterwards by `restore.sh`.
* PITR from the secondary:
  ```
  PITR_SOURCE=secondary infra/pilot/drill/pitr_drill.sh ...
  ```
  This is the same drill as §24, reading the replica-reader credential.

**Credential rotation:**

* Secondary identities:
  ```
  init-replica.sh --rotate replica-admin|replica-writer|replica-reader
  ```
  then restart `replica-storage`.
* Primary reader (R48; Sprint 06.7 status **NOT EXECUTED**, needs the people below):
  * **Who:** the authorized infrastructure operator (`admin-infra` Vault login, MFA,
    admin network) or break-glass with 3 of 5 custodians; the custodians also
    replace the offline DR kit. Automation must not do this step on its own.
  * **Before:** a verified backup (`backup-verify --expected-revision 0011` → ok);
    note the current KV version of `cyberaudit/archive/reader` (rollback point).
  * **Consumers:**
    - `archive-agent`, which renders the primary's S3 identities;
    - `replicator` (`infra/archive-replica/secrets/primary-reader.env`);
    - `infra/pilot/logexport.py`;
    - the DR kit (`vaultctl.py escrow`, `archive_reader.env`).
  1. Write a new `secret_key` to `cyberaudit/archive/reader`. Keep the access key
     and generate the value inside Vault or with `secrets.token_urlsafe`. Never
     type it in a terminal that is logged.
  2. Wait for the archive agent to re-render, then restart `archive-storage`.
  3. Run `vaultctl.py escrow`. The custodians replace the offline DR kit and
     destroy the old copy.
  4. Run `init-replica.sh --import-primary` with the new DR kit file, then restart
     `replicator`.
  5. **Validate:**
     - `logexport.py` lists and reads a log object;
     - a replicator run ends with outcome `ok` and the hash checks pass;
     - the reader has no write path: a PUT with the new key is refused.
  6. **The old key must fail:** a list request signed with the old key returns
     `AccessDenied`. Test it from the copy kept until this step, then shred that
     copy.
  7. **Rollback:** if step 5 fails, restore the previous KV version (`kv rollback`)
     and repeat steps 2–4.
  8. Record the KV version numbers and the results in the operations log, never
     the values.

**Independence:** only real when the secondary runs in another account or provider,
with an administrator who has no access to the primary host. In the pilot it shares the
host (R38 partially mitigated).

### 25.2 Registry, signed releases, deployment gate (R45)

```
infra/registry/init-registry.sh                       # CA, server cert, publisher/deployer identities
docker compose -p cyberaudit-registry -f infra/registry/compose.yml up -d
```

1. **Promote** a CI release artifact. This runs on the release manager's machine,
   with a Vault token of policy `release-signer`:
   ```
   COSIGN=/path/cosign VAULT_ADDR=... VAULT_CACERT=... VAULT_TOKEN_FILE=... \
     infra/release/promote.sh ARTIFACT_DIR
   ```
   The result is `infra/release/releases/<tag>.json` (digests only). Commit it.
2. **Deploy** through the gate:
   ```
   COSIGN=... infra/release/verify_deploy.sh infra/release/releases/<tag>.json --write-env infra/pilot/.env
   ```
   then start the pilot services. `.env` is written only if every image passed:
   digest pin, trusted signature, SBOM and release-gate attestations, commit, not
   revoked, image ID.
3. **Rollback:** run the gate on the previous manifest
   (`releases/<previous>.json --write-env ...`) and recreate the services. The
   previous digests stay in the registry, because deletion is disabled.
4. **Revoke an image:** append its digest to `infra/release/revoked-digests.txt`
   with a comment, and commit. The gate then refuses it everywhere.
5. **Revoke the signing key:**
   1. Remove its public key from `infra/release/trusted-keys/`. Every release it
      signed is refused from then on.
   2. Create a new transit key `cyberaudit-release-v2` with break-glass.
   3. Export its public key to `trusted-keys/`.
   4. Re-promote the releases still needed.
6. **GHCR** (optional): set the repository variable `PUBLISH_GHCR=true`. The CI job
   then pushes the images by digest. It is not enabled: the packages would belong to
   the repository owner's account.

### 25.3 Vulnerabilities without a fix (R44)

At every release, compare the scan with `docs/VULNERABILITY_EXCEPTIONS.md`:

* a new HIGH or CRITICAL CVE gets a row, with status *needs investigation* until it
  is analysed;
* a CVE with a fix is rebuilt and moves to *fixed*.

Never edit or filter the Trivy output. The compensating controls must stay in place,
and CI checks the setuid one:

* `cap_drop: [ALL]`;
* `no-new-privileges`;
* no setuid/setgid file in pilot-api;
* non-root user, read-only root filesystem.

### 25.4 Internal CA rotation (R37) — expiry 2027-03-12, rotation target 2027-02-12

Sprint 06.7 checked the real certificate (`docs/evidence/sprint-06-7/r37-ca-facts.json`):

* **Official expiry:** `CN=CyberAudit Pilot CA`, serial `1CF3A73D02AF81DCFA475CD8B61CB0BF346E648A`,
  expires on **2027-03-12T00:36:21Z**. It is the same certificate in Vault, in
  `pilot_ca.crt` and in the served chains, with no intermediate.
* **Internal target:** 2027-02-12. This is the date by which the rotation must be
  finished. It is not the expiry.
* **Calendar:**
  - before **2027-01-28**: renew the vault-2 and vault-3 node certificates with
    `vaultctl.py tls-node`. They expire 2027-02-11, there is no automatic renewal,
    and `CertificateExpiresSoon` fires on 2027-01-28;
  - from 2027-01-15: distribute the bundle, old and new root together;
  - by 2027-02-12: all services and agents are on the new chain.
* **vault-1 node certificate:** valid until 2027-12-12, so it outlives the CA. Its
  chain stops validating on 2027-03-12, and its probe does not show the CA date.
  Reissue it from the new root during the rotation.
* **Agent CA:** the Agent CA (client certificates) is a separate root, valid until
  2036-12-09. Agents trust the pilot CA only for the gateway server certificate.
  The pilot has 0 enrolled agents.
* **Do not revoke** the old root before every client and agent is confirmed on the
  new chain.

The pilot CA expires on 2027-03-12. The procedure below was tested in isolation by
`infra/pilot/ca-rotation/ca_rotation_drill.py` (21/21). It has **not yet run on the
pilot**.

1. **Break-glass** (3 custodians), then generate the new root inside Vault:
   ```
   POST pki/root/generate/internal  issuer_name=pilot-ca-v2 key_name=pilot-ca-v2-key key_type=ec ttl=43800h
   ```
2. **Cross-sign:**
   1. `POST pki/intermediate/cross-sign key_ref=pilot-ca-v2-key` returns a CSR.
   2. Sign it with the old root:
      `POST pki/issuer/<v1>/sign-intermediate use_csr_values=true`.
   3. Import the result with `POST pki/issuers/import/cert`, as `pilot-ca-v2-cross`.
3. **Distribute the trust bundle** (old root + new root) to every consumer **before**
   any server certificate changes:
   * the services' rendered `ca.crt` files;
   * the edge;
   * `infra/pilot/secrets/pilot_ca.crt`;
   * the DR kit;
   * every enrolled Local Agent's `gateway-ca.pem`, either with a re-enrolment using
     `--server-ca BUNDLE`, or by replacing the file under its state directory.

   Track agents that do not confirm: they are *offline agents*.
4. **Switch the default issuer** (`POST pki/config/issuers default=pilot-ca-v2`), then
   renew the server certificates. Each server serves leaf + cross-certificate, so
   clients that still trust only the old root keep working until 2027-03-12.
5. **Revoke the replaced old leaf certificates** (`POST pki/revoke`) once each one has
   been re-issued, and check the CRL of issuer v1.
6. **Offline agents:** an agent that kept only the old root fails closed after
   2027-03-12 (`certificate has expired`) and must be re-enrolled with the bundle.
   Nothing is weakened to keep it running.
7. **Rollback** (any time before step 8): set the default issuer back to `pilot-ca-v1`
   and renew. Certificates already issued by v2 stay valid for bundle clients.
8. **Retire the old CA** only after every service and agent has confirmed the new
   bundle and every old leaf has been re-issued. Until then the old CA is neither
   revoked nor deleted.
9. **Audit:** every step is in the Vault audit log. Record the dates and the list of
   migrated agents in the change record.

The **agent CA** (`CA_AGENT_CA_CERTIFICATE`, application level, 10 years) is a
separate CA, and this rotation does not affect it.

### 25.5 Multi-host readiness (R39)

```
python3 infra/pilot/vaultctl.py cluster --user ADMIN > cluster.json
python3 infra/pilot/dr-site/multihost_check.py --cluster cluster.json --hosts hosts.json   # or --detect-local
```

Exit codes:

* 0: every host and every site can be lost while keeping a quorum.
* 1: not ready.
* 2: input error.

`dr-site/hosts.example.json` shows the inventory format. Host ids are machine
identities, never container names. The pilot result is **not ready**: one machine.

### 25.6 Mail delivery failures

* `MailDeliveryFailing` (warning): more than 3 failed attempts in 15 minutes.
* `MailDeliveryFailed` (critical): a message was abandoned after 6 attempts.
* `MailPartlyRefused`: the relay refused a recipient.

What to check: relay reachability, the TLS certificate of the relay, credentials (in
Vault) and the provider's status. Messages are never logged with address, subject or
body. The logs keep only the recipient domain, a hash, the template and the
Message-ID, so the user can be identified through the application only.

### 25.7 Vault changes made in Sprint 06.6

Made with break-glass (custodian shares 1, 3 and 5); the root token was revoked
afterwards.

* Secrets engine `transit` mounted, with key `cyberaudit-release`:
  * ECDSA P-256;
  * `exportable=false`, `allow_plaintext_backup=false`;
  * deletion not allowed.
* Policy `release-signer` (`infra/pilot/vault/policies/release-signer.hcl`):
  * sign/verify with that key only;
  * read its public key.
* Release tokens are short-lived (3 h), non-renewable orphan tokens with that policy.
  They are issued to the release manager per promotion and kept under
  `secrets/custodians/session/`, which is never committed.
* The application AppRoles, the PKI and the database engine are unchanged.
* `infra-alice` (admin-infra) still has no access to transit.

## 26. Sprint 06.7 — closure checks

### 26.1 Primary archive stack on the release digest (R45)

Sprint 06.7 found that `archive-agent` and `archive-watch` in `infra/archive` still
ran `cyberaudit-pilot-api:local` (built 2026-12-13, before the setuid strip). Every
other pilot container ran the gate-verified `f8edc49` digest.

`infra/archive/compose.yml` now takes `CA_API_IMAGE`, the same way as the pilot and
the secondary. Its default is unchanged, so the running stack is not affected until an
operator redeploys it.

**Prepared, not executed.** It waits for human confirmation:

1. Make sure a verified backup exists (`backup-verify --expected-revision 0011` →
   ok).
2. Verify the release first:
   ```
   infra/release/verify_deploy.sh infra/release/releases/f8edc49bd7c6.json
   ```
   Every check must pass.
3. Recreate the two services on the verified digest. Do not touch
   `archive-storage`:
   ```
   CA_API_IMAGE=<pilot-api digest ref> docker compose -p cyberaudit-archive -f infra/archive/compose.yml up -d --no-deps archive-agent archive-watch
   ```
4. Check the result:
   - both containers run the verified image ID;
   - there are no setuid files;
   - CapBnd is 0;
   - the archive watch canary passes;
   - no `ArchiveRetentionDrift` alert fires.
5. **Rollback:** the same command with
   `CA_API_IMAGE=cyberaudit-pilot-api:local`.

### 26.2 Commits b29b02e vs f8edc49

The build inputs of the images did not change between the two commits:

- `apps/api` (app, alembic, pyproject, uv.lock, Dockerfile);
- `apps/web`, `apps/validator`, `apps/agent`;
- `infra/verapdf`, `infra/pilot`, `infra/edge`;
- the CI workflow.

There is no new migration and no dependency change. The code that did change is:

- the secondary replicator, `infra/archive-replica/replicate.py` and its
  `compose.yml`. Both are host-mounted, and the running replicator already uses the
  `b29b02e` version (same SHA-256);
- a test file, plus documentation and evidence.

The CI image IDs are different. Each clean build records its own commit label and
build time, and the build runs `apt-get upgrade`.

The SBOMs of the two CI artifacts list the same packages with the same versions:
768 for pilot-api, 89 for pilot-web and 87 for pilot-backup. Only the image archive
entry differs.

No rebuild or redeployment of the pilot images is needed.

## 27. Sprint 07 — audit operations

- **Migration.** Revision `0012` adds tables and nullable or defaulted columns only.
  Deploy order, unchanged:
  1. `alembic upgrade head` (migrator role);
  2. `python -m app.cli db-grants` (grants for the new tables: APPEND_ONLY /
     NO_DELETE / DML);
  3. start the API and the worker.

  Rollback: `alembic downgrade 0011`. It drops the Sprint 07 tables and columns,
  with loss of the operations data: take a backup first.
- **Scheduled work.** The Celery beat entry `operations-maintenance` runs every
  15 minutes (`app.worker.operations_maintenance`). It:
  - sends meeting reminders (once per event);
  - notifies deadlines of tasks due by tomorrow (once a day);
  - expires OPEN / REJECTED requests past their deadline and notifies the ones
    about to expire;
  - notifies overdue remediations (once a day).

  It returns its counts in the task result and the worker log.
- **Antivirus.** Request evidence and message attachments use `operation_scan_file_task`
  (retries while the scanner is unavailable). Files stay `pending` and cannot be
  downloaded, attached or accepted until they are clean. `rescan_quarantined` also
  covers them.
- **E-mail.** Without `CA_SMTP_HOST` the platform reports e-mail delivery as
  `unavailable` (`GET /api/v1/notifications/email-delivery`, platform dashboard
  limitation). Notifications are stored with `email_status = unavailable`, and in-app
  delivery is unaffected. The per-user e-mail budget is set by
  `CA_NOTIFICATION_EMAIL_PER_HOUR` (default 30); above it, `rate_limited`. Failed
  sends are `failed` (alerting from Sprint 06.6, R47).
- **Concurrency suite.** CI runs `tests/test_operations_concurrency.py` together with
  `tests/test_report_concurrency.py` (`CA_RUN_CONCURRENCY=1`, committed data). Run it
  locally the same way, on a fresh test database.
- **What to watch.** On the platform dashboard (`/app/operations`):
  - failed notifications, failed render, technical and feed jobs in the last 7 days;
  - overdue remediations and requests;
  - blocked audits.
- **No external services.** There is no external calendar, push or chat service to
  operate.

## 28. Sprint 08 — questionnaires

- **Migration.** Revision `0013` adds tables only (templates, versions, control links,
  template events, audit questionnaires, answers, questionnaire events) and the
  function `questionnaire_version_guard()`. Deploy order, unchanged:
  1. `alembic upgrade head` (migrator role);
  2. `python -m app.cli db-grants` (APPEND_ONLY for the event and link tables,
     NO_DELETE for the others);
  3. start the API and the worker.

  Rollback: `alembic downgrade 0012` drops the questionnaire data: take a backup first.
- **Scheduled work.** The existing `operations-maintenance` task now also sends
  questionnaire deadline reminders (once per due date; `questionnaires_due` in its
  counts).
- **Antivirus.** File answers use the Sprint 07 operation-file pipeline
  (`operation_scan_file_task`, quarantine rescan). A file counts as an answer only
  once it is clean.
- **Concurrency suite.** CI runs `tests/test_questionnaire_concurrency.py` with the
  other concurrency suites (`CA_RUN_CONCURRENCY=1`).
- **No external services** are added.


## 29. Sprint 09 — organisational risk register

- **Migration.** Revision `0014` adds tables only (methodologies, versions, methodology
  events, registers, risks, ratings, sources, acceptances, client updates, risk events)
  and the function `risk_methodology_version_guard()`. Deploy order, unchanged:
  1. `alembic upgrade head` (migrator role);
  2. `python -m app.cli db-grants` (APPEND_ONLY for `risk_ratings`, `risk_events` and
     `risk_methodology_events`, NO_DELETE for the others);
  3. start the API and the worker.

  Rollback: `alembic downgrade 0013` drops the risk data: take a backup first.
- **Scheduled work.** The existing `operations-maintenance` task now also reminds the
  lead and, once the register is shared, the owner of risk treatments due today or
  tomorrow (once per due date; `risk_treatments_due` in its counts).
- **Reports.** New report kind `risk_register` (template v1). Compliance reports now use
  template v3 (v2 plus a risk summary); earlier versions render with the template they
  were generated with.
- **Concurrency suite.** CI runs `tests/test_risk_concurrency.py` with the other
  concurrency suites (`CA_RUN_CONCURRENCY=1`).
- **No external services** are added.

## 30. Sprint 10 — client document library

- **Migration.** Revision `0015` adds tables only (library documents, versions, shares,
  reviews, evidence links, library events) and the function `library_version_guard()`.
  Deploy order, unchanged:
  1. `alembic upgrade head` (migrator role);
  2. `python -m app.cli db-grants` (APPEND_ONLY for `library_events` and
     `library_reviews`, NO_DELETE for the other library tables);
  3. start the API and the worker.

  Rollback: `alembic downgrade 0014` drops the library data and removes risk sources of
  kind `document`: take a backup first. The stored files are not removed by a downgrade.
- **Storage.** Versions are uploaded to `org/<org>/quarantine/library/<document>/...`
  and moved to `org/<org>/documents/library/...` once clean, with the same encryption,
  retention and integrity checks as other documents. Infected files are deleted.
- **Worker.** New task `app.worker.library_scan_version` (when `CA_AV_SCAN_MODE` is not
  inline); the existing rescan of quarantined files also covers library versions.
- **Scheduled work.** `operations-maintenance` now also reminds owners of active
  documents whose review or expiry date is within 14 days and leads of open audits
  whose shared document has expired (once per date; `library_reminders` in its counts).
- **Reports.** Compliance reports now use template v4 and risk-register reports v2
  (each adds "Client documents the audit relied on"); earlier versions render with the
  template they were generated with.
- **Concurrency suite.** CI runs `tests/test_library_concurrency.py` with the other
  concurrency suites (`CA_RUN_CONCURRENCY=1`).
- **No external services** are added.

## 31. Sprint 11 — formal contestation of findings

- **Migration.** Revision `0016` adds `finding_contestations`, `contestation_documents`,
  `contestation_events` and two trigger functions; no existing table changes. Deploy
  order, unchanged:
  1. `alembic upgrade head` (migrator role);
  2. `python -m app.cli db-grants` (APPEND_ONLY for `contestation_events`, NO_DELETE for
     the other two);
  3. start the API and the worker.

  Rollback: `alembic downgrade 0015` drops the contestations and the rows of their
  uploaded files: take a backup first. Changes already applied to findings remain. The
  stored files are not removed by a downgrade.
- **Scheduled work.** `operations-maintenance` also reminds the team (response) or the
  reviewers (decision) from two days before a due date, and the lead once it has passed
  (once per date; `contestation_reminders` in its counts). Nothing is decided, dismissed
  or closed automatically.
- **Report approval refused.** `report.contestations_open`: have the open contestations
  decided or withdrawn. `report.contestations_newer`: generate a new version.
- **Nobody can decide.** If every team reviewer confirmed the item or wrote the response,
  add another reviewer to the audit team (R65).
- **Reports.** New technical and executive reports use template v2; existing versions
  keep the template they were generated with.
- **Concurrency suite.** CI runs `tests/test_contestation_concurrency.py` with the other
  concurrency suites (`CA_RUN_CONCURRENCY=1`).
- **No external services** are added.

## 32. Sprint 12 — data retention, legal hold and controlled disposal

- **Before the upgrade: S3 permissions.** The application's S3 identity needs
  `s3:GetBucketVersioning`, `s3:ListBucketVersions` and `s3:DeleteObjectVersion` on its
  bucket (policy in section 3). Without them:
  - disposal items stay `FAILED` (`AccessDenied`) and are tried again every day;
  - the automatic purge of authorization documents stops deleting and logs a warning;
  - quarantined files are still hidden, with the warning "Older versions of an object may
    remain in the bucket".

  On an S3-compatible server check the equivalent rights. For the pilot's SeaweedFS
  identity (`Read`, `Write`, `List`, `Tagging`) this was **not checked**: the pilot was not
  started.
- **Migration.** Revision `0017`. Deploy order, unchanged:
  1. take a backup;
  2. `alembic upgrade head` (migrator role);
  3. `python -m app.cli db-grants` (APPEND_ONLY for `retention_events`, NO_DELETE for the
     other four new tables);
  4. start the API, the worker and beat.

  Rollback: `alembic downgrade 0016` drops policies, holds and disposal history. **Active
  holds stop applying** and deleted content does not come back.
- **Nothing changes on its own.** Until a provider approves a policy, only authorization
  documents are deleted, as before.
- **Platform minimum.** Every file also keeps its own `retain_until`
  (`CA_DOCUMENT_RETENTION_DAYS`, 3650 days by default). With that default a five-year policy
  deletes nothing before ten years. A lower value applies only to later uploads.
- **Scheduled work** (Celery beat, UTC):

  | Job | When | What |
  |---|---|---|
  | `retention-build-lists` | day 1, 04:11 | one draft list per provider with an approved policy, if files are due; deletes nothing |
  | `retention-daily` | 04:37 | runs approved lists that still have files waiting (queue down, failures); removes old read notifications |
  | `operations-maintenance` | every 15 min | one reminder for a list left waiting for 14 days |

- **An item stays `FAILED`.** The error is the storage's code:
  - `AccessDenied`: missing permission or Object Lock. A COMPLIANCE lock ends on its own
    date and cannot be shortened; the daily job then succeeds;
  - `EraseError` texts ("versions with content remain"): check the bucket's versions for
    that key.

  A failing list does not block the next one.
- **A single administrator.** With one active administrator a provider cannot approve a
  policy or a list, nor lift a hold (R68). Add a second one.
- **An urgent hold** is placed on the page "Data retention" and applies at once, also to a
  list that is running: files not yet deleted are kept.
- **Backups.** Copies made before a deletion keep the content until the backup expires
  (section 14). After a restore, files disposed of since that backup are present
  again, and the restored database no longer knows about their deletion: build and approve a
  new list. `backup_verify` ignores disposed files.
- **Setting.** `CA_DISPOSAL_MODE` is `worker` (default). `inline` is for development and
  tests and is refused elsewhere.
- **Concurrency suite.** CI runs `tests/test_retention_concurrency.py` with the others.
- **No external services** are added.

## 33. Sprint 13 — single sign-on (OIDC) per organisation

- **Nothing to configure for the upgrade.** Without a connection, sign-in is unchanged. The
  migration `0018` stops if `users.idp_issuer` or `idp_subject` holds a value (the platform
  never wrote them).
- **`CA_APP_BASE_URL` must be the public address.** The redirect address customers register
  at their provider is `<CA_APP_BASE_URL>/api/v1/auth/sso/callback`. Changing it breaks every
  connection until customers update it.
- **Outgoing https.** The API needs to reach the customers' identity providers on port 443
  (or the port in the issuer). Where outgoing traffic is closed, as in the pilot, either open
  those hosts or set an egress proxy. The pilot was not changed.
- **Settings**

  | Variable | Default | Meaning |
  |---|---|---|
  | `CA_SSO_TIMEOUT_SECONDS` | 10 | per connection or read |
  | `CA_SSO_MAX_RESPONSE_BYTES` | 524288 | largest answer accepted |
  | `CA_SSO_ATTEMPT_MINUTES` | 10 | time to finish a sign-in |
  | `CA_SSO_KEY_CACHE_SECONDS` | 3600 | how long discovery and keys are kept |
  | `CA_SSO_KEY_REFRESH_SECONDS` | 60 | at most one refresh for an unknown key in this time |
  | `CA_SSO_PROXY_URL` | empty | egress proxy for these requests only; the usual proxy variables are ignored |
  | `CA_SSO_CA_BUNDLE` | empty | extra certificate authorities, for a provider with a private one |
  | `CA_SSO_TEST_ISSUERS` | empty | development and tests only; refused elsewhere |

  **The proxy must refuse private addresses** (R78): it resolves the names, so the
  platform cannot check them.
- **Scheduled work:** `sso-daily`, 05:13 UTC. Reminders 30, 7 and 1 days before a domain
  proof or a client secret expires, and when it has expired; removes old attempts.
- **A sign-in fails.** The person sees one general message. The reason is in the audit log:
  action `auth.sso_login`, `details.reason`:

  | Reason | Usual cause |
  |---|---|
  | `provider_unavailable`, `provider_invalid` | provider down, wrong issuer, no way out from the server |
  | `address_refused` | the provider's address is not public, not https, or redirects |
  | `code_refused` | secret expired or changed; redirect address not registered |
  | `token_invalid` | server clock, or another client; `details.detail` has more |
  | `email_missing`, `email_unverified`, `email_domain` | the `email` claim, or a domain whose proof ran out |
  | `account_refused` | not invited, inactive, locked, platform administrator |
  | `attempt_invalid` | took too long, used twice, or continued in another browser |

  Ten failures in an hour are reported to the administrators, once a day.
- **The provider is down and SSO is required.** An administrator signs in with password and
  authenticator, then uses "Make SSO optional" or "Disable the connection". The use of this
  path is recorded and told to the other administrators.
- **No administrator can sign in.** The platform administrator cannot change a connection.
  One administrator of the organisation has to get back in: "Forgot your password?", and
  the authenticator recovery of section 16.
- **A single administrator** cannot put a connection into use (R74). Add a second one.
- **`CA_ENCRYPTION_KEY`** also protects client secrets. If it is lost, connections need a new
  version with the secret typed again.
- **CI.** `tests/test_sso_concurrency.py` runs with the other concurrency suites. The job
  "Single sign-on with Keycloak" starts Keycloak pinned by digest (`infra/ci/IMAGES.md`). To
  run it elsewhere: `CA_TEST_KEYCLOAK_URL` and `CA_TEST_KEYCLOAK_ADMIN_PASSWORD`.

## 34. Sprint 14 — a client's risks across audits

- **Migration.** Revision `0019`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; start the API, the worker and beat.
  Rollback: `alembic downgrade 0018` drops the lists (`docs/DATABASE.md`).
- **After the upgrade** the lists are empty. Audits completed from now on fill them. For the
  earlier ones, a client administrator opens "Risks" and uses "Add to the list", audit by
  audit. Nothing is brought in without that.
- **Scheduled work:** `client-risks-daily`, 05:29 UTC. It reminds the owner 7 days before a
  due date and once after it, and 30 and 7 days before an acceptance ends and once after it.
  Administrators are told about what is late or expired, and when an owner is no longer an
  active member. Each reminder is sent once; running the job again repeats nothing.
- **First run after the upgrade:** accepted risks of running audits whose "Review by" date
  has already passed are reported once, to the owner and the lead auditor.
- **"A risk is missing from the list."** Check, in this order: the audit is completed, not
  cancelled; its register was shared with the client; the risk was rated and not closed;
  for an audit completed before the upgrade, somebody brought it in.
- **"The audit team does not see our risks."** That is the rule: a client administrator
  shares them with the running audit.
- **CI.** `tests/test_client_risk_concurrency.py` runs with the other concurrency suites.

## 35. Sprint 15 — page policy, replacing the encryption key

**Migration.** Revision `0020` replaces one trigger function; no data changes. Deploy order,
unchanged: backup; `alembic upgrade head` (migrator role); `python -m app.cli db-grants`;
`db-integrity-baseline`; start the API, the worker and beat, then the web. Rollback:
`alembic downgrade 0019`.

### 35.1 The page policy (CSP)

- It is enforced from the first start. If something is blocked in your deployment, look for
  `cyberaudit.csp` in the API log: `csp violation rule=… page=… blocked=… line=… enforced=…`.
- Browser extensions of the visitors also cause reports. Look for what repeats from many
  people on the same page.
- To investigate without blocking, set `CSP_REPORT_ONLY=true` for the web service and
  restart it. The platform administrator sees a warning as long as it is on. Set it back to
  `false` afterwards.
- A reverse proxy in front of the platform must not add a second policy, nor cache pages, nor
  insert scripts (analytics, banners): they would be blocked.
- Pages are now generated per request. Measured locally on the first page, 8 clients at once:
  about 50 pages per second instead of about 180, median 145–168 ms instead of 43–47 ms.

### 35.2 Replacing `CA_ENCRYPTION_KEY` (planned)

Before: a verified backup, and the current key kept where the backups can be restored from.
The commands run with the migrator's connection, on the server:

```bash
docker compose run --rm migrate python -m app.cli crypto-status
```

1. **Generate the new key** and store it with the other secrets. Never put it in a ticket or
   a chat.
2. **Make every process able to read both.** Set `CA_ENCRYPTION_KEY=<old>` and
   `CA_ENCRYPTION_PREVIOUS_KEYS=<new>`; restart the API, the worker and beat. When all of them
   are stopped and started together, this step can be left out.
3. **Switch.** Set `CA_ENCRYPTION_KEY=<new>` and `CA_ENCRYPTION_PREVIOUS_KEYS=<old>`; restart.
   People keep signing in; new values use the new key.
4. **Encrypt the existing values again.** It can be stopped and repeated at any time:

```bash
docker compose run --rm migrate python -m app.cli crypto-reencrypt
```

5. **Check.** `crypto-status` must end with "OK: every value uses the current key" (exit 0).
   With "need an earlier key", run step 4 again. "unreadable" means that no configured key
   reads the value: do not go on, find the missing key first.
6. **Remove the old key** from `CA_ENCRYPTION_PREVIOUS_KEYS`; restart. Keep it, apart from the
   running system, as long as you keep backups made before step 4: restoring one of them
   needs it.

**Going back** before step 6: exchange the two keys and repeat steps 4 and 5.

### 35.3 The key has leaked

Do 35.2 at once, then also what a new key does not repair. Whoever had the old key and a copy
of the database (or of a backup) has read these secrets:

1. **SSO client secrets:** each organisation creates a new secret at its identity provider,
   and a new version of the connection (§33). The old secret is deleted at the provider.
2. **Authenticators:** every account that had one before the leak needs a new one. People can
   replace their own (**Settings → Security → Replace authenticator**); for the others an
   administrator uses **Administration → Users → Reset MFA** (§16), at most 10 per hour for
   each administrator. Start with platform administrators and organisation administrators.
   There is no command that resets all of them at once.
3. **Sessions:** both ways of replacing the authenticator sign out the other sessions. For
   accounts not yet handled, a session ends by itself after 12 hours at most.
4. **Old backups** still hold values under the old key: restrict them, and delete them when
   retention allows.
5. Record the incident. The audit log has `encryption.reencrypted` with the counts and time.

### 35.4 Dashboards

`CA_RUN_VOLUME=1 pytest tests/test_dashboards_volume.py -s --no-cov` measures them with 200
audits, 20 000 tasks and findings and 5 000 client risks, on a test database; everything is
rolled back. The results of this sprint are in `docs/sprints/SPRINT_15.md` §5.

**CI.** `tests/test_encryption_concurrency.py` runs with the other concurrency suites. The E2E
job also checks accessibility (axe) and fails on any violation of the page policy.

## 36. Sprint 16 — a client's problems to fix across audits

- **Migration.** Revision `0021`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the
  worker and beat, then the web. Rollback: `alembic downgrade 0020` drops the list
  (`docs/DATABASE.md`).
- **After the upgrade** the lists are empty. Audits completed from now on fill them. For the
  earlier ones, a client administrator opens "To fix" and uses "Add to the list", audit by
  audit. Until then, vulnerabilities of those audits work as before.
- **Tell the audit teams:** a completed or cancelled audit no longer accepts changes, with a
  few exceptions (`app/api/frozen.py`). Finish the review of findings before completing it.
  An audit completed by mistake cannot be reopened, as before.
- **Scheduled work:** `client-fixes-daily`, 05:41 UTC. It reminds the owner 7 days before a
  due date and once after it, and tells the administrators what is late or has an owner who
  can no longer act. Without an owner, the administrators get the reminder. Each reminder is
  sent once.
- **KEV.** When a CVE enters the list of exploited vulnerabilities, clients with an entry
  still to fix are told once. Matches of completed audits are no longer marked "needs review".
- **"A problem is missing from the list."** Check, in this order: the audit is completed, not
  cancelled; the finding was confirmed (not only detected) or the vulnerability was confirmed;
  it was not verified as fixed in the audit; for an audit completed before the upgrade,
  somebody brought it in.
- **"The same problem appears twice."** It is one entry only for the same asset and rule, or
  the same asset, product and CVE. The same server registered as two assets gives two
  entries; the platform does not merge them.
- **"We fixed it and it is still open."** The client only declares. An audit team has to
  verify: the original one (audit, "Technical audit", "From earlier audits"; for a vulnerability a
  retest on its page), or the team of a running audit the entry was shared with.
- **"The team cannot record Fixed."** It needs evidence of that audit or a scanned file of the
  team, newer than the last time the problem was found. The client's file is not enough.
- **Retention.** Files of an entry are kept at least until the problem is verified as fixed;
  the period starts at the later of the audit's end and the verification.
- **CI.** `tests/test_client_fix_concurrency.py` runs with the other concurrency suites.

## 37. Sprint 17 — compliance that can be proven and followed

- **Migration.** Revision `0022`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the
  worker and beat, then the web. Rollback: `alembic downgrade 0021` loses the recorded
  sources, the offers and the followed non-compliances (`docs/DATABASE.md`).
- **After the upgrade** nothing is added to the clients' lists. For audits completed earlier
  with a published compliance report, a client administrator uses "Add to the list" in "To
  fix". Assessments made before stay, marked "no source recorded".
- **Tell the audit teams:** "Compliant" and "Partially compliant" now need a source, and
  "Partially compliant" and "Non-compliant" a recommendation. Scripts that call the API
  without them get 422.
- **DORA, PCI DSS, SOC 2.** The platform has no list for them. An administrator of the firm
  imports one the firm may use, before the framework is assessed ("Lists of controls"). The
  platform stores the licence statement and does not check it.
- **"The framework cannot be assessed."** There is no list the audit can use: none was
  imported for that framework, it was rejected in review, or the client's list was not
  offered to this audit.
- **"We imported a newer version and the audit still uses the old one."** The first
  assessment fixed it. The newer version counts for the next audit; there is no switch.
- **"A non-compliance is missing from the client's list."** Check: the audit is completed;
  a compliance report that contains exactly the current conclusion is published. A conclusion
  changed after the report needs a new version of the report.
- **"The team corrected it and it is still open."** Assessing the control as compliant does
  not close the entry. Somebody records the verification on the page of the control or in
  "From earlier audits".
- **Import refused.** The page names each row. The usual causes: a file that is not UTF-8,
  an identifier used twice, a parent that is not in the file.
- **CI.** `tests/test_compliance_concurrency.py` runs with the other concurrency suites.

## 38. Sprint 18 — the client's data export, ending a relationship

- **Migration.** Revision `0023`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the
  worker and beat, then the web. Rollback: `python -m app.cli exports-erase`, then
  `alembic downgrade 0022`; the downgrade refuses while an archive is still stored.
- **What changes at once (R98).** Tests of an audit whose client or firm is inactive are
  refused, and their agents too. After a reactivation nothing starts by itself: tests are asked
  for again.
- **Settings** (defaults in brackets): `CA_DATA_EXPORT_MODE` (`worker`; `inline` is refused
  outside development and tests), `CA_DATA_EXPORT_PART_MB` (64), `CA_DATA_EXPORT_MAX_MB`
  (8192), `CA_DATA_EXPORT_TTL_DAYS` (7), `CA_DATA_EXPORT_MAX_PER_DAY` (5, per organisation),
  `CA_DATA_EXPORT_MAX_RUNNING` (1, all organisations), `CA_DATA_EXPORT_TIMEOUT_SECONDS`
  (3600), `CA_DATA_EXPORT_MAX_ATTEMPTS` (3), `CA_DATA_EXPORT_WORK_DIR` (empty: the system's
  temporary folder).
- **Memory and disk.** A part is encrypted and stored in memory, in the API too when it is
  downloaded: `CA_DATA_EXPORT_PART_MB` must fit, with room for its encrypted copy. The work
  folder needs room for the client's text data and two parts. It holds clear text while the
  export is prepared, and is removed afterwards. After a crash of the machine, delete what is
  left: folders named `ca-export-*` older than a day.
- **Measured** (Sprint 15 data set for one client: 200 audits, 28 013 records, no files; one
  process, development machine): 238 s, 2.7 MB packed (43.7 MB unpacked), 68 MB of memory above
  the process at rest. The time grows in line with the number of records (12 audits: 16 s;
  36 audits: 41 s). Files add the time to read them from the store.
- **"The copy stays on Waiting."** The worker or beat is not running, or another client's
  export is running (`CA_DATA_EXPORT_MAX_RUNNING`). The task `data_export_maintenance` sends
  waiting exports again every minute.
- **"The copy failed."** The page says why. `too_large` and `timeout` need a larger setting.
  `read_error`: a page answered with an error; the worker's log names it. No incomplete copy is
  ever offered.
- **Deletion.** Exports are erased with all their versions. They are written without a retention
  date; a default retention set on the bucket itself would delay it. When the store refuses,
  the next minute tries again; a part without `erased_at` whose export has ended for more than
  an hour needs attention.
- **Backups** taken while an export exists contain its encrypted parts until the backup itself
  expires (R101). `backup-verify` does not check export parts.
- **Ending a relationship** (Administration, "Ending the relationship" under a client): 1. announce
  the date; 2. the client takes its copy; 3. the audit teams close the audits and revoke
  authorisations and agents; 4. close the links; 5. deactivate. Nothing happens by itself on
  the announced date, and no step deletes data: retention goes on as decided.
- **"The client needs its data after the deactivation."** Reactivate the organisation, let an
  administrator of the client ask for the copy, deactivate again. Nobody else can ask for it.
- **CI.** The concurrency tests are in `tests/test_client_data_concurrency.py`. The volume
  measurement is `CA_RUN_VOLUME=1 pytest tests/test_data_export_volume.py -s --no-cov`
  (about four minutes; `CA_VOLUME_AUDITS` for a smaller one).

## 39. Sprint 19 — people who leave, personal data

- **Migration.** Revision `0024`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the
  worker and beat, then the web. Rollback: `alembic downgrade 0023`. It loses the requests and
  the departures, and **does not bring back a person who was removed**.
- **What changes at once.** People without access to an audit no longer receive or see its
  notifications (R105). Within an hour of the first start, ended sessions and used links older
  than 90 days are deleted: on an old installation the first run deletes many rows. Take the
  backup first.
- **Settings** (defaults in brackets): `CA_TECHNICAL_DATA_DAYS` (90; 7 to 1095),
  `CA_PERSON_REMOVAL_WAIT_DAYS` (14; 1 to 90). A change of the second counts for approvals made
  from then on.
- **The job.** `people_maintenance`, every hour at minute 23, needs the worker and beat. Each
  person is one transaction; after a failure the others go on and the next run tries again. The
  worker's log then says `removal <id> failed` with the reason, and the task answers `failed: 1`.
- **Two platform administrators are needed.** With one, a request can be received and refused, not
  carried out, and the page says why. Create the second with `python -m app.cli
  create-platform-admin`. Nobody decides a request about themselves.
- **Somebody leaves an organisation.** "Members", "End access…": the list of what is open, one
  successor for everything or one for each kind. The rules on who may own what stay, so something
  can remain without an owner; the page then says so and the people responsible are told. What
  stays in the person's name is listed later under "Open work…".
- **A request for removal.** 1. End the person's access in every organisation, with hand-over.
  2. Look at "Where the person appears" and tell the person what stays. 3. One administrator
  prepares, another approves. 4. After the waiting period the job carries it out and writes to the
  person's last address. Everybody concerned can stop it until then.
- **"The removal did not happen on its day."** The page of requests shows what stands in the way:
  new access, open work, a legal hold, or the last platform administrator. Settle it; the next run
  carries it out. If nothing is shown, the worker or beat is not running.
- **A restored backup brings back people who were removed after it was taken.** Before the backup is
  used, compare `person_removals` with the list kept outside the database, and ask for those
  removals again. Keep that list: the code, the date and the account's identifier are enough
  (R108).
- **Names outside the database.** Backups, the central archive of logs and the client's own copies
  of its data are not touched by a removal.
- **CI.** The concurrency tests are in `tests/test_people_concurrency.py`.

## 40. Sprint 20 — the security log

- **Migration.** Revision `0025`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the
  worker and beat, then the web. Two indexes are built on `audit_events` while nobody can write to
  it: a moment for a small log, some seconds for a million events. **Stop the API and the worker
  during the migration**, as for any upgrade. Rollback: `alembic downgrade 0024`. It loses which
  other organisations an event was about, and a later upgrade starts again from its own day.
- **What changes at once.** A client's log is shown by the new rules: more about what the audit
  firm did, and nothing any more about former members after their access ended (R114). The day
  from which it is complete is the day of this migration.
- **Settings** (defaults in brackets): `CA_SECURITY_LOG_FILE_MAX_DAYS` (366),
  `CA_SECURITY_LOG_FILE_MAX_EVENTS` (200000), `CA_MANY_DOWNLOADS_FILES` (30),
  `CA_MANY_DOWNLOADS_MINUTES` (60). A file is written at about 6 000 events a second, and the edge
  waits 60 seconds (`proxy_read_timeout`): raise both together or neither.
- **"The log is being written to, try again."** The file waits up to 10 seconds for open
  transactions that recorded an event. If the message stays, look for a transaction that never
  ends: `SELECT pid, state, xact_start, query FROM pg_stat_activity ORDER BY xact_start`.
- **A notice about many downloads or a locked account.** Open the log from the notice, filter by
  the person, and ask them. The platform does not know whether it was expected and blocks nothing.
  To stop somebody: "Members", "End access…".
- **Checking a file:** `docs/SECURITY_LOG.md`.
- **Earlier exports made with `audit-export`** can have left out an event saved while they ran
  (R117). To be sure, export once more from the beginning and compare the identifiers.
- **Speed.** Measured with one million events: a page 15 to 300 ms, the dashboard's number 20 ms.
  Measure again with `CA_RUN_VOLUME=1 pytest tests/test_security_log_volume.py`.

## 41. Sprint 21 — a person's own account, platform administrators

- **Migration.** Revision `0026`, two new tables, nothing else changed. Deploy order, unchanged:
  backup; `alembic upgrade head` (migrator role); `python -m app.cli db-grants`;
  `db-integrity-baseline`; start the API, the worker and beat, then the web. Rollback:
  `alembic downgrade 0025`. Addresses already changed and rights already given stay.
- **Have two platform administrators.** With one, nobody can be proposed from the application.
  Create the second with `python -m app.cli create-platform-admin --email … --name …`. Every other
  administrator is told that the command was used. If you did not expect such a message, somebody has
  access to the server: treat it as an incident.
- **Settings** (defaults in brackets): `CA_EMAIL_CHANGE_HOURS` (24), `CA_PLATFORM_ADMIN_OFFER_DAYS`
  (7). They wait for beat only to be marked as expired: a late link is refused at once.
- **E-mail has to work.** A change of address needs both messages. Without a mail server
  (`CA_SMTP_HOST` empty) the link never arrives and nothing changes.
- **"I did not ask for this change."** The link in the message to the old address stops it and
  closes every session. Then: a new password, and look at "What happened to the account" in the
  person's Settings. If the change was already confirmed, deactivate the account (Administration,
  "Users") and invite the person again; the old and the new address are in the security log.
- **A person lost the mailbox.** With the password and the authenticator they change the address
  themselves. Without them: end the access and invite the new address. An administrator cannot
  change somebody else's address.
- **A person who has access to an organisation should administer the platform.** They need a second
  address: an account cannot have both. An account that already had both before this sprint keeps
  them; look for such accounts with
  `SELECT u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE u.is_platform_admin AND m.is_active`
  and end one of the two.

## 42. Sprint 22 — passkeys and security keys

- **Choose the address of the platform before anybody adds a key.** Keys belong to the host name of
  `CA_APP_BASE_URL`. When it changes, every key stops working, for good; the address of the old
  platform cannot be given to them. People then sign in with a code, or with a recovery code if
  they turned codes off, and add their keys again. Before a planned change: ask everybody who
  turned codes off to turn them on
  (`SELECT email FROM users WHERE codes_off_at IS NOT NULL AND is_active`).
- **HTTPS.** Browsers give keys only to pages opened over HTTPS (or `localhost`).
- **Migration.** Revisions `0027` and `0028`. Deploy order, unchanged: backup; `alembic upgrade head`
  (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the API, the worker
  and beat, then the web. Rollback: `alembic downgrade 0026`; codes work again for everybody.
- **New library** `webauthn` with `cbor2`, `pyasn1`, `pyasn1-modules`, `pyOpenSSL`: rebuild the API image.
- **A person lost a key.** They remove it in Settings; the other sessions end. If all are lost and
  codes are off: password, then a recovery code; for 15 minutes the password alone is enough to add a
  key or to turn codes on. Without recovery codes: "Reset MFA" (Administration, "Users")
  after checking who they are, as before. It also removes all keys and turns codes on.
- **"A key of your account was refused".** The key counted backwards, so there may be a copy. Ask the
  person to remove it and add another, and look at the sign-ins in the security log.
- **"Too many wrong answers: the session was closed".** Five wrong passwords or codes in one session.
  If it was not the person, somebody had their session: new password, close all sessions.

### 42.1 Platform administrators only with a key (recommended before production)

`CA_PLATFORM_ADMIN_KEY_REQUIRED` (off). With it on, an administrator who signed in without a key
reaches only their own account.

1. Every administrator adds **two** keys, kept in different places.
2. Each signs out and in again with one of them.
3. Turn the setting on and restart the API. It **refuses to start** while no active administrator has
   two keys, and says so.
4. Check: sign in with a code. Only Settings opens.

**The way back**, if all administrators lost their keys: turn the setting off on the server and restart.
Whoever can do that can already create an administrator (§41), so it opens nothing new.

### 42.2 To be tried on real devices

Not done in this repository: the browser's virtual device was used. For each of: Windows Hello, a Mac
with Touch ID, an iPhone, an Android phone, a USB security key, a password manager that keeps passkeys:

1. Add it in Settings. "Synced" and "Signs in without a password" should be what its maker says.
2. Sign out; "Sign in with a passkey" (or, for a USB key without a PIN, password and then the key).
3. Sign in on a computer with the passkey of a phone (QR code).
4. Confirm a download of "My data" with it.
5. Close the browser's window instead of answering: the page says that the key did not answer, and can
   be tried again.
6. Remove it in Settings and try to sign in: refused.

## 43. Sprint 23 — a new key for the stored files, and their regular check

**Migration.** Revision `0029` adds two tables; no existing row changes. Deploy order, unchanged: backup;
`alembic upgrade head` (migrator role); `python -m app.cli db-grants`; `db-integrity-baseline`; start the
API, the worker and beat, then the web. Rollback: `alembic downgrade 0028`; the files stay as they are and
the version before opens them with the same settings.

**After the upgrade, once:** run `storage-status` (below). The refusal to start knows only the keys seen
since the first start with this version; a key that was already missing at the upgrade is found by this
command and by the nightly check, not by the start.

| Setting | Meaning |
|---|---|
| `CA_STORAGE_ENCRYPTION_KEY` | the current key: new files use it |
| `CA_STORAGE_ENCRYPTION_KEY_ID` | its name (`k1`). **A new key needs a new name** |
| `CA_STORAGE_PREVIOUS_KEYS` | earlier keys, `{"k1": "<key>"}`, while files still need them |
| `CA_STORED_FILE_CHECK_DAYS` | every file is read and compared within so many days (30; from 3 to 365) |

In staging and production the application does not start when these are wrong: badly written, too short,
repeated, a name used twice, another key under a known name, or a key missing that files still need. The
message gives the name of the key, never the key.

### 43.1 Replacing the key (planned)

Before: a **verified** backup, and the current key kept where the backups can be restored from. Enough
space: on a bucket with versions every file is there twice for a moment, and those under Object Lock stay
twice until their date.

1. **See where you are.** It changes no file. It must end with "OK":

```bash
docker compose run --rm migrate python -m app.cli storage-status
```

   With files that are `missing` or `damaged`, first see §43.4. With `no_key`, find that key first.
2. **Generate the new key** and store it with the other secrets. Never put it in a ticket or a chat.

```bash
python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

3. **Switch.** Set the new key, a **new name** (`k2`) and `CA_STORAGE_PREVIOUS_KEYS={"k1": "<old key>"}`.
   Stop the API, the worker and beat, and start them **all** with these settings. A process left with the
   old ones cannot open what the others write.
4. **Encrypt the files again.** People keep working. It can be stopped (Ctrl+C) and started again at any
   time; what was done is not done twice:

```bash
docker compose run --rm migrate python -m app.cli storage-reencrypt
```

   It refuses to begin while the application was never started with the new key.
5. **Check** with `storage-status`: "OK: no stored file needs a key other than k2" and exit code 0.
   Otherwise the earlier key must stay.
6. **Take the old key out:** empty `CA_STORAGE_PREVIOUS_KEYS` and restart. Keep the old key, apart from the
   running system, as long as you keep backups made before step 4: restoring one of them needs it.

**Going back** before step 6: exchange the two keys and their names, restart, repeat steps 4 and 5.

**How long.** Measured locally with 2 000 files of 64 KB: 11 seconds on a disk; about 80 to 95 seconds on
SeaweedFS with versions, on the same machine. Over a network it depends on the distance to the storage and
on the size of the files: every file is read, written and read back. Try `storage-status` first.

**What the output says**

| Line | Meaning |
|---|---|
| `key k1: 12` | so many files still need it |
| `missing`, `damaged`, `no_key`, `refused` | files that were left exactly as they are; `--problems` lists their places |
| `versions of before still in the bucket` | locked by the storage until the date shown, or under its legal hold; whoever has the old key and access to the bucket can read them until then. Run the command again after that date |
| `PROBLEM: do not remove the earlier keys yet` | exit 1 |
| exit 2 | the storage did not answer; nothing was lost, run it again |

A damaged file keeps "needing" its key, so that nobody throws the key away before looking. When it is sure
that it cannot be repaired, `storage-reencrypt --leave-damaged` no longer counts it.

**Storage without versions.** The new object takes the place of the old one. If it cannot be read back, the
old content is put back from memory; a power cut in that moment can still cost that one file. That is why
the backup comes first, and why a bucket with versions is recommended.

### 43.2 The key has leaked

Do 43.1 at once. Files are encrypted again as a whole, with new data keys, so what the old key gives is
worth nothing for them. What a new key does not repair:

1. **Whoever had the old key and a copy of the files has read them.** Find out who could reach the bucket
   and its backups: the key alone opens nothing.
2. **The versions that stay locked** (43.1) and **old backups** still open with the old key: restrict them,
   and delete them when retention allows.
3. Change the credentials of the storage (`CA_S3_ACCESS_KEY`, `CA_S3_SECRET_KEY`) if they were kept in the
   same place.
4. Record the incident; decide with a qualified person whether clients or authorities must be told. The log
   has `storage.reencrypted` with the counts and the time.

### 43.3 The regular check

Every night at 01:19 (UTC) the worker reads a part of the files: those with a problem, those never looked
at, then the longest ago. **Administration, "Stored files"** shows the numbers. After an upgrade with
many files, all have their first turn within the days of the setting.

Platform administrators are told once for new problems, in the application (and by e-mail for those who
chose it). The organisation sees each of its files in its security log, and also when the problem is over.

- **"The storage does not answer", "could not read anything".** The check stops and marks no file as
  missing: a wrong address, an empty disk or a lost permission is not the loss of every file.
- **"Not checked for more than 30 days".** The worker or beat does not run, or cannot keep up.

### 43.4 A file is missing or damaged

The platform repairs and deletes nothing by itself.

1. `storage-status --problems` lists the places in the storage: what it sees itself in the beginning of
   each file, and what the regular check found in whole files. The security log of the organisation says
   which file it is.
2. On a bucket with versions, look for the version of before. Otherwise restore the backup **somewhere
   else** and take that one object from it, with the same name.
3. Put it in its place. The next regular check compares the content with the SHA-256 in the database;
   files with a problem come first. To have it now:

```bash
docker compose exec worker celery -A app.worker.celery_app call app.worker.stored_files_check
```

4. If it was encrypted with an earlier key, add that key to `CA_STORAGE_PREVIOUS_KEYS` first, then 43.1
   from step 3.
5. If there is no good copy, tell whoever the file belongs to. Its SHA-256 and history stay.

## 44. A real server

The whole installation, in `infra/production/`, with its guide in Romanian: `docs/LAUNCH.md`.

| Command | What it does |
|---|---|
| `init-secrets.sh` | generates the secrets once; never overwrites |
| `check.sh` | `python -m app.cli launch-check` and the backup sets of the archive |
| `restore.sh` | a set from the archive into an empty installation |
| `smoke_test.sh` | CI only: starts everything, loses the data and restores it. Refuses to run where `.env` or `secrets` exist |

`launch-check` asks every service the way the application uses it. Its only trace is one
small file in the storage, erased again. `--mail-to` also sends one message; `--lang en`
answers in English. The exit code is 1 when a line is `FAIL`.

- **`trusted_lists` FAIL:** run `trusted-lists-sync`; it says why a list is refused.
- **`storage_erase` FAIL:** the identity of the application may not delete versions
  (`s3:DeleteObjectVersion`) or the bucket has a default lock. Disposal would be refused too.
- **`database_rules` FAIL:** the triggers or rights differ from those recorded by the last
  `migrate`; see section 14.
- **`worker` FAIL:** `docker compose logs worker`.

`CA_REPORT_SIGNATURE_PROVIDER=own_certificate` is refused in staging and production
without `CA_TRUST_LISTS_ENABLED=true`.
