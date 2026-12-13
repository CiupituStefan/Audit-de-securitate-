# CYBERAUDIT PRO agent — installation, registration, revocation

The same runtime (`apps/agent`, package `cyberaudit-agent` 0.4.0) runs as a **local
agent** inside a client's network (`--mode local`) or as the platform's **cloud scanner**
(`--mode cloud`). See `docs/TECHNICAL_ENGINE.md` for the security model.

What the agent does **not** do: it opens no listening port, has no remote shell, runs
no command received from the platform, accepts no scanner argument, script or port
list, and refuses any task not signed by the platform for *this* agent and *this*
profile version.

## 1. Requirements (Linux, systemd)

* Python ≥ 3.12, `python3-venv`; `nmap` only if `LIMITED_TCP_CONNECTIVITY` /
  `INTERNAL_ASSET_DISCOVERY` will be allowed (connect scan, no root needed).
* Outbound HTTPS (443/8443) to the agent gateway, e.g. `agents.<platform-domain>`.
* No inbound rule is needed.

## 2. Registration token (client administrator)

Platform → **Technical audit → Local agents** → *Create registration token*: a name and
the allowed profiles (only profiles that can run on an agent are offered). The token
(`car_…`) is shown **once**, stored only as a SHA-256 hash, valid
`CA_AGENT_REGISTRATION_TOKEN_MINUTES` (default 60) and usable **once**. Unused tokens can
be revoked from the same page. API: `POST /organizations/{org}/agent-tokens`.

## 3. Installation

```bash
sudo ./apps/agent/packaging/install.sh --server https://agents.example.com/api/v1/agent --token-file /root/agent-token
```

The installer:

1. creates the system user `cyberaudit-agent` (no shell, no home login);
2. installs the package in `/opt/cyberaudit-agent/venv`;
3. creates `/var/lib/cyberaudit-agent` (0700) and `/etc/cyberaudit-agent` (0750);
4. enrols **as the agent user**: the EC P-256 private key is generated on the host
   (`agent.key`, 0600) and never leaves it; only a CSR and the token are sent; the
   platform returns a short-lived client certificate (`CA_AGENT_CERTIFICATE_DAYS`,
   default 30) and the task-signing public keys, which are pinned locally;
5. installs and starts `cyberaudit-agent.service` (hardened: `NoNewPrivileges`, empty
   capability set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
   address families limited to INET/INET6/UNIX, `SystemCallFilter=@system-service`,
   `MemoryDenyWriteExecute`, `UMask=0077`, memory and task limits).

The token is read from a file or stdin (`--token-file -`), never from the command line.
Delete the token file afterwards (it is already used). Use `--server-ca` when the
gateway certificate is not issued by a public CA; the bundle is copied into the state
directory (`gateway-ca.pem`, 0600) at enrolment, so the original file may be temporary.

Commands that read or write the identity run **as the agent user**
(`sudo -u cyberaudit-agent cyberaudit-agent …`): `enroll`, `run` and `renew` refuse to
run as any other user (root included), because files rewritten by root would no longer
be readable by the service. `status` only reads and may be run by root.

Commands: `cyberaudit-agent status` (identity, allowed profiles, platform status),
`cyberaudit-agent version`, `journalctl -u cyberaudit-agent`, local log
`/var/lib/cyberaudit-agent/agent.log` (rotated; no secrets, no raw results).

Optional environment (`/etc/cyberaudit-agent/agent.env`): `CA_AGENT_DNS_SERVERS`,
`CA_AGENT_DNS_PORT`, `CA_AGENT_NMAP_PATH`. Test overrides are refused outside
`CA_AGENT_ENVIRONMENT=test`.

## 4. Operation

* Heartbeat every `heartbeat_seconds` (30); offline after 120 s without one.
* Every request is mutually authenticated (TLS client certificate verified by the
  gateway **and** re-verified by the API against the agent CA and the agent's current
  certificate serial) and signed (ECDSA over method, path, timestamp, nonce and body
  hash; timestamp skew ≤ 300 s; nonces single-use).
* `cyberaudit-agent run` claims at most one task at a time, verifies it, asks the
  platform for a fresh go/no-go before starting and during execution (every 3 s), and
  stops immediately when told to (or when it cannot reach the platform).
* Certificate renewal is automatic: after a heartbeat, once less than a third of the
  certificate lifetime remains (`CA_AGENT_CERTIFICATE_DAYS`, default 30), the agent
  generates a new key locally and calls `POST /agent/certificate/renew`, signed with its
  current identity; the old certificate stops being accepted at once. Manual:
  `sudo -u cyberaudit-agent cyberaudit-agent renew` — the running service notices the new
  certificate on its next request and reloads it (no restart needed).
* **Offline agent.** While the platform is unreachable the agent claims nothing; a running
  check is cancelled because its go/no-go cannot be confirmed, and the partial results are
  reported as `incomplete` when the platform is back. If the agent stays offline past its
  certificate expiry it is refused (`certificate_expired`, exit 3, no restart): enrol it
  again with a new token and revoke the old entry.

### Log centralization (Sprint 06.4, R10)

Off by default. The agent ships its own operational log lines (only its `cyberaudit*`
loggers, INFO and above — never task results, scanned data or keys) to the platform
**only when both sides agree**:

1. the host operator sets `CA_AGENT_LOG_FORWARDING=on` in `agent.env` (`off` is the
   default; any other value is a configuration error, exit 2), **and**
2. a client administrator of the organization enables "Agent log centralization" in
   *Technical → Agents* (`PUT /organizations/{org}/agent-log-centralization`, reason
   required, audited as `organization.agent_log_centralization_changed`).

The platform tells the agent the current decision in every heartbeat
(`log_forwarding`). There are no new listening ports: lines go out over the existing
outbound mTLS + signed channel (`POST /agent/logs`). Before a line is spooled, the agent
masks bearer tokens, PEM blocks and `key=value` secrets, and caps the line at 2000
characters.

* **Spool**: `logspool.sqlite` in the state directory (0600, checked at start like the
  key). Every event has a persistent sequence number and an `event_id` (SHA-256 of agent,
  sequence, time, level, logger and message). When the platform is unreachable, events
  wait in the spool and are re-sent; the platform deduplicates them by `event_id`. If the
  spool reaches 20 000 events, the oldest are dropped and the platform is told how many.
* **Platform**: recomputes each `event_id` and refuses any altered event (422). It
  reports gaps in the sequence and dropped counts as warnings. Accepted events are
  written by the API as JSON lines (logger `cyberaudit.agentlog`, field `agent_log` with
  agent, organization, sequence, original level, `event_id`) into the central log
  pipeline (Vector → Loki `tech` tenant → WORM archive). An agent `CRITICAL` is recorded
  as `ERROR` so an agent cannot raise platform-critical alerts. Receipts for deduplication are kept for 30 days.
* **Opt-out**: when an administrator disables centralization, the next heartbeat (or a
  403 `agent.logs_disabled`) makes the agent stop and **empty its spool**. Setting
  `CA_AGENT_LOG_FORWARDING=off` stops forwarding whatever the platform says.
* Cloud scanner agents (operated by the platform) always forward.

### Exit statuses and file permissions (Sprint 04.2)

| Status | Meaning | systemd |
|---|---|---|
| 0 | normal end | — |
| 2 | configuration error, including **private files readable by others** | not restarted (`RestartPreventExitStatus=2 3`): a restart cannot fix it |
| 3 | identity refused (revoked / certificate expired) | not restarted |
| 4 | a cancelled operation did not stop within 10 s | restarted (`Restart=on-failure`): a clean process replaces the stuck one |

`run` and `renew` refuse to start if the state directory is accessible to group/others
or if `agent.key`, `agent.crt` or `nonces.sqlite` are readable by others. A key found
with loose permissions must be treated as exposed: **revoke the agent and enrol again**;
fixing the mode only stops further exposure. Under systemd the state directory is also
reset to 0700 at every start (`StateDirectoryMode=0700`).

Cancellation bounds (details: `docs/TECHNICAL_ENGINE.md` §11): sockets waiting on the
network are aborted on a stop; nmap's process group is killed; a DNS query in flight runs
to its 5 s bound; partial results are always reported `incomplete`.

Verified in Sprint 04.2 on Debian 13 in a **container** with systemd 257 as PID 1 (not a
VM): install, dedicated user, 0700/0600 ownership, `systemd-analyze security` exposure
1.2, heartbeat, offline/online events, key at 0644 → exit 2 without restart loop,
revocation → exit 3 without restart, uninstall leaves no files or user.

## 5. Revocation and uninstall

* **Revoke** (platform → Local agents → agent → *Revoke agent*, reason required; API
  `POST /organizations/{org}/agents/{id}/revoke`): immediate. The certificate is refused
  by the API, running tasks are stopped (agent emergency stop) and the agent process
  exits with status 3 (systemd does not restart it: `RestartPreventExitStatus=2 3`).
* **Uninstall** on the host: `sudo ./apps/agent/packaging/uninstall.sh` (stops the
  service, deletes key, certificate, state and the system user). Removing the files
  does not invalidate a copied key — always revoke on the platform as well.
* A lost or compromised host: revoke first, then investigate.

## 6. Cloud scanner deployment

Image: `apps/agent/Dockerfile` (non-root `scanner` user, nmap, no port). Example with
docker compose (profile `technical`):

```bash
docker compose --profile technical build cloud-scanner
```

```bash
docker compose --profile technical run --rm -T -v ./infra/agent-gateway/tls/server.crt:/run/gateway-ca.pem:ro cloud-scanner enroll --mode cloud --server https://agent-gateway:8443/api/v1/agent --server-ca /run/gateway-ca.pem --token-file - < cloud-token.txt
```

```bash
docker compose --profile technical up -d cloud-scanner
```

Controlled stop and restart: `docker compose --profile technical stop cloud-scanner
agent-gateway` and `docker compose --profile technical start agent-gateway cloud-scanner`
(name the services: a bare `docker compose start` fails with "missing dependency" when
only part of the stack was created). The scanner tolerates API and gateway restarts
(it logs `HTTP 502` / `unreachable` and resumes). It has no restart policy on purpose:
after a revocation it exits with status 3 and must stay stopped.

The cloud token is created by a **platform administrator** (Technical audit → Cloud
scanner, or `POST /admin/technical/cloud-executors/tokens`). Run the scanner on an
egress-restricted network: it must reach the gateway and public targets only.

**ZAP (passive, opt-in).** Set `ZAP_API_KEY` (random, e.g. `openssl rand -hex 16`),
`CA_AGENT_ZAP_URL=http://zap:8090` and `CA_ZAP_ENABLED=true`, then
`docker compose --profile technical --profile zap up -d`. The `zap` service has no
published port, drops all capabilities, is limited to 2 GB / 2 CPUs / 512 processes and
runs with `-silent` (no update/news/telemetry requests). ZAP resolves target names
itself: give it the same DNS resolver as the scanner (`dns:` in Compose). ZAP prints its
API key in its own start-up log; restrict access to its container logs.

## 7. Agent gateway

`infra/agent-gateway/nginx.conf`: TLS 1.2/1.3, `ssl_verify_client optional` with the
agent CA, enrolment is the only location reachable without a client certificate, every
other `/api/v1/agent/` location requires `SUCCESS`, the client-supplied certificate
header is always overwritten, nothing else of the platform is proxied (`404`). Files
(never committed — `infra/agent-gateway/tls/` and `secrets/` are git-ignored):

* `tls/server.crt`, `tls/server.key` — public server certificate of the gateway host;
* `tls/agent-ca.crt` — `CA_AGENT_CA_CERTIFICATE`;
* `secrets/gateway.conf` — `set $agent_gateway_secret "<CA_AGENT_GATEWAY_SECRET>";`.

### Local development

```bash
mkdir -p infra/agent-gateway/tls infra/agent-gateway/secrets
```

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,DNS:agent-gateway" -keyout infra/agent-gateway/tls/server.key -out infra/agent-gateway/tls/server.crt
```

```bash
docker compose exec api python -c "from app.services.technical.pki import ca_certificate_pem; print(ca_certificate_pem(), end='')" > infra/agent-gateway/tls/agent-ca.crt
```

```bash
printf 'set $agent_gateway_secret "%s";\n' "dev-insecure-change-me" > infra/agent-gateway/secrets/gateway.conf
```

The development CA and gateway secret are deliberately insecure and refused in
staging/production.

The gateway re-resolves the `api` name at run time (`resolver 127.0.0.11`, Docker's
embedded DNS, and `server api:8000 resolve`). Before Sprint 04.2 it kept the address
resolved at start-up, so recreating the `api` container gave every agent HTTP 502 until
the gateway was restarted. Outside Docker, set the `resolver` line to your DNS server.
