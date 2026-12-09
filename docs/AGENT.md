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

## 5. Revocation and uninstall

* **Revoke** (platform → Local agents → agent → *Revoke agent*, reason required; API
  `POST /organizations/{org}/agents/{id}/revoke`): immediate. The certificate is refused
  by the API, running tasks are stopped (agent emergency stop) and the agent process
  exits with status 3 (systemd does not restart it: `RestartPreventExitStatus=3`).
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
egress-restricted network: it must reach the gateway and public targets only. If ZAP is
enabled, run it next to the scanner bound to localhost with an API key
(`CA_AGENT_ZAP_URL`, `CA_AGENT_ZAP_API_KEY`).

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
