# Disaster recovery on a second host (R8, R30, R39)

**Status: PREPARED, NOT EXECUTED** (re-checked in Sprint 06.6). No second host was
available, nor a second availability zone or a second provider account:

* the GCP connector of the environment answers `CREDENTIALS_MISSING` and has no
  project;
* the AWS credentials are invalid.

A second "host" made of containers on the same machine is **not** a second host, so it
was not used as one. `infra/pilot/dr-site/multihost_check.py` confirms it: the 3 Vault
voters are on one machine (`machine-id`), and the loss of that machine loses the
quorum (`docs/evidence/sprint-06-6/r39-multihost-check-pilot.json`).

Executed on the pilot host only:

- PITR from the WORM archive into a new, isolated instance (Sprint 06.5);
- **Sprint 06.6:** PITR from the **secondary** archive copy
  (`infra/archive-replica`). The recovered database is identical to the live one
  (`docs/evidence/sprint-06-6/r38-secondary-pitr-restore.log`);
- restore of the documents bucket into a new, isolated object store;
- the full DR drill into a new Compose project (Sprint 06.4, `dr_drill.sh`);
- **Sprint 06.6:** deployment of the application from the signed registry digests
  through the deploy gate (`infra/release/verify_deploy.sh`). This is the same step
  that site B runs.

None of this proves recovery after the loss of the host itself.

### Sprint 06.6 additions to the procedure

* **Before step 1 of §3,** run `multihost_check.py --hosts <inventory>` against the
  real nodes. It must exit 0 before any HA claim is made.
* **The archive (site C)** is `infra/archive-replica` deployed by site C's own
  administrator (`docs/OPERATIONS.md` §25.1). Recovery reads from it with
  `PITR_SOURCE=secondary` and `replicate.py restore`.
* **Images on site B** come from the registry by digest through the deploy gate.
  They are not loaded from an unverified tarball (§25.2).
* **Internal CA:** site B's services must trust the bundle during the CA rotation
  (§25.4, before 2027-03-12).

## 1. Target topology

| Failure domain | Holds | Notes |
|---|---|---|
| Site A (primary host) | application, PostgreSQL primary, Redis, object storage, Vault node A, edge | today: everything, including the archive |
| Site B (recovery host, another zone/provider) | Vault node B; the application is deployed here after a disaster (cold/warm standby) | own administrators for the host |
| Site C (archive / witness) | WORM archive (Object Lock COMPLIANCE), Vault node C | other account or provider, independent administrator (R38) |

Vault raft needs 2 of 3 nodes. If any one site is lost, Vault stays available and needs
no snapshot restore. If two sites are lost, use the snapshot path (`vaultctl.py
dr-vault`, Sprint 06.3/06.4).

## 2. Resources needed (none available in this environment)

* **Host B:**
  - 4 vCPU, 16 GiB RAM, 100 GiB SSD;
  - Docker Engine 29.x with Compose v2;
  - in another zone/region or at another provider than A.
* **Site C:**
  - an S3 service with Object Lock in COMPLIANCE mode, in another account (managed, or
    SeaweedFS on a host with its own administrator);
  - a small VM (2 vCPU, 2 GiB) for Vault node C.
* **Network:**
  - a private link between A, B and C (WireGuard or the provider's private network),
    carrying Vault 8200/8201 and the archive (443);
  - nothing of this on public interfaces.
* **DNS:** the public name with TTL ≤ 300 s, so it can be moved to B.
* **People:** three of the five unseal key custodians reachable, each with their
  OpenPGP key. The DR kit (archive read identity + backup passphrase) is held offline by
  the custodians.
* **Images:** the artifact of the CI job "Release images" for the release commit,
  copied to B. The CI keeps it for 14 days, so keep a copy in the archive.

Configuration prepared in the repository:

* `infra/pilot/dr-site/vault-multihost.hcl.example`: one Vault raft node per host.
* `infra/pilot/dr-site/second-host.env.example`: the settings of the recovery site.

## 3. Procedure: total loss of site A

Time every step (`date -u`) and record it in the report: RTO = from the declaration to
step 9.

1. **Declare the disaster.** Freeze changes. Note the declaration time and the last
   known activity on A.
2. **Prepare host B:**
   - check out the release commit;
   - load the image artifact and verify the image IDs against `BUILD-RECORD.txt`
     (OPERATIONS.md §24);
   - run `infra/pilot/networks.sh`;
   - write `.env` from `second-host.env.example`.
3. **Vault:**
   - *Nodes B and C alive (quorum):* remove the dead peer A (`vaultctl.py remove-peer`)
     and rebuild a third node on B or a new host (`retry_join`). No restore is needed.
   - *Quorum lost:* `dr_drill.sh fetch` (DR kit), then `vaultctl.py dr-vault
     <snapshot>`, an unseal by three custodians, and a break-glass by quorum, revoked
     after use.
4. **Database: PITR from the archive.**
   - Fetch the latest base backup set and the archived WAL as they are now:
     `PITR_WORK=<dir> infra/pilot/drill/pitr_drill.sh fetch <set>`.
   - Run `pitr_drill.sh verify-wal`. It must report the chain readable through the last
     archived file. **Never replay a broken chain without a target time:** PostgreSQL
     would stop silently at the gap (tested in Sprint 06.5).
   - Restore into the new data volume of the recovery project, replay to the end of the
     WAL, or to a chosen `recovery_target_time` if the disaster is a destructive change.
   - Remove `restore_command` and `recovery_target_*` from `postgresql.auto.conf`, then
     start the recovery project's `postgres` on that volume.
   - The roles and their Vault-managed passwords come back with the base backup and
     match the restored Vault.
5. **Object storage:** run `restore.sh --extract` on the latest set, then upload
   `objects.tar` into the new, empty bucket (`s3_tool.py restore-bucket`; tested in an
   isolated store, `pitr_drill.sh objects`).
   - Objects created after that set and not covered by it are **lost**: there is no
     continuous object replication (R8). Recovery point for documents = time of the
     last set.
6. **Start the application.**
   - Start everything with `docker compose up -d`, migrations included.
   - Check that `alembic_version` holds the head (`0011`). Read it as a DBA: the runtime
     role cannot run `alembic current`, because it cannot `SET ROLE` to the owner.
   - Run `python -m app.cli db-integrity-check` and `python -m app.cli backup-verify
     --expected-revision 0011`. Both must be OK.
7. **Start WAL archiving and backups on B, then take a base backup at once.** The
   restore starts a new timeline (`.history` file). The base backup uses the
   REPLICATION-only login `cyberaudit_basebackup` (Vault static role `basebackup`).
   Its Vault static role must exist on B before the first backup (OPERATIONS §24.3).
8. **Move the public name to B.** The ACME overlay issues the certificate.
9. **Verify before opening:**
   - an MFA sign-in;
   - tenant isolation: a client user cannot read another tenant's audit;
   - a Celery task runs;
   - the hash of a published report (`verify`) matches;
   - the alerts are green.
   - Record RPO = time of the disaster minus the last recovered transaction
     (`last completed transaction` in the PostgreSQL log).
10. **Afterwards:**
    - rotate the credentials A held (AppRole secret IDs, S3 identities, DB static
      roles);
    - revoke the break-glass token;
    - write the incident report.

## 4. Expected recovery objectives (to be confirmed by an execution on two hosts)

| Objective | Measured in the pilot (one host) | Expected on two hosts |
|---|---|---|
| RPO database | **64.5 s** worst case measured (loss 2 s after the last write; `archive_timeout` 60 s + shipping every 20 s; design bound about 85 s) | the same, if the archive is outside site A |
| RPO documents (object storage) | interval of the backup sets (24 h scheduled) | the same: needs continuous replication to improve |
| RTO | PITR fetch + verify + replay: 23 s at this volume (base backup 56 MB); full DR on new infrastructure: 3 min 12 s (Sprint 06.4) | not measured: add provisioning of B, the transfer of the images and DNS |

The figures in the first column were measured on the same host. **They are not a
measurement of DR on a second host.**
