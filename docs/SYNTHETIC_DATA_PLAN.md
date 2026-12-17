# Synthetic pilot data: inventory and controlled deletion plan (R41, Sprint 06.5)

Status: **inventory done; plan PREPARED; deletion NOT EXECUTED.**

Nothing in this sprint was deleted. Data under a WORM lock **cannot** be deleted before
its retain-until date by any identity (tested, `worm_test` 30/30). Deleting it is not a
goal. The plan only states what may be removed, when, by whom, and how that is proven.

## 1. Identification

All pilot data is synthetic. There are no real clients and no real people. The
markers are:

* e-mail domains `example.com` and `pilot.cyberaudit.test`;
* organisation names from the demo sets (`demo-447b71`, `24de39`, `0eb39f`, `ff187e`,
  `348e41`, `faabfd`, `9d8f61`, `s06470312e`);
* object prefix `synthetic-dr/` (2 000 random encrypted objects, DR volume test);
* WORM prefixes `_watch/` (monitor canary), `_wormtest/`, `wal-drill-*` (forged WAL
  test objects);
* rows from the volume generator (`infra/pilot/drill/synthetic_volume.py`, R8 volume
  test): copies of existing rows, marked `details.synthetic = true` where the table
  has a `details` column, `syn-<n>` in unique text columns, and `CVE-2099-*` identifiers. They include 500 000 `audit_events`
  (action `trust.list_sync`) and the vulnerability, inventory and notification rows.

## 2. Inventory (2026-12-17, pilot `cyberaudit-pilot`)

| Store | Content | Volume | Protection | Earliest deletion |
|---|---|---|---|---|
| PostgreSQL `cyberaudit` | 24 organisations, 42 users, 4 audits, 3 reports / 3 report versions (signed with the sandbox provider) | small | append-only triggers on audit events, report versions and snapshots (R27) | only by DB reset or a new database; **never** by a row-level delete on protected tables |
| PostgreSQL | `audit_events` 500 477 (500 000 synthetic) | ~ | append-only, hash chain | as above |
| PostgreSQL | `asset_software` 200 003, `vulnerability_history` 101 827, `vulnerabilities` 101 826, `notifications` 50 023, `assets` 20 004 | ~ | tenant isolation | as above |
| Object store (documents bucket) | 2 015 objects (2 000 under `synthetic-dr/`) | ~200 MB | per-tenant encryption | at environment reset |
| WORM `cyberaudit-archive-backups` | backup sets (154 objects, 1.85 GB), WAL `wal/` (35 objects, 168 MB), `wal-drill-*` (5), `_watch` (8), `_wormtest` (2) | ~2 GB | COMPLIANCE, 35 days | each object at its own retain-until; sets written on 2026-12-17 → **2027-01-21** |
| WORM `cyberaudit-archive-logs` | audit (157), tech (589, 93 MB), `_watch` (8), `_wormtest` (4) | ~95 MB | COMPLIANCE, 400 days | logs written on 2026-12-17 → **2028-01-21** |
| Loki | technical and audit logs | — | retention 720 h | automatic (30 days) |
| Volume `backups` (pilot) | local copies of the backup sets | — | local retention of the backup job | rotated by the job |
| Volume `pgwal` | `shipped/` WAL kept 7 days | — | rotated by the shipper | automatic |
| Docker volumes `cyberaudit_{objectdata,pgdata,redisdata}` and anonymous volumes | **origin not established** (likely the Sprint 04 technical Compose run) | — | — | **do not delete** until the owner is identified |

## 3. Classification

* **Technical test data** (volume rows, random objects, forged WAL, canaries): may be
  removed when the pilot is reset, subject to the locks.
* **Audit evidence** (audit events, report versions, signatures, WORM logs): even
  synthetic, it is the evidence of the sprint tests. It is kept for its whole
  retention. It is not deleted automatically.
* **Backups** (WORM sets, WAL): they contain the synthetic data. They expire on their
  own lock dates. A copy must not be refreshed into a real environment.

## 4. Controlled deletion procedure (when authorised)

1. **Authorisation.** A written decision by the platform owner and the retention
   administrator (two people) names the stores and the date. Locked data is never in
   scope before its retain-until date.
2. **Isolation.** The environment stops taking new data: scheduler and wal-shipper are
   stopped, and the edge is closed.
3. **Verified backup first.** `backup` plus `backup-verify` must succeed, and the
   archive copy must be confirmed with `s3_tool archive-verify`. This proves what
   existed before the deletion.
4. **Selection by marker only.** List the objects and rows by the markers in §1. The
   list is saved with its count and its SHA-256.
5. **Database.** No `DELETE` on append-only tables; the triggers refuse it by design.
   Remove a synthetic pilot database as a whole (`DROP DATABASE` by the DBA through
   break-glass) and start a new one from migrations. Real data must never share a
   database with synthetic data.
6. **Object store.** Delete only the listed keys. Afterwards, list the bucket again
   and compare it with the saved list.
7. **WORM.** After the retain-until date, an identity with delete rights deletes the
   expired versions. Before that date the attempt is refused (tested); log the
   refusal and do not retry.
8. **Proof.** Write an audit event `data.synthetic_purged` with the lists, counts and
   hashes. Archive the report in the WORM log bucket.
9. **No automation.** No job deletes synthetic or real data automatically. The local
   rotation of backups and WAL is the only automatic removal, and the archive keeps
   the copies.

## 5. What was done in Sprint 06.5

* Inventory by queries and bucket listings: done.
* Deletion: **NOT EXECUTED**. Nothing in §2 is past its retention date. The origin of
  the `cyberaudit_*` volumes is unknown, so they are left in place.
