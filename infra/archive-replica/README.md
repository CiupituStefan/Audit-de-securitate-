# Secondary WORM archive (Sprint 06.6, R38)

A second S3 Object Lock (COMPLIANCE) copy of the pilot archive, with its own CA,
identities and administrator. `replicate.py` pulls from the primary with its read-only
identity, locks and reads back every copy, and keeps a hash-chained ledger. It
detects and alerts on missing, modified or corrupt copies, delete markers, ledger
tampering, outages and refused credentials.

* Set-up, alerts, restore and credential rotation: `docs/OPERATIONS.md` §25.1.
* Acceptance test: `replica_test.sh` (17 cases, isolated stores).
* Independence: only real when deployed in another account or provider with an
  independent administrator. In the pilot it shares the host (R38).
