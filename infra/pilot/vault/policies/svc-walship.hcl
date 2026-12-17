# WAL shipper (Sprint 06.5, R8 continuous archiving): the backup passphrase (each WAL file
# is encrypted with it) and the write identity of the WORM archive's backups bucket.
# No database login, no documents bucket, no Vault snapshot.
path "cyberaudit/data/backup" { capabilities = ["read"] }
path "cyberaudit/data/s3/archive-backup" { capabilities = ["read"] }
