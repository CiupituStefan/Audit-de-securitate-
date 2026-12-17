# Backup job: read-only database login, read-only S3 identity on the documents bucket,
# write-only identity on the archive (object lock), the passphrase, Vault snapshots.
path "cyberaudit/data/backup" { capabilities = ["read"] }
path "cyberaudit/data/s3/backup-reader" { capabilities = ["read"] }
path "cyberaudit/data/s3/archive-backup" { capabilities = ["read"] }
path "database/static-creds/backup" { capabilities = ["read"] }
path "database/static-creds/basebackup" { capabilities = ["read"] }
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
