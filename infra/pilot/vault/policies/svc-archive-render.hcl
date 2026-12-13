# Secrets agent of the archive project (separate WORM object store): its S3 identity
# file and TLS certificate only.
path "cyberaudit/data/archive/admin" { capabilities = ["read"] }
path "cyberaudit/data/archive/reader" { capabilities = ["read"] }
path "cyberaudit/data/archive/watch" { capabilities = ["read"] }
path "cyberaudit/data/s3/archive-backup" { capabilities = ["read"] }
path "cyberaudit/data/s3/archive-logs" { capabilities = ["read"] }
path "pki/issue/internal" { capabilities = ["update"] }
