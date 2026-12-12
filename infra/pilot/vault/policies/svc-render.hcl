# Secrets agent of the pilot project: renders infrastructure files (Redis ACL,
# SeaweedFS identities, PostgreSQL bootstrap passwords, exporter / log-pipeline /
# mail-relay logins, TLS certificates) into tmpfs volumes; issues certificates.
# It cannot read the application keys (cyberaudit/data/app) or the backup passphrase.
path "cyberaudit/data/redis" { capabilities = ["read"] }
path "cyberaudit/data/s3/app" { capabilities = ["read"] }
path "cyberaudit/data/s3/backup-reader" { capabilities = ["read"] }
path "cyberaudit/data/s3/archive-logs" { capabilities = ["read"] }
path "cyberaudit/data/postgres/superuser" { capabilities = ["read"] }
path "cyberaudit/data/postgres/vault-root" { capabilities = ["read"] }
path "cyberaudit/data/logs/*" { capabilities = ["read"] }
path "cyberaudit/data/smtp" { capabilities = ["read"] }
path "cyberaudit/data/app-gateway" { capabilities = ["read"] }
path "database/static-creds/monitor" { capabilities = ["read"] }
path "pki/issue/internal" { capabilities = ["update"] }
path "pki/issue/edge" { capabilities = ["update"] }
