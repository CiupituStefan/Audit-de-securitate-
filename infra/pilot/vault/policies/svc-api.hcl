# API: application keys, Redis, its S3 identity, SMTP; database login "runtime".
path "cyberaudit/data/app" { capabilities = ["read"] }
path "cyberaudit/data/app-gateway" { capabilities = ["read"] }
path "cyberaudit/data/redis" { capabilities = ["read"] }
path "cyberaudit/data/s3/app" { capabilities = ["read"] }
path "cyberaudit/data/smtp" { capabilities = ["read"] }
path "database/static-creds/runtime" { capabilities = ["read"] }
