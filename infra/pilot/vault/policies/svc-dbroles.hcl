# Role bootstrap job: a temporary administrator (dynamic, 15 minutes, then dropped).
path "cyberaudit/data/app" { capabilities = ["read"] }
path "cyberaudit/data/app-gateway" { capabilities = ["read"] }
path "cyberaudit/data/redis" { capabilities = ["read"] }
path "cyberaudit/data/s3/app" { capabilities = ["read"] }
path "database/creds/bootstrap" { capabilities = ["read"] }
