# Worker and beat: like the API, with the database login "worker".
path "cyberaudit/data/app" { capabilities = ["read"] }
path "cyberaudit/data/app-gateway" { capabilities = ["read"] }
path "cyberaudit/data/redis" { capabilities = ["read"] }
path "cyberaudit/data/s3/app" { capabilities = ["read"] }
path "cyberaudit/data/smtp" { capabilities = ["read"] }
path "database/static-creds/worker" { capabilities = ["read"] }
