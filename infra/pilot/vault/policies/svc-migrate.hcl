# Migrations: database login "migrator" (SET ROLE owner); no SMTP.
path "cyberaudit/data/app" { capabilities = ["read"] }
path "cyberaudit/data/app-gateway" { capabilities = ["read"] }
path "cyberaudit/data/redis" { capabilities = ["read"] }
path "cyberaudit/data/s3/app" { capabilities = ["read"] }
path "database/static-creds/migrator" { capabilities = ["read"] }
