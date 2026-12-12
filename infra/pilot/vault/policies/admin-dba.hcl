# PostgreSQL administrator (individual account, TOTP MFA at login): only temporary,
# individually named database roles (1 hour, at most 4), dropped when they expire.
path "database/creds/dba" { capabilities = ["read"] }
path "sys/leases/renew" { capabilities = ["update"] }
