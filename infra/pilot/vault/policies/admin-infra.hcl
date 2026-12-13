# Infrastructure administrator (individual account, TOTP MFA at login, token 1 h,
# renewable to 4 h). Operates the platform: application secrets, rotation, AppRole
# secret IDs, certificates, snapshots, revocation.
#
# Deliberately NOT granted (quorum of unseal-key custodians / root only):
#   - policies, AppRole role definitions, auth methods, audit devices, MFA methods,
#     creation of admin accounts (no self-escalation path);
#   - any database credential (separate DBA role, admin-dba.hcl);
#   - destroying secret versions (cyberaudit/destroy) or replacing the PKI CA;
#   - the WORM archive administrator credential (it can change the archive's default
#     retention): only the archive-init job reads it; exports use archive/reader.
path "cyberaudit/data/*" { capabilities = ["create", "read", "update", "list"] }
path "cyberaudit/metadata/*" { capabilities = ["read", "list"] }
path "cyberaudit/delete/*" { capabilities = ["update"] }
path "cyberaudit/undelete/*" { capabilities = ["update"] }
path "cyberaudit/destroy/*" { capabilities = ["deny"] }
path "cyberaudit/data/archive/admin" { capabilities = ["deny"] }
path "cyberaudit/metadata/archive/admin" { capabilities = ["deny"] }
path "cyberaudit/delete/archive/admin" { capabilities = ["deny"] }

path "auth/approle/role/+/role-id" { capabilities = ["read"] }
path "auth/approle/role/+/secret-id" { capabilities = ["update", "list"] }
path "auth/approle/role/+/secret-id/lookup" { capabilities = ["update"] }
path "auth/approle/role/+/secret-id-accessor/destroy" { capabilities = ["update"] }
path "auth/approle/role/+/secret-id-accessor/lookup" { capabilities = ["update"] }
path "auth/approle/role" { capabilities = ["list"] }

path "pki/issue/*" { capabilities = ["update"] }
path "pki/revoke" { capabilities = ["update"] }
path "pki/tidy" { capabilities = ["update"] }
path "pki/roles/*" { capabilities = ["read", "list"] }
path "pki/certs" { capabilities = ["list"] }
path "pki/cert/*" { capabilities = ["read"] }

path "database/rotate-role/*" { capabilities = ["update"] }
path "database/rotate-root/*" { capabilities = ["update"] }
path "database/static-roles/*" { capabilities = ["read", "list"] }
path "database/roles/*" { capabilities = ["read", "list"] }

# Recovery of a lost MFA device of another administrator (docs/OPERATIONS.md §16):
# destroy the old TOTP secret and generate a new one for that entity.
path "identity/mfa/method/totp/admin-generate" { capabilities = ["update"] }
path "identity/mfa/method/totp/admin-destroy" { capabilities = ["update"] }
path "identity/entity/name/*" { capabilities = ["read"] }
path "auth/userpass/users" { capabilities = ["list"] }
path "auth/userpass/users/+/password" { capabilities = ["update"] }
# Revoke an administrator account (deletes the login; tokens revoked by prefix).
path "auth/userpass/users/*" { capabilities = ["read", "delete"] }
path "sys/leases/revoke-prefix/*" { capabilities = ["sudo", "update"] }
path "sys/leases/lookup" { capabilities = ["update"] }
path "auth/token/revoke-accessor" { capabilities = ["update"] }

path "sys/storage/raft/snapshot" { capabilities = ["read"] }
# Sprint 06.4 (R30): read the raft cluster state (peers, autopilot health). Removing a
# peer and restoring a snapshot stay with the break-glass quorum.
path "sys/storage/raft/configuration" { capabilities = ["read"] }
path "sys/storage/raft/autopilot/state" { capabilities = ["read"] }
path "sys/audit" { capabilities = ["read", "sudo"] }
path "sys/seal-status" { capabilities = ["read"] }
# Emergency stop: seal Vault (every service then fails closed at its next start;
# unsealing needs 3 of the 5 custodians).
path "sys/seal" { capabilities = ["update", "sudo"] }
