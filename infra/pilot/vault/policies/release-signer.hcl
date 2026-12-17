# Sprint 06.6 (R46): release signing. The signing key lives in the transit engine and is
# not exportable: the holder of this policy can ask Vault to sign a digest and read the
# public key, nothing else (no key export, rotation, configuration or deletion; those
# paths are root-only, i.e. the break-glass quorum).
path "transit/sign/cyberaudit-release" { capabilities = ["update"] }
path "transit/sign/cyberaudit-release/*" { capabilities = ["update"] }
path "transit/keys/cyberaudit-release" { capabilities = ["read"] }
path "transit/verify/cyberaudit-release" { capabilities = ["update"] }
path "transit/verify/cyberaudit-release/*" { capabilities = ["update"] }
