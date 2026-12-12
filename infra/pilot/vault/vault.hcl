# CYBERAUDIT PRO pilot — HashiCorp Vault server (Sprint 06.3).
# Integrated storage (raft, one node): snapshots for backup/DR (docs/OPERATIONS.md §15).
# Sealed at every start: 3 of 5 unseal key shares, held by separate custodians.
ui = false
disable_mlock = true
cluster_name = "cyberaudit-pilot"
api_addr = "https://vault:8200"
cluster_addr = "https://vault:8201"

storage "raft" {
  path    = "/vault/file"
  node_id = "vault-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/vault/tls/vault.crt"
  tls_key_file    = "/vault/tls/vault.key"
  tls_min_version = "tls12"
  telemetry {
    # /v1/sys/metrics for Prometheus on the internal monitoring network only.
    unauthenticated_metrics_access = true
  }
}

telemetry {
  prometheus_retention_time = "60s"
  disable_hostname          = true
}

# Leases of dynamic credentials stay short; services read static ones at start.
default_lease_ttl = "1h"
max_lease_ttl     = "768h"
