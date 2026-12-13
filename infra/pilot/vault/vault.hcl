# CYBERAUDIT PRO pilot — HashiCorp Vault server, raft node vault-1 (Sprint 06.3, 06.4).
# Integrated storage (raft): snapshots for backup/DR (docs/OPERATIONS.md §15).
# Sprint 06.4 (R30): three raft nodes (vault, vault-2, vault-3), each in its own
# container with its own volume and TLS certificate. A node that starts empty joins
# the cluster through one of these addresses; it is then unsealed with the same key
# shares. Quorum: 2 of 3 nodes. All three still run on the one pilot host, so this
# tolerates the loss of a node, not the loss of the host (docs/VAULT.md).
# Sealed at every start: 3 of 5 unseal key shares, held by separate custodians.
ui = false
disable_mlock = true
cluster_name = "cyberaudit-pilot"
api_addr = "https://172.31.250.10:8200"
cluster_addr = "https://vault:8201"

storage "raft" {
  path    = "/vault/file"
  # Sprint 06.4: production raft timing (the default, 5, is tuned for development and
  # gave a 30 s election after the loss of the active node in the first test).
  performance_multiplier = 1
  node_id = "vault-1"
  retry_join {
    leader_api_addr       = "https://172.31.250.11:8200"
    leader_ca_cert_file   = "/vault/tls/ca.crt"
    leader_tls_servername = "vault"
  }
  retry_join {
    leader_api_addr       = "https://172.31.250.12:8200"
    leader_ca_cert_file   = "/vault/tls/ca.crt"
    leader_tls_servername = "vault"
  }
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
