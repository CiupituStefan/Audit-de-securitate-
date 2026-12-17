#!/bin/sh
# First initialisation only (a new cluster, e.g. disaster recovery on new
# infrastructure). Creates the roles that are not application roles:
#   cyberaudit_backup   reads everything, writes nothing (pg_read_all_data); no other
#                       attribute (db-roles-bootstrap refuses it otherwise, R27)
#   cyberaudit_basebackup  REPLICATION only, no database privilege: the physical base
#                       backup of the backup job (Sprint 06.5, point-in-time recovery);
#                       pg_hba.conf admits it only to the replication protocol
#   cyberaudit_monitor  statistics only (pg_monitor), for the metrics exporter
#   vault_root          the login of Vault's database secrets engine; its initial
#                       password comes from Vault (rendered on tmpfs by the secrets
#                       agent) and Vault rotates it at once (vaultctl.py db), so
#                       afterwards only Vault knows it. pg_hba.conf admits it only
#                       from Vault's address.
# Login passwords of the backup, basebackup and monitor roles are set by Vault (static roles).
set -eu
pw=$(tr -d '\n' < /run/pg/vault_root_password)
psql -v ON_ERROR_STOP=1 --username postgres --dbname cyberaudit -v pw="$pw" <<'SQL'
CREATE ROLE cyberaudit_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  CONNECTION LIMIT 2;
GRANT pg_read_all_data TO cyberaudit_backup;
CREATE ROLE cyberaudit_basebackup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION
  CONNECTION LIMIT 2;
CREATE ROLE cyberaudit_monitor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  CONNECTION LIMIT 3;
GRANT pg_monitor TO cyberaudit_monitor;
GRANT CONNECT ON DATABASE cyberaudit TO cyberaudit_monitor;
CREATE ROLE vault_root LOGIN SUPERUSER CONNECTION LIMIT 5 PASSWORD :'pw';
SQL
