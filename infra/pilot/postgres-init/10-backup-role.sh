#!/bin/sh
# First initialisation only: the backup role reads everything and writes nothing
# (pg_read_all_data); it cannot log in to change data, own objects or create roles.
set -eu
pw=$(tr -d '\n' < /run/secrets/db_backup_password_pg)
psql -v ON_ERROR_STOP=1 --username postgres --dbname cyberaudit -v pw="$pw" <<'SQL'
CREATE ROLE cyberaudit_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  CONNECTION LIMIT 2 PASSWORD :'pw';
GRANT pg_read_all_data TO cyberaudit_backup;
SQL
