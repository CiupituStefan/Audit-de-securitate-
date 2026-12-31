#!/bin/sh
# First start only (an empty data directory): the two logins of the backup. The roles of
# the application are created by the db-roles job.
#   cyberaudit_backup      reads everything, writes nothing
#   cyberaudit_basebackup  replication only (the physical base backup)
set -eu
backup=$(tr -d '\n' < /run/secrets/db_backup_password)
base=$(tr -d '\n' < /run/secrets/db_basebackup_password)
# The server does not log the statements of this session: they carry the passwords.
export PGOPTIONS="-c log_statement=none"
psql -v ON_ERROR_STOP=1 --username postgres --dbname cyberaudit -v backup="$backup" -v base="$base" <<'SQL'
CREATE ROLE cyberaudit_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  CONNECTION LIMIT 2 PASSWORD :'backup';
GRANT pg_read_all_data TO cyberaudit_backup;
CREATE ROLE cyberaudit_basebackup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION
  CONNECTION LIMIT 2 PASSWORD :'base';
SQL
