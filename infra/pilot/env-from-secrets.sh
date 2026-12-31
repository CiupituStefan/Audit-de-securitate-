#!/bin/sh
# Pilot entrypoint: reads the secret files mounted under /run/secrets into the CA_*
# variables of this process only, then runs the command. Secrets never appear in the
# compose file, the image, `docker inspect` or a command line.
#   PILOT_DB_ROLE   runtime | worker | migrator   (which database login to use)
set -eu
s() { tr -d '\n' < "/run/secrets/$1"; }
role=${PILOT_DB_ROLE:-runtime}
db=${PILOT_DB_NAME:-cyberaudit}
export CA_DATABASE_URL="postgresql+psycopg://cyberaudit_${role}:$(s "db_${role}_password")@postgres:5432/${db}"
export CA_REDIS_URL="redis://:$(s redis_password_app)@redis:6379/0"
export CA_ENCRYPTION_KEY="$(s ca_encryption_key)"
export CA_STORAGE_ENCRYPTION_KEY="$(s ca_storage_encryption_key)"
# Earlier keys of the stored files, only while files still need them (OPERATIONS.md §43).
if [ -f /run/secrets/ca_storage_previous_keys ]; then
  export CA_STORAGE_PREVIOUS_KEYS="$(s ca_storage_previous_keys)"
fi
export CA_S3_ACCESS_KEY="$(s s3_access_key)" CA_S3_SECRET_KEY="$(s s3_secret_key)"
export CA_TASK_SIGNING_KEY="$(s task_signing_key)"
export CA_AGENT_CA_KEY="$(cat /run/secrets/agent_ca_key)"
export CA_AGENT_CA_CERTIFICATE="$(cat /run/secrets/agent_ca_cert)"
export CA_AGENT_GATEWAY_SECRET="$(s agent_gateway_secret)"
if [ -f /run/secrets/pg_admin_password_bootstrap ]; then
  # db-roles job only: the administrator (break-glass) credential, never in API/worker.
  export CA_DB_ADMIN_URL="postgresql+psycopg://postgres:$(s pg_admin_password_bootstrap)@postgres:5432/${db}"
  export CA_DB_MIGRATOR_PASSWORD_FILE=/run/secrets/db_migrator_password
  export CA_DB_RUNTIME_PASSWORD_FILE=/run/secrets/db_runtime_password
  export CA_DB_WORKER_PASSWORD_FILE=/run/secrets/db_worker_password
fi
exec "$@"
