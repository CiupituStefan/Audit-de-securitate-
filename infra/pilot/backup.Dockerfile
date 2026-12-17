# Backup job image: PostgreSQL 16 client tools (same major as the server) + bash/openssl.
FROM postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6 AS runtime
# gosu (a Go binary shipped by the base image for its entrypoint) is removed: the job runs
# as uid 1000 from compose and never switches user, and the binary carried fixable
# CRITICAL/HIGH Go stdlib findings in the R40 scan gate.
RUN apk upgrade --no-cache && apk add --no-cache bash openssl coreutils findutils python3 py3-boto3 \
    && rm -f /usr/local/bin/gosu
# Mount point owned by the job's uid (1000, see compose.yml): a new named volume takes
# this ownership, so the job never needs root.
RUN mkdir -p /backups && chown 1000:1000 /backups && chmod 700 /backups
