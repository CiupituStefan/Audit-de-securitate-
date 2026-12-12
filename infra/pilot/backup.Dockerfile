# Backup job image: PostgreSQL 16 client tools (same major as the server) + bash/openssl.
FROM postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6
RUN apk add --no-cache bash openssl coreutils findutils python3
