#!/bin/sh
# CYBERAUDIT PRO pilot - PostgreSQL start (Sprint 06.5, R8 continuous archiving).
# Runs as root before the image's entrypoint: prepares the WAL archive volume (owned by
# the postgres user; the WAL shipper runs with the same uid), then hands over.
set -eu
install -d -o postgres -g postgres -m 0700 /wal-archive /wal-archive/pending /wal-archive/shipped
exec docker-entrypoint.sh "$@"
