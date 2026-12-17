#!/bin/sh
# CYBERAUDIT PRO pilot - PostgreSQL archive_command (Sprint 06.5, R8 continuous archiving).
#   archive_command = '/etc/cyberaudit/archive_wal.sh %p %f'
# Copies one completed WAL file (segment, .history, .backup) into the archive volume
# (a volume separate from the data directory), atomically and durably. Never
# overwrites: an existing file with the same content is a success (a retry after a
# crash), a different one is a failure (PostgreSQL keeps the WAL and retries; the
# WalArchiveFailing alert fires). The WAL shipper encrypts the file and copies it to
# the WORM archive, then moves it from pending/ to shipped/.
set -eu
src=$1
name=$2
case "$name" in */* | .* | '') echo "archive_wal: unexpected file name" >&2; exit 2 ;; esac
for d in /wal-archive/pending /wal-archive/shipped; do
  if [ -f "$d/$name" ]; then
    cmp -s "$src" "$d/$name" && exit 0
    echo "archive_wal: $name already archived with different content" >&2
    exit 1
  fi
done
tmp="/wal-archive/pending/.$name.tmp"
cp "$src" "$tmp"
sync "$tmp"
mv "$tmp" "/wal-archive/pending/$name"
sync /wal-archive/pending
