#!/bin/sh
# Shared Docker networks of the pilot, created once on the host (Sprint 06.3).
#   cyberaudit-secrets       internal; Vault (172.31.250.10) and its clients at fixed
#                            addresses (AppRole secret IDs are bound to them)
#   cyberaudit-archive-link  internal; the separate archive project (WORM object
#                            store) and its writers (log pipeline, backup job)
# External to the Compose projects so that the archive project and a recovery project
# (disaster-recovery drill) can attach to them.
set -eu
docker network inspect cyberaudit-secrets >/dev/null 2>&1 ||
  docker network create --internal --subnet 172.31.250.0/24 --gateway 172.31.250.1 --ip-range 172.31.250.128/25 cyberaudit-secrets
docker network inspect cyberaudit-archive-link >/dev/null 2>&1 ||
  docker network create --internal --subnet 172.31.252.0/24 --gateway 172.31.252.1 --ip-range 172.31.252.128/25 cyberaudit-archive-link
