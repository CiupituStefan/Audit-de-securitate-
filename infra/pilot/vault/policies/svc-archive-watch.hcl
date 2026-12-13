# Sprint 06.4 (R31): archive retention monitor. Its S3 identity can write canary
# objects into the two archive buckets and read them back; it cannot change any lock
# configuration, shorten a retention or delete an object version.
path "cyberaudit/data/archive/watch" { capabilities = ["read"] }
