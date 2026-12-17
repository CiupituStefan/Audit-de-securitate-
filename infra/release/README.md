# Release promotion and deployment gate (Sprint 06.6, R45)

| File | Role |
|---|---|
| `promote.sh ARTIFACT_DIR` | re-checks the CI release artifact, pushes by digest, signs with the Vault transit key, attaches SBOM + release-gate attestations, writes `releases/<tag>.json` |
| `verify_deploy.sh MANIFEST [--write-env FILE]` | the deploy gate: digest pin, trusted signature, attestations, commit, revocation, image ID; fails closed (exit 4) |
| `trusted-keys/*.pub` | public keys of the trusted release keys (removing one revokes every release it signed) |
| `revoked-digests.txt` | digests that must never be deployed |
| `releases/*.json` | promoted releases (what the gate deploys and what a rollback re-deploys) |
| `release_test.sh` | acceptance test (15 cases, `docs/evidence/sprint-06-6/r46-release-test.json`) |

Procedures: `docs/OPERATIONS.md` §25.2.
