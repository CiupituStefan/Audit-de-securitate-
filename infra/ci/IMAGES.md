# Container images used by CI, pinned by digest (Sprint 06.2)

A digest is the SHA-256 of the image manifest: an image pulled by digest has exactly
this content, whichever registry serves it. The digests below were read on 2026-12-11
from the publisher's own registry (`docker buildx imagetools inspect <repo>:<tag>`),
then checked to be served identically by `mirror.gcr.io`, Google's official
Docker Hub mirror. That mirror is the only fallback, and only for Docker Hub images.

| Image | Tag | Digest (multi-arch index) | Source registry | Fallback |
|---|---|---|---|---|
| `postgres` | `16-alpine` | `sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6` | docker.io (official image) | GitHub service container: GitHub retries the pull itself |
| `clamav/clamav` | `1.4` | `sha256:918b668d446b43590ab99ed418b987b38dd8785a938a8d6e15f6836961458a83` | docker.io (Cisco Talos) | as above |
| `chrislusf/seaweedfs` | `4.57` | `sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f` | docker.io | `mirror.gcr.io`, through `pull-pinned.sh` |
| `hashicorp/vault` | `1.21` (1.21.4) | `sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569` | docker.io (HashiCorp), read 2026-12-12 | `mirror.gcr.io`, through `pull-pinned.sh` |
| `quay.io/keycloak/keycloak` | `26.8.4` | `sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` | quay.io (the Keycloak project), read 2026-12-27 | none |
| `ghcr.io/zaproxy/zaproxy` | `2.17.1` | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | ghcr.io (the ZAP project) | none |

To move to a new tag:

1. Read the digest from the publisher's registry.
2. Check the release notes.
3. Update this table and `.github/workflows/ci.yml` together.

Never take a digest from a mirror.
