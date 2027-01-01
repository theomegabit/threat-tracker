# Releasing

Images are published only when a version tag in the form `vMAJOR.MINOR.PATCH`
is pushed. Merges to `main` and pull requests never publish an image, and no
release is created automatically.

| Image | Contents |
| --- | --- |
| `ghcr.io/theomegabit/threat-tracker` | web, worker and migrate |
| `ghcr.io/theomegabit/threat-tracker-postgres` | Postgres with the role and access setup |
| `ghcr.io/theomegabit/threat-tracker-egress-proxy` | the egress proxy |

Each is built for `linux/amd64` and `linux/arm64`. `v0.1.0` predates this: it
has only the first image, for `linux/amd64`.

## Cut a release

Start from an up-to-date `main`, then create and push an annotated version tag:

```bash
git tag -a v0.1.0 -m "v0.1.0"
```

```bash
git push origin v0.1.0
```

The tag must point at a commit on `main`, or the publish job fails.

## Published images

Each image is published with both the version and commit SHA as tags. The image
index and each platform image are signed with cosign using keyless signing, and
carry SBOM and provenance attestations.

GHCR creates a new package as private. After the first release that publishes
it, set each new package's visibility to public in its package settings.

CI builds all three for both platforms and fails on a fixable CRITICAL or HIGH
finding, on every run; publishing waits for that.

## Verify a release

Run this for each image, with the release's version:

```bash
cosign verify ghcr.io/theomegabit/threat-tracker:vX.Y.Z --certificate-identity-regexp '^https://github.com/theomegabit/threat-tracker/.github/workflows/ci.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Run published images

By default Compose builds the images from your checkout. To run a release
instead, check out its tag and add these two lines to `.env` next to
`compose.yaml` (the file is git-ignored):

```
COMPOSE_FILE=compose.yaml:compose.release.yaml
TT_VERSION=vX.Y.Z
```

Then run `make up` as usual: nothing is built and the images are pulled. Keep
`TT_VERSION` equal to the checked-out tag, because the Compose file and the
images belong together. Remove the two lines to build locally again. This needs
a release that published all three images, so not `v0.1.0`.
