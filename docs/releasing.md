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

The tag must be `vMAJOR.MINOR.PATCH` and point at a commit on `main`, or the
publish job fails.

## Published images

Each image is published with both the version and commit SHA as tags. The image
index and each platform image are signed with cosign using keyless signing, and
carry SBOM and provenance attestations.

GHCR creates a new package as private. After the first release that publishes
it, set each new package's visibility to public in its package settings.

On every run CI builds each image once for both platforms and fails on a fixable
CRITICAL or HIGH finding. A release copies that same scanned image index to
GHCR, without rebuilding, and signs it.

## Verify a release

Run this for each image. Replace both `vX.Y.Z` with the release you want: the
identity names that tag's workflow run, so an image from another release fails.

```bash
cosign verify ghcr.io/theomegabit/threat-tracker:vX.Y.Z --certificate-identity https://github.com/theomegabit/threat-tracker/.github/workflows/ci.yml@refs/tags/vX.Y.Z --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Run published images

By default Compose builds the images from your checkout. To run a release
instead, check out its tag and add these two lines to `.env` next to
`compose.yaml` (the file is git-ignored):

```
COMPOSE_FILE=compose.yaml:compose.release.yaml
TT_VERSION=vX.Y.Z
```

Then run `make up` as usual: nothing is built and the images are pulled.
`TT_VERSION` must be the tag of your checkout, because the Compose file and the
images belong together: `make up`, `make unlock` and `make rotate-key` stop
before starting anything if it is not a `vMAJOR.MINOR.PATCH` version or the
checkout does not carry that tag (so use a git clone, not a source archive).
Running `docker compose up` yourself skips this check. Remove the two lines to build locally again. This needs
a release that published all three images, so not `v0.1.0`.

## PostgreSQL upgrades and collations

A new release can carry a newer base image for PostgreSQL, with newer libraries.
Your data volume is kept. CI starts a database from the previous base on the new
image and checks its indexes (`make postgres-upgrade-e2e` does it locally).

ThreatTracker itself uses only the database's default collation. If you added
your own objects with ICU or other custom collations, a newer library can change
how text sorts, and indexes on those columns must be rebuilt. Find changed
collations, rebuild what uses them, and only then record the new version
([PostgreSQL guidance](https://www.postgresql.org/docs/17/sql-altercollation.html)):

```sql
SELECT collname FROM pg_collation
WHERE collversion IS DISTINCT FROM pg_collation_actual_version(oid);
REINDEX DATABASE threattracker;
ALTER COLLATION "name-from-the-first-query" REFRESH VERSION;
```

Refreshing the version without rebuilding only hides the warning.
