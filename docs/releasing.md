# Releasing

Images are published to `ghcr.io/theomegabit/threat-tracker` only when a
version tag in the form `vMAJOR.MINOR.PATCH` is pushed. Merges to `main` never
publish an image, and no release is created automatically.

## Cut a release

Start from an up-to-date `main`, then create and push an annotated version tag:

```bash
git tag -a v0.1.0 -m "v0.1.0"
```

```bash
git push origin v0.1.0
```

The tag must point at a commit on `main`, or the publish job fails.

## Published image

The image is published with both the version and commit SHA as tags. It is
signed with cosign using keyless signing and includes SBOM and provenance
attestations.

## Verify a release

```bash
cosign verify ghcr.io/theomegabit/threat-tracker:v0.1.0 --certificate-identity-regexp '^https://github.com/theomegabit/threat-tracker/.github/workflows/ci.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
