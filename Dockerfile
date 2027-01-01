# syntax=docker/dockerfile:1

# ThreatTracker image, built in three stages:
#   1. web-build   node:<Active LTS>-alpine   builds the Vite/React front end into web/dist
#   2. go-build    golang:1.27-alpine         embeds web/dist and links one static binary
#   3. final       distroless/static:nonroot  runs that binary
#
# The final image is distroless: it has no shell, no package manager and no
# libc (the binary is built with CGO_ENABLED=0), so `docker exec ... sh` will
# not work and there is no HEALTHCHECK here -- Compose defines the health check
# (it runs the binary's own `healthcheck` subcommand). Debug with
# `docker run --entrypoint /threattracker <image> version`, or a debug image.
#
# Every FROM is pinned to a multi-arch index digest (linux/amd64 + linux/arm64
# are present in all three). To refresh a pin:
#   docker buildx imagetools inspect node:26-alpine
# or the registry manifest call:
#   curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#     https://gcr.io/v2/distroless/static/manifests/nonroot

# ---------------------------------------------------------------------------
# Stage 1: build the front end. `npm run build` writes web/dist, which the Go
# stage embeds; web/dist is git-ignored, so it must be produced here.
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web-build

WORKDIR /src/web

# Manifest + lockfile first, so editing sources does not reinstall dependencies.
COPY web/package.json web/package-lock.json ./
RUN npm ci

# Empty for every real image. Only the item end-to-end suite sets it (to 1), which
# compiles in a few deliberately broken front-end behaviours for its negative proofs.
ARG VITE_TT_BREAK=
COPY web/ ./
RUN VITE_TT_BREAK="$VITE_TT_BREAK" npm run build

# ---------------------------------------------------------------------------
# Stage 2: build the Go binary with the front end embedded.
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-build

# Stamped into the binary via -ldflags -X main.version (see `threattracker version`).
ARG VERSION=dev
# Go build tags. Empty for every real image; only the sealed-values end-to-end
# suite sets it (to "e2e") to compile in its digest logging.
ARG GO_TAGS=
# Set by BuildKit: the platform being built for. The stage itself runs on the
# build host and cross-compiles, so no emulation is needed.
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Module graph first, so editing sources does not redownload modules. go.sum
# arrives with the source copy below (go mod download works from go.mod alone
# and records any hash that go.sum does not have yet).
COPY go.mod ./
RUN go mod download

COPY . .

# Take the built assets from stage 1. .dockerignore excludes any local web/dist,
# so a stale build cannot be picked up by mistake.
COPY --from=web-build /src/web/dist ./web/dist

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -tags "${GO_TAGS}" -ldflags "-s -w -X main.version=${VERSION}" -o /out/threattracker ./cmd/threattracker

# ---------------------------------------------------------------------------
# Stage 3: runtime. Only the binary and the data notices are added to the distroless base.
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.source="https://github.com/theomegabit/threat-tracker" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="threattracker"

COPY --from=go-build /out/threattracker /threattracker

# The licence notices of the bundled reference data (MITRE ATT&CK, MISP galaxy,
# Public Suffix List) travel with the data. The image has no shell; read it with
# `docker cp <container>:/usr/share/doc/threattracker/refdata-NOTICE.txt -`.
COPY --from=go-build /src/internal/extract/data/NOTICE.txt /usr/share/doc/threattracker/refdata-NOTICE.txt

# nonroot in the distroless password file.
USER 65532:65532

EXPOSE 8443

ENTRYPOINT ["/threattracker"]
CMD ["web"]
