# Built with the repository root as the build context (see compose.yaml), so the
# config validator below can use the application's own config package.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# Go build tags for ttproxy. Empty for every real image; only the egress
# end-to-end suite sets them (brokenip, brokendecide, brokencanon, ...) to build a
# deliberately broken proxy for its negative proofs.
ARG PROXY_TAGS=
# Go build tags for ttconfigcheck. Empty for every real image; only the suite
# sets killonce, a test build whose first check of a restrictive file kills it.
ARG CHECK_TAGS=
# Set by BuildKit: this stage runs on the build host and cross-compiles.
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /src
RUN apk add --no-cache git \
    && git clone https://github.com/stripe/smokescreen.git . \
    && git checkout --detach b464c02dc079a541730affa3912dc1252618478f \
    && test "$(git describe --tags --exact-match HEAD)" = v1.0.1

# v1.0.1 vendors golang.org/x/net v0.62.0, which has a HIGH vulnerability
# (CVE-2026-97044). Move it to the fixed release and vendor again. The hashes
# pin the resulting module files, and go.sum pins the content of every module,
# so a different resolution or download fails the build. Drop this when the
# Smokescreen pin carries the fix.
RUN GOOS= GOARCH= go get golang.org/x/net@v0.64.0 \
    && GOOS= GOARCH= go mod vendor \
    && go mod verify \
    && printf '%s  %s\n' \
      7b5be34a936779fe7695131d350d9ac39333977fc5fee18ed60a2a0404dd3123 go.mod \
      584f5bb138a01af8463fd43cab92d0b81907f4443ab6f38b854788c3396028e6 go.sum \
      | sha256sum -c -

# ttproxy is built inside the Smokescreen checkout so it uses that module's
# vendored, hash-pinned dependencies and nothing is downloaded.
COPY deploy/smokescreen/ttproxy/*.go /src/cmd/ttproxy/
RUN go vet -tags "${PROXY_TAGS}" ./cmd/ttproxy \
    && go build -trimpath -tags "${PROXY_TAGS}" -ldflags="-s -w" -o /out/ttproxy ./cmd/ttproxy

COPY deploy/smokescreen/check/main.go /check/main.go
COPY deploy/smokescreen/check/go.mod /check/go.mod
RUN cd /check && go build -trimpath -ldflags="-s -w" -o /out/tcpcheck .

# ttconfigcheck is the application's own configuration validator (the same
# config.CheckRaw the web and worker use). The proxy runs it on every config
# change, so it never acts on a file the application would refuse.
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ttconfigcheck ./cmd/ttconfigcheck
COPY internal/config ./internal/config
COPY internal/jsonpath ./internal/jsonpath
RUN go build -trimpath -tags "${CHECK_TAGS}" -ldflags="-s -w" -o /out/ttconfigcheck ./cmd/ttconfigcheck

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.source="https://github.com/theomegabit/threat-tracker" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="threattracker-egress-proxy"
COPY --from=build --chown=65532:65532 /out/ttproxy /ttproxy
# Smokescreen is MIT licensed: its notice travels with the binary built from it.
COPY --from=build /src/LICENSE* /usr/share/doc/threattracker/smokescreen/
COPY --from=build --chown=65532:65532 /out/tcpcheck /tcpcheck
COPY --from=build --chown=65532:65532 /out/ttconfigcheck /ttconfigcheck
USER 65532:65532
EXPOSE 4750
ENTRYPOINT ["/ttproxy"]
