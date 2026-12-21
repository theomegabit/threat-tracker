# Built with the repository root as the build context (see compose.yaml), so the
# config validator below can use the application's own config package.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# Go build tags for ttproxy. Empty for every real image; only the egress
# end-to-end suite sets them (brokenip, brokendecide, brokencanon, ...) to build a
# deliberately broken proxy for its negative proofs.
ARG PROXY_TAGS=
# Go build tags for ttconfigcheck. Empty for every real image; only the suite
# sets killonce, a test build whose first check of a restrictive file kills it.
ARG CHECK_TAGS=
WORKDIR /src
RUN apk add --no-cache git \
    && git clone https://github.com/stripe/smokescreen.git . \
    && git checkout --detach b464c02dc079a541730affa3912dc1252618478f \
    && test "$(git describe --tags --exact-match HEAD)" = v1.0.1

# ttproxy is built inside the Smokescreen checkout so it uses that module's
# vendored, hash-pinned dependencies and nothing is downloaded.
COPY deploy/smokescreen/ttproxy/*.go /src/cmd/ttproxy/
RUN CGO_ENABLED=0 go vet -tags "${PROXY_TAGS}" ./cmd/ttproxy \
    && CGO_ENABLED=0 go build -trimpath -tags "${PROXY_TAGS}" -ldflags="-s -w" -o /out/ttproxy ./cmd/ttproxy

COPY deploy/smokescreen/check/main.go /check/main.go
COPY deploy/smokescreen/check/go.mod /check/go.mod
RUN cd /check && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tcpcheck .

# ttconfigcheck is the application's own configuration validator (the same
# config.CheckRaw the web and worker use). The proxy runs it on every config
# change, so it never acts on a file the application would refuse.
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ttconfigcheck ./cmd/ttconfigcheck
COPY internal/config ./internal/config
COPY internal/jsonpath ./internal/jsonpath
RUN CGO_ENABLED=0 go build -trimpath -tags "${CHECK_TAGS}" -ldflags="-s -w" -o /out/ttconfigcheck ./cmd/ttconfigcheck

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build --chown=65532:65532 /out/ttproxy /ttproxy
COPY --from=build --chown=65532:65532 /out/tcpcheck /tcpcheck
COPY --from=build --chown=65532:65532 /out/ttconfigcheck /ttconfigcheck
USER 65532:65532
EXPOSE 4750
ENTRYPOINT ["/ttproxy"]
