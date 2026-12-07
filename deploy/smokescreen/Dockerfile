FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
RUN apk add --no-cache git \
    && git clone https://github.com/stripe/smokescreen.git . \
    && git checkout --detach b464c02dc079a541730affa3912dc1252618478f \
    && test "$(git describe --tags --exact-match HEAD)" = v1.0.1 \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/smokescreen .

COPY check/main.go /check/main.go
COPY check/go.mod /check/go.mod
RUN cd /check && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tcpcheck .

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build --chown=65532:65532 /out/smokescreen /smokescreen
COPY --from=build --chown=65532:65532 /out/tcpcheck /tcpcheck
USER 65532:65532
EXPOSE 4750
ENTRYPOINT ["/smokescreen"]
