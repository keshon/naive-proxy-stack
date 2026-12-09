ARG CADDY_VERSION=2.11.9
FROM caddy:${CADDY_VERSION}-builder-alpine AS builder
ARG CADDY_VERSION
ARG FORWARDPROXY_REF=e747854e78743dba85c039b38ed185fb11d93667
RUN xcaddy build v${CADDY_VERSION} \
    --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@${FORWARDPROXY_REF}

FROM golang:1.26-alpine AS auth-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/authorizer ./cmd/authorizer
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
RUN CGO_ENABLED=0 go build -trimpath -o /naive-auth ./cmd/authorizer

FROM alpine:3.24 AS auth
COPY --from=auth-builder /naive-auth /usr/local/bin/naive-auth
ENTRYPOINT ["/usr/local/bin/naive-auth"]

FROM golang:1.26-alpine AS route-relay-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/route-relay ./cmd/route-relay
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
RUN CGO_ENABLED=0 go build -trimpath -o /route-relay ./cmd/route-relay

FROM alpine:3.24 AS route-relay
RUN apk add --no-cache ca-certificates
COPY --from=route-relay-builder /route-relay /usr/local/bin/route-relay
ENTRYPOINT ["/usr/local/bin/route-relay"]

FROM golang:1.26-alpine AS panel-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/panel ./cmd/panel
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
RUN CGO_ENABLED=0 go build -trimpath -o /naive-panel ./cmd/panel

FROM alpine:3.24 AS panel
RUN apk add --no-cache ca-certificates
WORKDIR /stack
COPY --from=panel-builder /naive-panel /usr/local/bin/naive-panel
COPY ctl ./ctl
COPY lib ./lib
ENTRYPOINT ["/usr/local/bin/naive-panel"]

FROM golang:1.26-alpine AS exit-lab-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/exit-lab ./cmd/exit-lab
RUN CGO_ENABLED=0 go build -trimpath -o /exit-lab ./cmd/exit-lab

FROM alpine:3.24 AS exit-lab
COPY --from=exit-lab-builder /exit-lab /usr/local/bin/exit-lab
ENTRYPOINT ["/usr/local/bin/exit-lab"]

FROM golang:1.26-alpine AS exit-node-builder
WORKDIR /src
COPY apps/go.mod apps/go.sum ./
COPY apps/cmd/exit-node ./cmd/exit-node
COPY apps/internal/nodepolicy ./internal/nodepolicy
COPY apps/internal/exit ./internal/exit
RUN CGO_ENABLED=0 go build -trimpath -o /exit-node ./cmd/exit-node

FROM alpine:3.24 AS exit-node
RUN apk add --no-cache ca-certificates
COPY --from=exit-node-builder /exit-node /usr/local/bin/exit-node
COPY LICENSE NOTICE licenses/GPL-3.0.txt licenses/sing-anytls.txt /usr/local/share/licenses/exit-node/
ENTRYPOINT ["/usr/local/bin/exit-node"]

FROM ghcr.io/xtls/xray-core:26.11.9 AS xray
FROM exit-node AS managed-exit
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray

FROM caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
