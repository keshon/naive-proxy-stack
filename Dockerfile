ARG CADDY_VERSION=2.11.9
FROM caddy:${CADDY_VERSION}-builder-alpine AS builder
ARG CADDY_VERSION
ARG FORWARDPROXY_REF=e747854e78743dba85c039b38ed185fb11d93667
RUN xcaddy build v${CADDY_VERSION} \
    --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@${FORWARDPROXY_REF}

FROM golang:1.26-alpine AS auth-builder
WORKDIR /src
COPY go.mod ./
COPY cmd/authorizer ./cmd/authorizer
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -o /naive-auth ./cmd/authorizer

FROM alpine:3.24 AS auth
COPY --from=auth-builder /naive-auth /usr/local/bin/naive-auth
ENTRYPOINT ["/usr/local/bin/naive-auth"]

FROM golang:1.26-alpine AS route-relay-builder
WORKDIR /src
COPY go.mod ./
COPY cmd/route-relay ./cmd/route-relay
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -o /route-relay ./cmd/route-relay

FROM alpine:3.24 AS route-relay
RUN apk add --no-cache ca-certificates
COPY --from=route-relay-builder /route-relay /usr/local/bin/route-relay
ENTRYPOINT ["/usr/local/bin/route-relay"]

FROM caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
