# syntax=docker/dockerfile:1
# VPN client installers for the portal (/usr/share/vpngw/clients):
# CLIENTS=true copies the clients/ directory (info.txt and the installers it
# lists); false builds without them and the portal shows no client downloads.
FROM debian:13-slim AS clients
ARG CLIENTS=false
COPY clients /src
RUN mkdir /out && case "$CLIENTS" in \
      true|include) cp -a /src/. /out/ ;; \
      false|none) ;; \
      *) echo "CLIENTS must be true or false, not '$CLIENTS'" >&2; exit 1 ;; \
    esac

# The web UI (web/): vite writes it into internal/ui/dist, embedded below.
FROM node:24-trixie-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p ../internal/ui && npm run build

FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY templates ./templates
COPY --from=web /src/internal/ui/dist ./internal/ui/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/vpngw ./cmd/vpngw

FROM debian:13-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ocserv openvpn \
      strongswan-charon strongswan-swanctl libstrongswan-standard-plugins libstrongswan-extra-plugins libcharon-extra-plugins \
      nftables iptables iproute2 tini ca-certificates procps \
      conntrack tcpdump \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ocserv/ocserv.conf \
 # ssl-cert (an ocserv dependency) generates a snakeoil key at install time:
 # unused, and it would be the same key in every copy of the image.
 && rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem
# Diagnostics, for clusters that forbid debug containers. A layer of its own:
# a change here does not reinstall the VPN servers above.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iputils-ping iputils-tracepath traceroute mtr-tiny \
      bind9-dnsutils curl netcat-openbsd iperf3 ethtool \
 && rm -rf /var/lib/apt/lists/*
COPY --from=clients /out /usr/share/vpngw/clients
COPY --from=build /out/vpngw /usr/local/bin/vpngw
VOLUME ["/data"]
EXPOSE 80/tcp 443/tcp 443/udp 1194/udp 500/udp 4500/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/usr/local/bin/vpngw", "healthcheck"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/vpngw"]
