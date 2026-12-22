#!/bin/sh
# Starts a fake remote site in containers: a vpngw node FAKEDC in tunnels-only
# mode that accepts the gateway as a neighbour and exports network
# 10.4.0.0/16 and the internet (through the container's own NAT), and a host
# behind it with the targets 10.4.0.1 and the excluded 10.4.5.1. The gateway
# connects to it as peer "FAKEDC"; the site's key is kept in test/e2e/.state.
#   fakedc.sh up <gateway-public-key> | down | ip
# Requires the images vpngw:latest and vpngw-testclient.
set -e
NAME=vpngw-fakedc
LAN=vpngw-fakedc-lan
case "$1" in
up)
  [ -n "$2" ] || { echo "usage: $0 up <gateway public key>"; exit 2; }
  "$0" down
  STATE="$(dirname "$0")/.state"; mkdir -p "$STATE"
  [ -s "$STATE/fakedc.key" ] || docker run --rm vpngw:latest genkey > "$STATE/fakedc.key"
  KEY=$(cat "$STATE/fakedc.key")
  # The bridge gateway address is reserved even without an address on the
  # host: keep it off the addresses the hosts use. nat-unprotected: Docker
  # (28+) would otherwise drop packets to these containers that come from
  # other interfaces, such as the gateway's tunnels (it runs on the host).
  docker network create --subnet 10.4.0.0/16 --gateway 10.4.255.254 -o com.docker.network.bridge.inhibit_ipv4=true \
    -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected $LAN >/dev/null
  docker create --rm --name $NAME --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=2 \
    -e PORTAL_HOSTNAME=fakedc.example.com -e NODE_NAME=FAKEDC -e EMERGENCY_USER=admin -e EMERGENCY_PASS=fakedc-admin \
    -e TUNNEL_PRIVATE_KEY="$KEY" -e TUNNEL_LISTEN=0.0.0.0:5555 \
    -e "TUNNEL_EXPORTS=10.4.0.0/16 0.0.0.0/0" -e TUNNEL_PEER_VPNGW_PUBLIC_KEY="$2" vpngw:latest >/dev/null
  docker network connect --ip 10.4.254.1 $LAN $NAME
  docker start $NAME >/dev/null
  # The host behind the site, with a bulk TCP target (MTU checks).
  docker run -d --rm --name $NAME-host --network $LAN --ip 10.4.0.1 --cap-add NET_ADMIN vpngw-testclient >/dev/null
  docker exec $NAME-host sh -c 'ip addr add 10.4.5.1/32 dev eth0 && ip route replace default via 10.4.254.1'
  STATE_ABS=$(cd "$STATE" && pwd)
  CGO_ENABLED=0 go build -C "$(dirname "$0")/fsrv" -o "$STATE_ABS/fsrv" . && docker cp "$STATE_ABS/fsrv" $NAME-host:/fsrv >/dev/null && docker exec -d $NAME-host /fsrv 10.4.0.1:8080
  echo "$KEY" | docker run --rm -i vpngw:latest pubkey
  ;;
down)
  docker stop -t 1 $NAME $NAME-host >/dev/null 2>&1 || true
  docker network rm $LAN >/dev/null 2>&1 || true
  ;;
ip) docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' $NAME ;;
*) echo "usage: $0 up <pubkey>|down|ip"; exit 2 ;;
esac
