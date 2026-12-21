#!/bin/sh
# Three nodes of a mesh in containers (each vpngw in tunnels-only mode in its
# own network namespace):
#   site A — exports its network 10.66.0.0/24 and 10.88.0.0/24 (its "internet",
#            where site.test lives) and is an internet exit; its LAN
#            10.66.0.0/23 also has 10.66.1.10, which it does not export
#   site B — exports 10.77.0.0/24 and is the gateway of its hosts there: they
#            reach A's networks and A's internet (TUNNEL_TRANSIT_GATEWAY),
#            and site.test through the domain proxy
#   site C — a node in between with links to A and B, exporting nothing
# B learns what A offers from A itself (records) and links to A directly
# (two addresses, the first dead) and to C. Then: an unknown site is refused
# with its key; when the direct link B–A is cut, B reaches A through C and
# back once it returns; a link that stops answering is dropped by its
# probes; a path that loses IP fragments makes B lower the tunnel MTU.
# Requires the image vpngw:latest and vpngw-testclient (test/e2e/client).
set -u
P=vpngw-sites
fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

cleanup() {
  docker stop -t 1 $P-a $P-b $P-c $P-d $P-host-b $P-target $P-closed $P-inet >/dev/null 2>&1
  for n in wan lan-a lan-b net-x; do docker network rm $P-$n >/dev/null 2>&1; done
}
cleanup
# The path between the sites is narrower (MTU 1300) than TUNNEL_MTU + 52
# (1312): the tunnel's outer packets must be fragmented, not lost.
docker network create --subnet 172.31.240.0/24 -o com.docker.network.driver.mtu=1300 $P-wan >/dev/null
# LANs without an address on the host: only the site nodes route into them.
docker network create --subnet 10.66.0.0/23 -o com.docker.network.bridge.inhibit_ipv4=true $P-lan-a >/dev/null
docker network create --subnet 10.77.0.0/24 -o com.docker.network.bridge.inhibit_ipv4=true $P-lan-b >/dev/null
# "Internet" of site A: a network only site A is connected to.
docker network create --subnet 10.88.0.0/24 -o com.docker.network.bridge.inhibit_ipv4=true $P-net-x >/dev/null

KEY_A=$(docker run --rm vpngw:latest genkey)
KEY_B=$(docker run --rm vpngw:latest genkey)
KEY_C=$(docker run --rm vpngw:latest genkey)
KEY_D=$(docker run --rm vpngw:latest genkey)
PUB_A=$(echo "$KEY_A" | docker run --rm -i vpngw:latest pubkey)
PUB_B=$(echo "$KEY_B" | docker run --rm -i vpngw:latest pubkey)
PUB_C=$(echo "$KEY_C" | docker run --rm -i vpngw:latest pubkey)
PUB_D=$(echo "$KEY_D" | docker run --rm -i vpngw:latest pubkey)
PSK=sites-test-psk

node() { # name ip lan lan-ip env... (lan "-": none)
  name=$1 ip=$2 lan=$3 lanip=$4; shift 4
  docker create --rm --name $P-$name --network $P-wan --ip $ip --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=2 \
    -e PORTAL_HOSTNAME=$name.example.com -e EMERGENCY_USER=admin -e EMERGENCY_PASS=admin-pass -e DATA_DIR=/tmp/data \
    -e TUNNEL_PSK=$PSK -e TUNNEL_MTU=1260 "$@" vpngw:latest >/dev/null
  [ "$lan" = - ] || docker network connect --ip $lanip $P-$lan $P-$name
  docker start $P-$name >/dev/null
}

# Site A: B and C connect to it; it offers its network, its "internet" and
# the internet; its hosts reach B's network.
node a 172.31.240.10 lan-a 10.66.0.2 \
  -e NODE_NAME=SITEA -e TUNNEL_PRIVATE_KEY=$KEY_A -e TUNNEL_LISTEN=0.0.0.0:444 -e TUNNEL_TRANSIT_SOURCES=10.66.0.0/24 \
  -e "TUNNEL_EXPORTS=10.66.0.0/24 10.88.0.0/24 0.0.0.0/0" \
  -e TUNNEL_PEER_SITEB_PUBLIC_KEY=$PUB_B -e TUNNEL_PEER_SITEC_PUBLIC_KEY=$PUB_C
# Site B: gateway for its hosts; links to A (first address dead) and C.
node b 172.31.240.20 lan-b 10.77.0.2 \
  -e NODE_NAME=SITEB -e TUNNEL_PRIVATE_KEY=$KEY_B -e TUNNEL_TRANSIT_SOURCES=10.77.0.0/24 -e TUNNEL_TRANSIT_GATEWAY=SITEA \
  -e TUNNEL_EXPORTS=10.77.0.0/24 \
  -e TUNNEL_PEER_SITEA_PUBLIC_KEY=$PUB_A -e "TUNNEL_PEER_SITEA_ENDPOINT=172.31.240.99:444, 172.31.240.10:444" \
  -e TUNNEL_PEER_SITEC_PUBLIC_KEY=$PUB_C -e TUNNEL_PEER_SITEC_ENDPOINT=172.31.240.30:444 \
  -e "TUNNEL_TRANSIT_DOMAINS=site.test !private.site.test" -e TUNNEL_TRANSIT_DOMAINS_GATEWAY=SITEA -e TUNNEL_TRANSIT_DOMAINS_DNS=10.88.0.10
# Site C: in between, offers nothing.
node c 172.31.240.30 - - \
  -e NODE_NAME=SITEC -e TUNNEL_PRIVATE_KEY=$KEY_C -e TUNNEL_LISTEN=0.0.0.0:444 \
  -e TUNNEL_PEER_SITEA_PUBLIC_KEY=$PUB_A -e TUNNEL_PEER_SITEA_ENDPOINT=172.31.240.10:444 -e TUNNEL_PEER_SITEB_PUBLIC_KEY=$PUB_B

client() { # name lan ip gateway
  docker run -d --rm --name $P-$1 --network $P-$2 --ip $3 --cap-add NET_ADMIN vpngw-testclient >/dev/null
  docker exec $P-$1 ip route replace default via $4
}
client host-b lan-b 10.77.0.10 10.77.0.2
client target lan-a 10.66.0.10 10.66.0.2
client closed lan-a 10.66.1.10 10.66.0.1
docker network connect --ip 10.88.0.2 $P-net-x $P-a
client inet net-x 10.88.0.10 10.88.0.1
# Bulk TCP targets on both sites (MTU checks).
STATE=$(cd "$(dirname "$0")" && pwd)/.state; mkdir -p "$STATE"
CGO_ENABLED=0 go build -C "$(dirname "$0")/fsrv" -o "$STATE/fsrv" .
for t in target host-b inet; do docker cp "$STATE/fsrv" $P-$t:/fsrv >/dev/null; done
docker exec -d $P-target /fsrv 10.66.0.10:8080
docker exec -d $P-host-b /fsrv 10.77.0.10:8080
# site A's "internet": web server and the DNS server for site.test, both
# reachable only through site A.
docker exec -d $P-inet /fsrv 10.88.0.10:8080
docker exec -d $P-inet /fsrv -dns 10.88.0.10:53 site.test=10.88.0.10

sleep 12
check "tunnel A<->B established" "docker logs $P-b 2>&1 | grep -q 'SITEA\] connected'"
check "B skipped A's dead first address" "docker logs $P-b 2>&1 | grep -q 'SITEA\] connect to udp://172.31.240.99:444 failed'"
check "B uses A's second address" "docker logs $P-b 2>&1 | grep -q 'SITEA\] connected to udp://172.31.240.10:444 (node SITEA'"
check "B reaches A directly" "docker logs $P-b 2>&1 | grep -q 'SITEA\] reached directly'"
BTUN=$(docker logs $P-b 2>&1 | grep -o 'overlay address 10\.255\.[0-9.]*' | head -1 | cut -d' ' -f3)
check "B has its overlay address ($BTUN)" "echo '$BTUN' | grep -qE '^10\.255\.[0-9]+\.[0-9]+$'"
check "host of site B reaches 10.66.0.10 behind site A" "docker exec $P-host-b ping -c3 -W3 10.66.0.10 >/dev/null"
check "site A NATs tunnel traffic into its LAN" "docker exec $P-a nft list chain inet vpngw postrouting | grep -E 'site_allow counter packets [1-9]' >/dev/null"
check "10.66.1.10 (private, not exported by the exit A) stays closed" "! docker exec $P-host-b ping -c2 -W2 10.66.1.10 >/dev/null"
check "site A counted the refused connection" "docker exec $P-a nft list counter inet vpngw tunnel_in_dropped | grep -E 'packets [1-9]' >/dev/null"
check "host of site A reaches 10.77.0.10 behind site B (listener to connector)" "docker exec $P-target ping -c3 -W3 10.77.0.10 >/dev/null"
check "site B returned the replies into the tunnel they came from" "docker exec $P-b ip route show table all | grep -q 'default dev gp-sitea table 155'"
check "host of site B reaches site A's internet via TUNNEL_TRANSIT_GATEWAY" "docker exec $P-host-b ping -c3 -W3 10.88.0.10 >/dev/null"
check "MTU: 1260-byte packets pass B->A" "docker exec $P-host-b ping -c2 -W3 -M do -s 1232 10.66.0.10 >/dev/null"
check "MTU: larger packets get fragmentation-needed (mtu 1260)" "docker exec $P-host-b ping -c3 -W3 -M do -s 1300 10.66.0.10 2>&1 | grep -qE 'mtu ?=? ?1260|Message too long'"
check "MTU: 10 MB over TCP from site A to site B's host" "[ \"\$(docker exec $P-host-b curl -s -m 60 -o /dev/null -w '%{size_download}' http://10.66.0.10:8080/10M)\" = 10000000 ]"
check "MTU: 10 MB over TCP from site B to site A's host" "[ \"\$(docker exec $P-target curl -s -m 60 -o /dev/null -w '%{size_download}' http://10.77.0.10:8080/10M)\" = 10000000 ]"
check "site B node itself does not use the tunnel" "! docker exec $P-b ping -c1 -W2 10.66.0.10 >/dev/null"
# A site reaches only what it is allowed, the other node's own services
# included: site B drops a connection to its portal from site A's host.
drops() { docker exec $P-b nft list counter inet vpngw tunnel_in_dropped | grep -o 'packets [0-9]*' | cut -d' ' -f2; }
D0=$(drops)
check "host of site A cannot open site B's own services (portal :8443 on $BTUN)" "! docker exec $P-target timeout 4 bash -c '</dev/tcp/$BTUN/8443' 2>/dev/null"
check "site B dropped it (tunnel_in_dropped grew from $D0)" "[ \"\$(drops)\" -gt \"$D0\" ]"
check "control: site B's portal listens on :8443" "docker exec $P-b timeout 4 bash -c '</dev/tcp/127.0.0.1/8443' 2>/dev/null"
# Domain proxy for routed hosts: site B's DNS (198.18.0.1) resolves
# site.test with 10.88.0.10 through site A and gives a pool address.
FAKE=$(docker exec $P-host-b dig +short +time=3 @198.18.0.1 www.site.test A | tail -1)
check "domain proxy: routed host gets a pool address for a listed name ($FAKE)" "echo '$FAKE' | grep -q '^198\.18\.'"
check "domain proxy: its connections reach the name's real address through the exit site" "[ \"\$(docker exec $P-host-b curl -s -m 60 -o /dev/null -w '%{size_download}' http://$FAKE:8080/10M)\" = 10000000 ]"
check "domain proxy: an excluded subdomain (!private.site.test) is not given a pool address" "! docker exec $P-host-b dig +short +time=3 @198.18.0.1 www.private.site.test A | grep -q '^198\.18\.'"
check "domain proxy: unknown names are not given pool addresses" "! docker exec $P-host-b dig +short +time=3 @198.18.0.1 other.test A | grep -q '^198\.18\.'"
check "domain proxy: site A without TUNNEL_TRANSIT_DOMAINS gives its hosts no pool addresses" "! docker exec $P-target dig +short +time=3 @198.18.0.1 www.site.test A | grep -q '^198\.18\.'"

# A site A does not know: refused, and A shows its key.
docker run -d --rm --name $P-d --network $P-wan --ip 172.31.240.40 --cap-add NET_ADMIN --device /dev/net/tun \
  -e PORTAL_HOSTNAME=d.example.com -e EMERGENCY_USER=admin -e EMERGENCY_PASS=admin-pass -e DATA_DIR=/tmp/data \
  -e NODE_NAME=SITED -e TUNNEL_PSK=$PSK -e TUNNEL_PRIVATE_KEY=$KEY_D -e TUNNEL_PEER_SITEA_PUBLIC_KEY=$PUB_A -e TUNNEL_PEER_SITEA_ENDPOINT=172.31.240.10:444 \
  vpngw:latest >/dev/null
sleep 10
check "A refused the unknown site D and names its key" "docker logs $P-a 2>&1 | grep -q 'refused udp from 172.31.240.40: unknown key.*$PUB_D'"
check "D says A does not answer" "docker logs $P-d 2>&1 | grep -q 'SITEA\] connect to udp://172.31.240.10:444 failed: no answer'"
docker stop -t 1 $P-d >/dev/null 2>&1

# Transit: the direct link B–A is cut; B reaches A through C, and directly
# again once the link is back.
check "C knows both and passes nothing yet" "docker logs $P-c 2>&1 | grep -q 'SITEB\] reached directly'"
# (Counted, as the path through C may have been used while B started.)
count() { docker logs $P-$1 2>&1 | grep -c "$2"; }
VIA_B=$(count b 'SITEA\] reached via SITEC (2 hops)'); VIA_A=$(count a 'SITEB\] reached via SITEC (2 hops)')
docker exec $P-a sh -c "nft add table ip e2ecut && nft add chain ip e2ecut in '{ type filter hook input priority -300; }' && nft add rule ip e2ecut in ip saddr 172.31.240.20 udp dport 444 drop"
via=1; for i in $(seq 1 20); do [ "$(count b 'SITEA\] reached via SITEC (2 hops)')" -gt "$VIA_B" ] && { via=0; break; }; sleep 1; done
check "B reaches A through C (after ${i}s)" "[ $via = 0 ]"
# A notices the cut too (its probes go unanswered), then both directions use C.
via=1; for i in $(seq 1 20); do [ "$(count a 'SITEB\] reached via SITEC (2 hops)')" -gt "$VIA_A" ] && { via=0; break; }; sleep 1; done
check "A reaches B through C (after ${i}s)" "[ $via = 0 ]"
check "host of site B reaches 10.66.0.10 through C" "docker exec $P-host-b ping -c3 -W3 10.66.0.10 >/dev/null"
check "host of site A reaches 10.77.0.10 through C" "docker exec $P-target ping -c3 -W3 10.77.0.10 >/dev/null"
check "MTU: 10 MB over TCP through C" "[ \"\$(docker exec $P-host-b curl -s -m 60 -o /dev/null -w '%{size_download}' http://10.66.0.10:8080/10M)\" = 10000000 ]"
check "host of site B reaches A's internet through C" "docker exec $P-host-b ping -c3 -W3 10.88.0.10 >/dev/null"
DIRECT_B=$(count b 'SITEA\] reached directly')
docker exec $P-a nft delete table ip e2ecut
back=1; for i in $(seq 1 40); do [ "$(count b 'SITEA\] reached directly')" -gt "$DIRECT_B" ] && { back=0; break; }; sleep 1; done
check "B reaches A directly again (after ${i}s)" "[ $back = 0 ]"
check "host of site B reaches 10.66.0.10 directly again" "docker exec $P-host-b ping -c3 -W3 10.66.0.10 >/dev/null"

# A blocked node (all its links) is dropped by the probes, and comes back
# once unblocked.
docker exec $P-a sh -c "nft add table ip e2eblock && nft add chain ip e2eblock in '{ type filter hook input priority -300; }' && nft add rule ip e2eblock in udp dport 444 drop"
sleep 9
check "B dropped the silent link to A" "docker logs $P-b 2>&1 | grep -q 'SITEA\] no answer to probes for'"
check "the hosts lose each other meanwhile (no path through C either)" "! docker exec $P-host-b ping -c2 -W2 10.66.0.10 >/dev/null"
docker exec $P-a nft delete table ip e2eblock
back=1; for i in $(seq 1 30); do docker exec $P-host-b ping -c1 -W2 10.66.0.10 >/dev/null 2>&1 && { back=0; break; }; sleep 2; done
check "B reconnected after the block (in $((i * 2))s)" "[ $back = 0 ]"

# The path drops IP fragments (B's full-size tunnel packets need two over
# the 1300-byte WAN): B's size probes are lost, so it lowers the tunnel MTU
# and bulk TCP towards site A still completes.
docker exec $P-a sh -c "nft add table ip e2efrag && nft add chain ip e2efrag pre '{ type filter hook prerouting priority -450; }' && nft add rule ip e2efrag pre ip frag-off '&' 0x1fff '!=' 0 drop"
low=1; for i in $(seq 1 60); do docker logs $P-b 2>&1 | grep -q 'SITEA\] the path carries [0-9]*-byte packets' && { low=0; break; }; sleep 2; done
MTU_B=$(docker exec $P-b cat /sys/class/net/gp-sitea/mtu)
check "B found the smaller path MTU and lowered the tunnel MTU ($MTU_B, in $((i * 2))s)" "[ $low = 0 ] && [ $MTU_B -le 1248 ] && [ $MTU_B -ge 1200 ]"
check "MTU: 10 MB over TCP from site B to site A's host over the lowered MTU" "[ \"\$(docker exec $P-target curl -s -m 60 -o /dev/null -w '%{size_download}' http://10.77.0.10:8080/10M)\" = 10000000 ]"
docker exec $P-a nft delete table ip e2efrag

[ -n "${KEEP:-}" ] || cleanup
exit $fail
