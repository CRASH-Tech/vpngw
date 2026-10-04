#!/bin/sh
# Simulates the "tunlat" tunnel of the test IdP group vpn-lat: a veth pair
# into network namespace "lat" that hosts 10.4.0.0/16 (target 10.4.0.1).
# The host has no route to 10.4.0.0/16 in its main table, so only sessions
# whose profile has vpnGateway=tunlat can reach it.
set -e
case "$1" in
up)
  ip netns add lat 2>/dev/null || true
  ip link add tunlat type veth peer name lat0 2>/dev/null || true
  ip link set lat0 netns lat 2>/dev/null || true
  ip addr replace 169.254.44.1/30 dev tunlat
  ip link set tunlat up
  ip -n lat addr replace 169.254.44.2/30 dev lat0
  ip -n lat link set lat0 up
  ip -n lat link set lo up
  ip -n lat addr replace 10.4.0.1/16 dev lo
  ip -n lat addr replace 10.4.5.1/32 dev lo
  ip -n lat route replace default via 169.254.44.1
  ;;
down)
  ip link del tunlat 2>/dev/null || true
  ip netns del lat 2>/dev/null || true
  ;;
*) echo "usage: $0 up|down"; exit 2 ;;
esac
