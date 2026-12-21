#!/bin/sh
# Rolls the current commit (git HEAD) out to the test lab: the sources go to
# /opt/vpngw/src on every host, the image is built there and the containers
# are recreated. Settings (.env) and state (data/) stay as they are.
#   deploy/lab/deploy.sh [host...]      (default: all lab hosts)
# Every host is a full gateway, built with the client installers (clients/).
set -eu
GATEWAY=10.171.161.200
SITES="10.171.161.201 10.171.161.202 10.171.161.203"
KEY=${LAB_SSH_KEY:-$HOME/.ssh/id_rsa_crash}
cd "$(dirname "$0")/../.."
VERSION=$(git describe --tags --always --dirty)
HOSTS=${*:-"$GATEWAY $SITES"}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
git archive --format=tar HEAD > "$TMP/src.tar"
tar -rf "$TMP/src.tar" clients
pids=""
for h in $HOSTS; do
  tarball="$TMP/src.tar"
  echo "== $h: $VERSION"
  ssh -i "$KEY" -o BatchMode=yes "$h" "set -e; cd /opt/vpngw; rm -rf src.new; mkdir src.new; tar -xf - -C src.new; echo $VERSION > src.new/VERSION; rm -rf src; mv src.new src" < "$tarball"
  ssh -i "$KEY" -o BatchMode=yes "$h" "set -e; cd /opt/vpngw; sudo docker tag vpngw:latest vpngw:prev 2>/dev/null || true; \
    sudo docker compose build -q --build-arg VERSION=$VERSION && sudo docker compose up -d --remove-orphans" &
  pids="$pids $!"
done
fail=0
for p in $pids; do wait "$p" || fail=1; done
[ $fail = 0 ] || { echo "build or start failed on a host" >&2; exit 1; }
for h in $HOSTS; do
  ssh -i "$KEY" -o BatchMode=yes "$h" 'for i in $(seq 1 30); do s=$(sudo docker inspect -f "{{.State.Health.Status}}" vpngw 2>/dev/null); [ "$s" = healthy ] && break; sleep 2; done; echo "$(hostname): vpngw $s, $(sudo docker exec vpngw vpngw version)"'
done
