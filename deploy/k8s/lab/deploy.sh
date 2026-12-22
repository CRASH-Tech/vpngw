#!/bin/sh
# Rolls the current commit (git HEAD) out to the test cluster as the gateway
# vpn-k8s: builds the image, pushes it to Docker Hub as
# crashntech/vpngw:dev-<commit> (never a v* tag), takes the IdP settings, the
# emergency admin and the certificate from the lab gateway vpn-test (never
# printed) and installs the chart deploy/k8s/vpngw as the release vpngw with
# deploy/k8s/lab/values.yaml.
#   deploy/k8s/lab/deploy.sh [pod|host]      (default: pod)
# host: the pod in the node's network namespace (hostNetwork).
# KUBECONFIG defaults to KUBECONFIG.yaml in the repository's root.
set -eu
MODE=${1:-pod}
case $MODE in pod) HOSTNET=false ;; host) HOSTNET=true ;; *) echo "usage: $0 [pod|host]" >&2; exit 2 ;; esac
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
export KUBECONFIG=${KUBECONFIG:-$REPO/KUBECONFIG.yaml}
NS=vpngw
SOURCE=${LAB_SOURCE:-10.171.161.200}
KEY=${LAB_SSH_KEY:-$HOME/.ssh/id_rsa_crash}
IMAGE=${LAB_IMAGE:-crashntech/vpngw}
VERSION=$(git describe --tags --always --dirty)
TAG=dev-$(git rev-parse --short HEAD)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
chmod 700 "$TMP"

echo "== image $IMAGE:$TAG ($VERSION)"
if docker manifest inspect "$IMAGE:$TAG" >/dev/null 2>&1; then
  echo "already pushed"
else
  mkdir "$TMP/src"
  git archive --format=tar HEAD | tar -xf - -C "$TMP/src"
  cp -r clients "$TMP/src/"
  docker build -q --build-arg VERSION="$VERSION" --build-arg CLIENTS=true -t "$IMAGE:$TAG" "$TMP/src" >/dev/null
  docker push -q "$IMAGE:$TAG"
  rm -rf "$TMP/src"
fi

echo "== settings and secrets from $SOURCE"
ssh -i "$KEY" -o BatchMode=yes "$SOURCE" 'sudo cat /opt/vpngw/.env' > "$TMP/source.env"
ssh -i "$KEY" -o BatchMode=yes "$SOURCE" 'sudo cat /opt/vpngw/data/tls/tls.crt' > "$TMP/tls.crt"
ssh -i "$KEY" -o BatchMode=yes "$SOURCE" 'sudo cat /opt/vpngw/data/tls/tls.key' > "$TMP/tls.key"
value() { sed -n "s/^$1=//p" "$TMP/source.env" | tail -1; }
{
  echo "config:"
  for k in OIDC_ISSUER OIDC_CLIENT_ID ADMIN_GROUP EMERGENCY_USER LOG_LEVEL; do
    v=$(value $k); [ -z "$v" ] || printf "  %s: '%s'\n" "$k" "$(printf %s "$v" | sed "s/'/''/g")"
  done
} > "$TMP/lab.yaml"
for k in EMERGENCY_PASS OIDC_CLIENT_SECRET; do
  value $k | tr -d '\n' > "$TMP/$k"
  [ -s "$TMP/$k" ] || { echo "$k is empty on $SOURCE" >&2; exit 1; }
done
rm "$TMP/source.env"

echo "== namespace $NS and the TLS Secret"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label namespace "$NS" --overwrite >/dev/null \
  pod-security.kubernetes.io/enforce=privileged \
  pod-security.kubernetes.io/warn=privileged \
  pod-security.kubernetes.io/audit=privileged
kubectl -n "$NS" create secret tls vpngw-tls --cert="$TMP/tls.crt" --key="$TMP/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

echo "== helm upgrade --install vpngw ($MODE)"
# --force-conflicts: the release is this script's, over a kubectl set image
# or edit made by hand in between.
helm upgrade --install vpngw deploy/k8s/vpngw -n "$NS" --force-conflicts \
  -f deploy/k8s/lab/values.yaml -f "$TMP/lab.yaml" \
  --set image.repository="$IMAGE" --set image.tag="$TAG" --set hostNetwork=$HOSTNET \
  --set-file secrets.values.EMERGENCY_PASS="$TMP/EMERGENCY_PASS" \
  --set-file secrets.values.OIDC_CLIENT_SECRET="$TMP/OIDC_CLIENT_SECRET" >/dev/null
kubectl -n "$NS" rollout status deploy/vpngw --timeout=180s
kubectl -n "$NS" get pods -o wide -l app.kubernetes.io/instance=vpngw
kubectl -n "$NS" exec deploy/vpngw -- vpngw version
