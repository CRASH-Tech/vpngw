#!/bin/sh
# Rolls the current commit (git HEAD) out to the test cluster as the gateway
# vpn-k8s: builds the image, pushes it to Docker Hub as
# crashntech/vpngw:dev-<commit> (never a v* tag), makes the settings and the
# Secrets from the lab gateway vpn-test (its OIDC client, emergency admin and
# certificate, never printed) and applies deploy/k8s/lab/<mode>.
#   deploy/k8s/lab/deploy.sh [pod|host]      (default: pod)
# KUBECONFIG defaults to KUBECONFIG.yaml in the repository's root.
set -eu
MODE=${1:-pod}
case $MODE in pod|host) ;; *) echo "usage: $0 [pod|host]" >&2; exit 2 ;; esac
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
export KUBECONFIG=${KUBECONFIG:-$REPO/KUBECONFIG.yaml}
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
for k in OIDC_ISSUER OIDC_CLIENT_ID ADMIN_GROUP EMERGENCY_USER LOG_LEVEL; do
  v=$(value $k); [ -z "$v" ] || echo "$k=$v"
done > "$TMP/lab.env"
for k in EMERGENCY_PASS OIDC_CLIENT_SECRET; do
  value $k | tr -d '\n' > "$TMP/$k"
  [ -s "$TMP/$k" ] || { echo "$k is empty on $SOURCE" >&2; exit 1; }
done
rm "$TMP/source.env"

cat > "$TMP/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: vpngw
labels:
  - pairs: {app.kubernetes.io/name: vpngw}
resources:
  - $(realpath --relative-to="$TMP" "$REPO/deploy/k8s/lab/$MODE")
images:
  - name: crashntech/vpngw
    newName: $IMAGE
    newTag: $TAG
configMapGenerator:
  - name: vpngw-config
    behavior: merge
    envs: [lab.env]
secretGenerator:
  - name: vpngw-secrets
    files: [EMERGENCY_PASS, OIDC_CLIENT_SECRET]
  - name: vpngw-tls
    type: kubernetes.io/tls
    files: [tls.crt, tls.key]
EOF

echo "== apply deploy/k8s/lab/$MODE"
kubectl apply -k "$TMP" --prune -l app.kubernetes.io/name=vpngw \
  --prune-allowlist=core/v1/ConfigMap --prune-allowlist=core/v1/Secret >/dev/null
kubectl -n vpngw rollout status deploy/vpngw --timeout=180s
kubectl -n vpngw get pods -o wide -l app.kubernetes.io/name=vpngw
kubectl -n vpngw exec deploy/vpngw -- vpngw version
