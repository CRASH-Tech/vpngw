#!/bin/bash
# The JSON API of a lab gateway from a shell, signed in as its local
# administrator (the credentials are read from the host's .env over ssh and
# never printed). Source it, then call labapi:
#   . deploy/lab/api.sh 10.171.161.202        # vpn-test3
#   labapi GET /api/settings
#   labapi PUT /api/settings '{"set":{"TUNNEL_MTU":"1260"},"reset":["LOG_LEVEL"]}'
#   . deploy/lab/api.sh k8s                   # vpn-k8s on the test cluster,
#                                             # through its Ingress
# LAB_HOSTNAME overrides the name the portal is reached by (default: the
# host's PORTAL_HOSTNAME); LAB_SSH_KEY the ssh key.
LAB_IP=${1:?usage: . deploy/lab/api.sh <host address>|k8s}
LAB_KEY=${LAB_SSH_KEY:-$HOME/.ssh/id_rsa_crash}
LAB_RESOLVE=
LAB_BASE=
# A name this script derived for an earlier host is not an override.
[ -n "${_LAB_DERIVED:-}" ] && [ "$_LAB_DERIVED" = "${LAB_HOSTNAME:-}" ] && LAB_HOSTNAME=
if [ "$LAB_IP" = k8s ]; then
  # Same administrator as vpn-test (deploy/k8s/lab/deploy.sh copies it);
  # no DNS for the name: the Ingress controller's address.
  _env=$(ssh -i "$LAB_KEY" -o BatchMode=yes crash@10.171.161.200 'sudo grep -E "^(EMERGENCY_USER|EMERGENCY_PASS)=" /opt/vpngw/.env')
  [ -n "${LAB_HOSTNAME:-}" ] || { LAB_HOSTNAME=portal-k8s.rhost.io; _LAB_DERIVED=$LAB_HOSTNAME; }
  LAB_BASE=https://$LAB_HOSTNAME
  LAB_RESOLVE="--resolve $LAB_HOSTNAME:443:${LAB_INGRESS:-10.172.161.17}"
else
  _env=$(ssh -i "$LAB_KEY" -o BatchMode=yes "crash@$LAB_IP" 'sudo grep -E "^(EMERGENCY_USER|EMERGENCY_PASS|PORTAL_HOSTNAME|PORTAL_PORT)=" /opt/vpngw/.env')
fi
_get() { printf '%s\n' "$_env" | sed -n "s/^$1=//p"; }
[ -n "${LAB_HOSTNAME:-}" ] || { LAB_HOSTNAME=$(_get PORTAL_HOSTNAME); _LAB_DERIVED=$LAB_HOSTNAME; }
LAB_BASE=${LAB_BASE:-https://$LAB_HOSTNAME:$(_p=$(_get PORTAL_PORT); echo "${_p:-8443}")}
LAB_JAR=$(mktemp)
LAB_UA='Mozilla/5.0 vpngw-lab'
python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": sys.argv[2]}))' "$(_get EMERGENCY_USER)" "$(_get EMERGENCY_PASS)" |
  curl -sfk $LAB_RESOLVE -A "$LAB_UA" -c "$LAB_JAR" -b "$LAB_JAR" -o /dev/null -H 'Content-Type: application/json' --data @- "$LAB_BASE/api/login" ||
  echo "sign-in at $LAB_BASE failed" >&2
unset _env
LAB_CSRF=$(curl -sk $LAB_RESOLVE -A "$LAB_UA" -b "$LAB_JAR" "$LAB_BASE/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("csrf", ""))')
labapi() {
  curl -sk $LAB_RESOLVE -A "$LAB_UA" -b "$LAB_JAR" -H "X-CSRF-Token: $LAB_CSRF" -H 'Content-Type: application/json' \
    -X "$1" ${3:+--data "$3"} "$LAB_BASE$2"
}
