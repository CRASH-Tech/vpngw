# Test lab

Four full vpngw gateways that play four sites in four countries (and a
fifth in Kubernetes, see [vpn-k8s](#vpn-k8s-on-the-test-cluster)). A user
connects with the VPN to the gateway of their own country and reaches the
other sites through the mesh:

| Host | Node (name) | Portal and VPN | Network behind it |
|---|---|---|---|
| 10.171.161.200 | `vpn-test` | vpn-test.rhost.io | — |
| 10.171.161.201 | `vpn-test2` | vpn-test2.rhost.io | 10.201.0.0/24, host 10.201.0.10; branch 10.221.0.0/24 (routed hosts) |
| 10.171.161.202 | `vpn-test3` | vpn-test3.rhost.io | 10.202.0.0/24, host 10.202.0.10; dc 10.210.0.0/24 |
| 10.171.161.203 | `vpn-test4` | vpn-test4.rhost.io | 10.203.0.0/24, host 10.203.0.10; dc 10.210.0.0/24 |

Each host runs from `/opt/vpngw`: `docker-compose.yml`, `.env` (only on the
host), `data/`, `src/` (the sources the image is built from). The gateway
without a network uses the repository's root compose file; the others
use [site.compose.yml](site.compose.yml), which adds `lan-host`
(traefik/whoami, answers HTTP on :80 with `LAB_SITE_NAME` and its address)
in the network behind the site (`LAB_LAN_SUBNET`, `LAB_LAN_HOST`).

Test networks for the mesh's exits, enabled per host by profiles of the
same compose file (`COMPOSE_PROFILES` in `.env`):

- **dc** (vpn-test3 and vpn-test4): `10.210.0.0/24`, the same network at two
  sites, each with a whoami host at `10.210.0.10` answering `<site>-dc`, so
  the answer tells which site a client was sent to (the nearest, the
  backup, failover). Both offer it to the mesh (*Mesh → Nodes → this node →
  Settings → Offered to the mesh*); vpn-test4 as a backup (`10.210.0.0/24
  backup`), so vpn-test3 carries it while it is up.
- **branch** (vpn-test2): `10.221.0.0/24`, hosts that use the gateway as
  their router (`10.221.0.0/24 transit via vpn-test3,vpn-test4` in its
  `TUNNEL_EXPORTS`, *Offered to the mesh*): `branch-host`
  (curl) at `10.221.0.10`. More hosts (they all take the same exit):
  `sudo docker run --rm --network vpngw_branch --ip 10.221.0.11 curlimages/curl -s 10.210.0.10`.
  The internet goes through the mesh: the lab's router does not know the
  branch, so the host's own default gateway would not do. vpn-test2's own
  LAN (`10.201.0.10`) is not reachable from the branch: Docker isolates its
  two bridges on that host (only traffic into the tunnels is let through).

`.env` holds only what the gateway needs to start: hostnames, the OIDC
client (the same Authentik application for all of them), the emergency
administrator, the `LAB_*` values and `COMPOSE_PROFILES`. The certificate (`*.rhost.io`) is the
uploaded one in `data/tls/`. Everything about the mesh is set in each
panel: *Settings → Mesh* (`TUNNEL_EXPORTS`, `TUNNEL_MTU=1260`; every node
listens on the default `0.0.0.0:444`), links with join strings (*Mesh → Links*); every node
links with all the others.

Roll out the current commit (rebuilds and restarts; the previous image stays
as `vpngw:prev`):

```sh
deploy/lab/deploy.sh                    # all hosts
deploy/lab/deploy.sh 10.171.161.201     # one
```

Roll back on a host: `sudo docker tag vpngw:prev vpngw:latest && sudo docker compose up -d`.

## The panel from a shell

[api.sh](api.sh) signs in to one gateway as its local administrator and
gives `labapi METHOD PATH [JSON]` for the panel's JSON API (the credentials
stay on the host):

```sh
. deploy/lab/api.sh 10.171.161.202                 # vpn-test3
labapi GET /api/settings                           # every setting, its origin and problems
labapi PUT /api/settings '{"set":{"TUNNEL_MTU":"1260"}}'
labapi PUT /api/settings '{"reset":["TUNNEL_MTU"]}'
labapi POST /api/restart                           # when a change waits for a gateway restart
labapi GET /api/mesh/links
labapi POST /api/mesh/invites '{"ttl":"1h"}'       # {"join": "vpngw-join:…"}: paste on the other node
labapi POST /api/mesh/join '{"join":"vpngw-join:…"}'
labapi GET /api/firewall                           # counters, blocked addresses
labapi POST /api/firewall/unblock '{"key":"portal:10.171.121.200"}'
labapi PUT /api/configs/openvpn.conf "$(jq -Rs '{content: .}' my.conf)"
labapi DELETE /api/configs/openvpn.conf            # back to the generated one
```

Changes need a sign-in of the last 12 hours: source it again when
an answer says `reauth`. Screenshots of pages for a check:
`EMERGENCY_USER=… EMERGENCY_PASS=… test/e2e/uishot.py https://vpn-test3.rhost.io:8443 OUT "" admin/ admin/settings`
(`UISHOT_THEME=light` for the light theme).

A user's way through the portal without a browser:
[authentik_login.py](../../test/e2e/authentik_login.py) signs in through
Authentik; `/api/me` and `/api/me/password` then give the logins and the
VPN password ([portal.py](../../test/e2e/portal.py)). For client containers
against the lab, `E2E_VPN_IP` is the gateway's address (10.171.161.200),
not the dev deployment's.

## vpn-k8s on the test cluster

A fifth gateway, `vpn-k8s`, runs on the test Kubernetes cluster bgp-161
(Talos, Cilium with its BGP control plane; kubeconfig `KUBECONFIG.yaml` in
the repository's root, not committed), from the chart with
[deploy/k8s/lab/values.yaml](../k8s/lab/values.yaml):

| | |
|---|---|
| VPN (load balancer, pool `int`) | 10.172.161.20, name `vpn-k8s.rhost.io` (no DNS: pin it in the client) |
| Portal and panel (Ingress) | `https://portal-k8s.rhost.io` at 10.172.161.17 |
| Node, state | `bgp-161-worker-1`, `/var/lib/vpngw` on the node |
| Set in its panel | `TUNNEL_PUBLIC_ENDPOINTS=10.172.161.20:444`, `TUNNEL_MTU=1260`, `VPN_POOLS=10.241.0.0/20`, `TUNNEL_EXPORTS=10.171.161.210/32`, `ROUTED_SOURCES=10.240.0.0/20` |

vpn-test3 and vpn-test4 list its pool in `ROUTED_SOURCES`. With
`hostNetwork` it serves a LAN host on the lab network: `k8s-lan-host`
(whoami, macvlan network `k8s-lan` on vpn-test2) at 10.171.161.210, whose
route to vpn-test's pool goes to the node, 10.171.161.5 (it is gone when
the container is recreated: `sudo docker run --rm --network
container:k8s-lan-host --cap-add NET_ADMIN busybox ip route add
10.240.0.0/20 via 10.171.161.5`).

```sh
deploy/k8s/lab/deploy.sh host        # or pod: the pod network variant
. deploy/lab/api.sh k8s              # its panel through the Ingress
docker run -d --name c --cap-add NET_ADMIN --device /dev/net/tun \
  --add-host vpn-k8s.rhost.io:10.172.161.20 vpngw-testclient
```

The script builds the image of git HEAD and pushes it as
`crashntech/vpngw:dev-<commit>` and installs the chart as the release
`vpngw` in the namespace `vpngw`; the IdP settings and the secrets come from
vpn-test's `.env` and certificate. In the pod network variant the LAN host is not
reachable (a routed destination needs `hostNetwork`).
