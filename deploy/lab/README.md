# Test lab

Four full vpngw gateways that play four sites in four countries. A user
connects with the VPN to the gateway of their own country and reaches the
other sites through the mesh:

| Host | Node (name) | Portal and VPN | Network behind it |
|---|---|---|---|
| 10.171.161.200 | `vpn-test` | vpn-test.rhost.io | — |
| 10.171.161.201 | `vpn-test2` | vpn-test2.rhost.io | 10.201.0.0/24, host 10.201.0.10 |
| 10.171.161.202 | `vpn-test3` | vpn-test3.rhost.io | 10.202.0.0/24, host 10.202.0.10 |
| 10.171.161.203 | `vpn-test4` | vpn-test4.rhost.io | 10.203.0.0/24, host 10.203.0.10 |

Each host runs from `/opt/vpngw`: `docker-compose.yml`, `.env` (only on the
host), `data/`, `src/` (the sources the image is built from). The gateway
without a network uses the repository's root compose file; the others
use [site.compose.yml](site.compose.yml), which adds `lan-host`
(traefik/whoami, answers HTTP on :80 with `LAB_SITE_NAME` and its address)
in the network behind the site (`LAB_LAN_SUBNET`, `LAB_LAN_HOST`).

`.env` holds only what the gateway needs to start: hostnames, the OIDC
client (the same Authentik application for all of them), the emergency
administrator and the `LAB_*` values. The certificate (`*.rhost.io`) is the
uploaded one in `data/tls/`. Everything about the mesh is set in each
panel: *Settings → Tunnels* (`TUNNEL_LISTEN=0.0.0.0:444`, `TUNNEL_EXPORTS`,
`TUNNEL_MTU=1260`), links with join strings (*Tunnels → Join*); every node
links with all the others.

Roll out the current commit (rebuilds and restarts; the previous image stays
as `vpngw:prev`):

```sh
deploy/lab/deploy.sh                    # all hosts
deploy/lab/deploy.sh 10.171.161.201     # one
```

Roll back on a host: `sudo docker tag vpngw:prev vpngw:latest && sudo docker compose up -d`.
