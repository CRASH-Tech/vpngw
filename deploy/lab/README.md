# Test lab

Four full vpngw gateways that play four sites in four countries. A user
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

Test networks for the mesh's policy, enabled per host by profiles of the
same compose file (`COMPOSE_PROFILES` in `.env`):

- **dc** (vpn-test3 and vpn-test4): `10.210.0.0/24`, the same network at two
  sites, each with a whoami host at `10.210.0.10` answering `<site>-dc`, so
  the answer tells which site a client was sent to (balance, failover,
  pin, deny). Both offer it to the mesh (*Tunnels → Offered to the mesh*).
- **branch** (vpn-test2): `10.221.0.0/24`, hosts that use the gateway as
  their router (`TUNNEL_TRANSIT_SOURCES=10.221.0.0/24`,
  `TUNNEL_TRANSIT_GATEWAY=vpn-test3,vpn-test4` in *Settings*): `branch-host`
  (curl) at `10.221.0.10`. More hosts, each in its own firewall bucket:
  `sudo docker run --rm --network vpngw_branch --ip 10.221.0.11 curlimages/curl -s 10.210.0.10`.
  The internet goes through the mesh: the lab's router does not know the
  branch, so the host's own default gateway would not do. vpn-test2's own
  LAN (`10.201.0.10`) is not reachable from the branch: Docker isolates its
  two bridges on that host (only traffic into the tunnels is let through).

`.env` holds only what the gateway needs to start: hostnames, the OIDC
client (the same Authentik application for all of them), the emergency
administrator, the `LAB_*` values and `COMPOSE_PROFILES`. The certificate (`*.rhost.io`) is the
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
