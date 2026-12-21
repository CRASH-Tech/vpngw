# Test lab

Three hosts that play a gateway and two remote sites:

| Host | Role | Network behind it |
|---|---|---|
| 10.171.161.200 | gateway `vpn-test` (vpn-test.rhost.io): user VPN, dials both sites | — |
| 10.171.161.201 | site `SITE1`: tunnels only, listens on udp 444, internet exit | 10.201.0.0/24, host 10.201.0.10 |
| 10.171.161.202 | site `SITE2`: the same | 10.202.0.0/24, host 10.202.0.10 |

Each host runs from `/opt/vpngw`: `docker-compose.yml`, `.env` (settings
and secrets, only on the host), `data/`, `src/` (the sources the image is
built from). The gateway's compose file is the one in the repository root
with `CLIENTS: "true"`; the sites use [site.compose.yml](site.compose.yml),
which adds `lan-host` (traefik/whoami, answers HTTP on :80 with the site's
name and address) in the network behind the site (`LAB_LAN_*` in `.env`).

Roll out the current commit (rebuilds and restarts; the previous image stays
as `vpngw:prev`):

```sh
deploy/lab/deploy.sh                    # all hosts
deploy/lab/deploy.sh 10.171.161.201     # one
```

Roll back on a host: `sudo docker tag vpngw:prev vpngw:latest && sudo docker compose up -d`.
