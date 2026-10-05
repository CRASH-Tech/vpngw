# Tunnels to remote sites

vpngw embeds a [goproxy](../go-proxy) node (copied into `internal/goproxy`
by `scripts/sync-goproxy.sh`). It links the gateway with remote sites
(data centers); VPN clients connected with AnyConnect, OpenVPN or IKEv2 reach
the sites' networks through these tunnels.

## Model

- A **peer** is a remote site: its public key, endpoint (or none — the site
  connects to us), transport, PSK, the **subnets behind it**, and whether it
  may serve as an **internet exit**.
- Every peer gets an interface of its own, `gp-<name>`. You never point routes
  at interfaces by hand: say which subnets are behind which peer, the gateway
  routes them.
- Routing applies to VPN clients only; the host's own traffic is unchanged.

| What the client sends | Where it goes |
|---|---|
| to a subnet behind a peer | into that peer's tunnel — for **every** client whose profile allows the destination (the firewall still decides) |
| anything else, no `vpnGateway` | the host's default gateway |
| anything else, `vpnGateway: <peer name>` | that peer's tunnel (the peer must be an internet exit) |

`vpnGateway` may still name a host interface or an IPv4 next hop. If the named
peer or interface is missing, that traffic is dropped rather than leaked
through the host's default route.

Routing rules (installed by vpngw, priorities 15000–15999):

```
15000  fwmark 0x76670000/0xffff0000  lookup 15100                      # peer subnets
15001  fwmark 0x76670000/0xffff0000  lookup main suppress_prefixlength 0  # the host's specific routes
15010+i fwmark 0x7667000i            lookup 15100+i                     # vpnGateway i: default dev gp-<peer>
```

## Transit traffic

Devices that use this host as their gateway (a LAN behind it) can reach the
peers' subnets too: list their networks in `TUNNEL_TRANSIT_SOURCES`
(e.g. `192.168.10.0/24`). Forwarded packets from these sources to a peer
subnet are marked in the `steer` chain (sets `transit_src` and `tunnel_dst`)
and follow rule 15000 into the tunnel; with `NAT` the site sees them as this
node. Other sources and the host's own traffic keep the host's normal routes.
With Docker installed, vpngw adds `DOCKER-USER` rules (comment
`vpngw-transit`) so these packets pass Docker's `FORWARD` policy.

Without `OIDC_ISSUER` the gateway runs only the tunnels (no AnyConnect,
OpenVPN or IKEv2); transit is then the way traffic uses them.

## Site roles

The same image serves every site; `OIDC_ISSUER` empty means tunnels only.

- **Exit into a network** — sites reach this site's network through it:
  `TUNNEL_LISTEN`, `TUNNEL_EXIT_NETWORKS` (what they may reach; traffic is
  masqueraded with this node's LAN address, replies return into the tunnel
  of the sender), and each connecting site as a peer whose `SUBNETS` is that
  site's `TUNNEL_ADDRESS`. New connections from tunnels to anything else are
  dropped (counter `tunnel_in_dropped`).
- **Gateway for local hosts** — hosts of this site reach the peers' subnets:
  `TUNNEL_TRANSIT_SOURCES` and a peer per remote site. The hosts route the
  remote subnets via this node (or use it as default gateway).
- **VPN gateway** — the above plus users (OIDC).

Every site needs its own `TUNNEL_ADDRESS`. Keys: `docker run --rm vpngw:latest keypair`
(or *Generate key pair* in the panel). `make e2e-sites` runs the two roles in containers.

## Configuration

Peers can be added in the admin panel (*Tunnels*) or with environment
variables; peers from the environment are read-only in the panel.

```sh
TUNNEL_PRIVATE_KEY=...            # optional; generated and kept encrypted when empty
TUNNEL_PSK=...                    # default PSK
TUNNEL_TRANSPORT=udp              # udp | aead | tls
TUNNEL_MTU=1320                   # see "MTU" below
TUNNEL_LISTEN=0.0.0.0:444         # optional: let sites connect to us

TUNNEL_PEER_DC1_PUBLIC_KEY=<public key of the site>
TUNNEL_PEER_DC1_ENDPOINT=dc1.example.com:444
TUNNEL_PEER_DC1_SUBNETS=10.20.0.0/16
TUNNEL_PEER_DC1_EXIT=true         # may carry internet traffic
TUNNEL_PEER_DC1_NAT=true          # default: clients appear as this node at the site
```

What a user may reach comes from the IdP (`vpnRoutes` of the group); where it
goes comes from the tunnels. The user's page in the admin panel shows, for
each login, the allowed networks, the tunnel each of them uses and where the
rest goes. The emergency admin uses `EMERGENCY_ROUTES` and `EMERGENCY_GATEWAY`.

In the IdP, a group whose internet should leave through that site gets
`vpnGateway: dc1` (the peer name, case-insensitive). Groups that only need the
site's networks need no `vpnGateway` — e.g. `vpnRoutes: [10.20.0.0/16]`.

## The remote site

*Tunnels → Remote config* shows the goproxy variables for the site's node:
this gateway's public key, the address its clients arrive from, and for an
internet exit the NAT it needs:

- With `NAT` (default) VPN clients arrive from the node's tunnel address
  (`TUNNEL_ADDRESS`, 10.255.250.1) or from the IP the site hands out; the site
  needs no routes to the VPN pools.
- Without `NAT` they keep their pool addresses; the site must accept and route
  the pools (`ROUTES`) back to its goproxy node.
- An exit must masquerade what arrives from the gateway:
  `GOPROXY_MASQUERADE=eth0` and `GOPROXY_MASQUERADE_IPS` with its TUN network
  plus the gateway's address.

## MTU

With the `udp` transport a tunnel packet is the inner packet plus 52 bytes
(IP, UDP, counter, tag), and random padding fills it up to the MTU. So
`TUNNEL_MTU` must not exceed the path MTU between the two nodes minus 52, on
**both** sides — goproxy does not negotiate the MTU from client to server.
Symptoms of a too large MTU: ping works, TCP downloads stall. Example: a path
MTU of 1320 needs `TUNNEL_MTU=1260` on both sides.

## Host requirements

- `net.ipv4.conf.all.rp_filter` 0 or 2 (loose). vpngw gives each `gp-*`
  interface the node's tunnel address, otherwise the kernel drops replies
  arriving on an interface without an address.
- The container needs `/dev/net/tun` and `NET_ADMIN` (already required).

## Updating goproxy

```sh
scripts/sync-goproxy.sh ./go-proxy     # copies node packages, rewrites imports
go test ./internal/goproxy/... ./internal/tunnels/...
```
