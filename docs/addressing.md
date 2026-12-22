# Client addresses, NAT and routed sources — design

Status: N1 (pools), N2 (routed sources) and N3 (NAT in the UI) done
(stages in [rework.md](rework.md)).

## Why

Before N2 every packet that crossed the mesh was translated twice: the source
node rewrites clients to its overlay address (`internal/mesh/nat`), the
exporting node masquerades them to its LAN address. Servers behind a site
saw only that site's gateway, never the user or the routed host. In
production some clients must reach some networks with their own addresses.

Where NAT happens (since N2):

| Traffic | NAT |
|---|---|
| VPN client → anything but other clients, on any interface but the tunnels | masquerade (`postrouting`), unless the source is in this node's `ROUTED_SOURCES` and the destination is one of its own networks; the internet always |
| client or routed host → another node | userspace NAT to this node's overlay address, unless that node lists the source in its `ROUTED_SOURCES` |
| exporting node: from `gp-*` into its networks | masquerade to its LAN address, unless it lists the source (not for the internet) |
| routed hosts → internet via the host's default gateway | not translated by vpngw (the host or an upstream router must) |
| domain proxy | DNAT from `VPN_DOMAIN_POOL` to the real address |

`VPN_EGRESS_IFACE` is gone: the silent no-NAT towards a LAN on another
interface went with it.

## Pools

- **Site pools** (`VPN_POOLS`): one range for all protocols (`10.250.0.0/18`,
  the default) or ranges per protocol (`anyconnect=10.250.0.0/24
  10.250.3.0/24, openvpn=10.250.1.0/24, ikev2=10.250.2.0/24`). A protocol may
  have several ranges: the next is used when the previous is full. Both
  forms mix: `10.250.0.0/20, openvpn=10.250.16.0/24` gives OpenVPN its own
  range and the others the shared one. Ranges after `proto=` belong to that
  protocol up to the next `proto=`. A range for all protocols is one
  allocator: an address is given once, whatever the protocol. Ranges are
  IPv4 from /8 to /29 and must not overlap; every protocol needs a range.
- **Group pool** (IdP claim `vpnPool: 10.241.0.0/24`): takes precedence over
  the site pools for logins of that group, all protocols. Groups naming the
  same range share it. Rare: almost every site has one global pool.
- Every site may have its own IdP, or share one; groups differ between sites,
  so a group pool is just a range, never a name resolved on the node.
- A plain login `user` (no `@group`): the pool its groups name (groups
  naming none leave it to the others); none names one: the site pools; they
  differ: refused ("the groups have different pools (vpnPool …): sign in as
  user@group").
- In every range the network address, the first host (the daemons' own end
  of the tunnels) and the broadcast are not given out: a `/24` has 253
  addresses. Addresses are given round robin, so a released one is not
  reused at once.
- **A pool problem refuses the connection** with the reason (the client's
  error, the journal's `vpn.denied`; Problems in stage U1); there is no
  silent fallback to another pool:
  - `vpnPool` is not an IPv4 range from /8 to /29;
  - the group pool overlaps the site pools, this site's networks
    (`TUNNEL_LOCAL_NETWORKS`, `TUNNEL_TRANSIT_SOURCES`, exports),
    `VPN_DOMAIN_POOL`, or another group's different range in use (`/24` vs
    `/25` of it);
  - the pool is full ("address pool exhausted: …").
- The firewall's `@pools` set (and the `DOCKER-USER` rules) holds the site
  pools and the group pools that have sessions; a group pool comes with its
  first session and goes with its last.
- The panel's Home (*Address pools*) and the metrics (`vpngw_pool_used`, `vpngw_pool_size`
  with labels `pool` and `protocols`, empty for a group pool) show each
  range.

### Daemons

A session's address can come from any range, so routes are per session, not
per daemon subnet:

- **strongSwan** takes the address from RADIUS (`pools = radius`): no change.
- **ocserv** takes `Framed-IP-Address` from RADIUS; `ipv4-network` is only its
  default and the source of its own end of every `vpns` link (the first host,
  the same on all of them). Checked 2026-12-21 with ocserv 1.3 and
  openconnect 9 (Debian 13): sessions with 10.241.0.1, .5 and .6 while
  `ipv4-network` is 10.250.0.0/24 get their addresses; each `vpnsN` is a
  point-to-point link `10.250.0.1 peer 10.241.0.5/32`, so the kernel adds the
  `/32` route itself; the client routes its `Framed-IP-Netmask` range into
  the tunnel; LAN ↔ client, client ↔ client in the range and the first host
  of the range all work. Packets from the server's own end (10.250.0.1) do not
  come back, because the client has no route to the site pool: harmless,
  vpngw does not talk to clients from that address. Nothing to add.
- **strongSwan**: each child SA's remote traffic selector is the session's
  `/32` (XFRM policies; libipsec routes them into its TUN the same way), so
  the range plays no part.
- **OpenVPN** keeps `server <first openvpn range>` as a nominal subnet with
  `ifconfig-noexec`: vpngw creates the device `vpngw-ovpn` itself (a
  persistent tun with the range's first host as a `/32`), so no daemon routes
  a whole range, which may be shared with the other protocols, into itself.
  Every session gets `ifconfig-push <addr> <mask of its range>` and a `/32`
  route into `vpngw-ovpn` (removed when it ends; all of them when OpenVPN
  restarts); one outside the nominal subnet also gets `push "route-gateway
  <first host of its range>"`. Checked 2026-12-21 with OpenVPN 2.6.14 (Linux client
  and server, no DCO): the client takes the address and the routes, the server
  logs `MULTI ERROR: primary virtual IP … violates tunnel network/netmask
  constraint` but learns the address, and traffic flows both ways once the
  `/32` route exists. Still to check: Windows and macOS clients, DCO.
- The firewall set `@pools` becomes dynamic: site pools plus group pools in
  use.

## Routed sources (no NAT)

Done in N2; the operator's view is in [tunnels.md](tunnels.md#routed-sources-no-nat).

Only the **destination** decides, because only there is it known which source
ranges the network administrator routed back:

```sh
ROUTED_SOURCES="10.241.0.0/16 10.221.0.0/24"   # on the node whose LAN routes these back to it
```

- Traffic from a listed source to this node's networks (its exports except the
  internet, and its own LANs for its own clients) arrives with the source's
  own address. Everything else is NATed as now. Groups play no part.
- The internet (`0.0.0.0/0`) is always translated.
- The panel shows what the LAN routers need: "route 10.241.0.0/16,
  10.221.0.0/24 via <this node's LAN address>".
- The silent no-NAT case above goes away: the host's other interfaces are
  NATed too unless the source is listed.

### Data plane

1. Every node announces in its record its pools (site and group pools in use),
   its `TUNNEL_TRANSIT_SOURCES` and its `ROUTED_SOURCES`.
2. Source node: the userspace NAT towards a node is skipped for sources that
   node lists.
3. Destination node: the `gp-*` masquerade is skipped for listed sources.
   `site_allow` still decides what they may reach; filtering by source becomes
   possible.
4. Replies return into the tunnel they came from (existing conntrack mark per
   interface). Each listed source range announced by another node is routed
   into that node's interface, so `rp_filter` accepts them and the LAN can
   reach the clients (new connections from the LAN to clients stay closed
   unless allowed later).
5. Problems: a listed range announced by two nodes (the LAN router can route
   it to one place only); a listed range nobody announces (a typo).

Implementation: records carry `p` (pools in use), `ts` (transit sources) and
`rs` (routed sources); the source node's `remote` skips `nat.Out`/`nat.In`
for addresses in the destination's `rs`; the destination's firewall has the
set `routed_src` and accepts `ip saddr @routed_src ip daddr @local_nets` in
`postrouting` before any masquerade; routes of other nodes' listed ranges
go to the main table with metric 7667 and protocol 118 (flushed at start and
stop).

### Trace and pages

Done in N3 (`internal/tunnels/nat.go`). Every place that tells where traffic
goes also tells with which source address it arrives ("seen as"), hop by
hop: "10.240.0.2 → 10.255.74.37 NAT at vpn-test → 10.201.0.1 masquerade at
vpn-test2", or "kept at vpn-test → kept at vpn-test3" when routed.

- **The node that translates answers for it.** The ingress node tells its
  own part: the domain proxy's DNAT, and its NAT into the mesh from the
  other node's record (`rs`). The delivering node answers the query
  `deliver` (with the sources as they arrive, `srcs`) from its own routing
  and settings, the same the firewall's sets hold: kept when the source is
  covered by its `ROUTED_SOURCES` and the destination is one of its own
  networks (`local_nets`), else masqueraded to its address towards the
  destination (`ip route get`: interface and `prefsrc`). A source that
  reaches it partly listed gives two lines.
- **Sources.** A login with a live session at the ingress node: the
  session's address. Without one: the pool it would get (the group's
  `vpnPool`, else the site's ranges of the enabled protocols, one line per
  protocol when they differ). A routed host: its own address. A group alone
  (`@group`, the what-if): its pool.
- **Pages.** Trace (`seen_as` for a destination; per route of the ways from
  the records, the exit's address not asked), the session page (each
  destination, the exit asked through the mesh with a 2 s timeout), Networks
  (`?nat=1`: the query `nat` asks every node in parallel how it delivers
  this node's ranges to each of its exports, its `ROUTED_SOURCES`, the LAN
  routes they need and its routes back), the group pages (each network of
  the group traced for the group alone, and the what-if), and the map (a
  trace's or a selected user's way labels the address on each stretch).
- **Problems.** A node that keeps this node's sources but cannot route them
  back here (another node announces the same addresses): from the records,
  on Problems and Networks; with `?nat=1` also a kept source the node has no
  route back for. Replies to the clients' own connections follow the
  conntrack mark into the tunnel they came from either way; the route back
  matters for connections from the LAN to the sources and for `rp_filter`.

## Kubernetes

A gateway may run as a pod behind a `LoadBalancer` Service.

Works in the pod network:

- AnyConnect, OpenVPN, IKEv2 (always NAT-T on UDP 4500: ESP does not pass a
  load balancer), the portal, mesh links (`TUNNEL_LISTEN` through the
  Service), exports with NAT, and the gateway as a **source** of routed
  traffic: its clients' addresses cross the mesh unchanged to a node outside
  Kubernetes that lists them.

Requirements:

- `externalTrafficPolicy: Local`, or sessions, failed-login blocks and IKEv2
  see the node's address instead of the client's.
- TCP and UDP on one address: a mixed-protocol Service (Kubernetes 1.26+, if
  the load balancer supports it; Cilium does) or two Services sharing the IP
  (MetalLB `allow-shared-ip`). Ports: TCP 443; UDP 443, 500, 4500; OpenVPN
  `OPENVPN_PORT`/`OPENVPN_PROTO` (1194/udp by default; the chart's Service
  follows them); the mesh port (444). The portal goes through the Ingress.
- One replica, `strategy: Recreate`, a volume for `/data` (sessions, pools and
  the node key live there and in memory).
- `NET_ADMIN`, `/dev/net/tun` (host path device), `net.ipv4.ip_forward=1` in
  the pod (an unsafe sysctl: allow it in the kubelet or run privileged), the
  kernel's nftables, NAT, XFRM and TUN modules on the node.
- The pod network's MTU: when the CNI gives the pod a smaller interface MTU
  than the hosts', lower `OPENVPN_MTU` and `TUNNEL_MTU` accordingly. With
  `externalTrafficPolicy: Local` the VPN traffic does not cross the overlay
  between nodes.
- `enableServiceLinks: false`: otherwise every Service of the namespace adds
  variables to the environment, and a Service named like a setting
  (`openvpn` → `OPENVPN_PORT=udp://…`) sets it; the gateway then refuses to
  start and names the Service.
- The neighbours reach the gateway at the load balancer's address, not the
  Ingress's (the tunnel is UDP, or TCP that nginx does not pass): give it as
  the address to connect to when inviting a node (filled in with
  `TUNNEL_PUBLIC_ENDPOINTS`, or `VPN_HOSTNAME` when it names the load
  balancer in DNS). A link
  the gateway opens itself leaves through the node's masquerading: the
  neighbour sees the node's address, which is fine.

Not possible in the pod network, because the CNI translates everything
leaving the pod and the pod's address is not stable:

- a **destination** for routed sources (`ROUTED_SOURCES`);
- routed hosts (`TUNNEL_TRANSIT_SOURCES`): LAN hosts cannot use a pod as
  their gateway.

For those the pod runs with `hostNetwork: true`: the node's network namespace,
the same as Docker's host mode today. Multus and macvlan are not used.

With `hostNetwork`:

- The LAN router routes the listed sources and the routed hosts' replies to
  the VPN Service's load balancer address (a recursive static route). With
  Cilium's BGP control plane and `externalTrafficPolicy: Local` that address
  is announced only by the node the pod runs on, so it follows the pod and
  the pod needs no pinning. Without such an announcement: route to the node's
  address and pin the pod there (`nodeSelector`).
- The node's ports 80, 443, 8443, 500, 4500, OpenVPN's (1194/udp by
  default) and the mesh port must be
  free: no ingress controller on the host network there, no CNI IPsec on
  500/4500.
- The pools must not overlap the cluster's pod and Service ranges.
- vpngw's table `inet vpngw`, its policy routing rules (15010–15999) and
  packet marks (`0x7667xxxx`, `0x7668xxxx`, mask `0xffff0000`, only on VPN
  and routed traffic) share the node with Cilium (its magic bits `0x0f00`,
  rules 9 and 100, BPF masquerading of pod addresses): no overlap on paper;
  check on a cluster, with the `FORWARD` policy (as with Docker's
  `DOCKER-USER`).

The portal and the admin panel go through an Ingress; the load balancer
carries only the VPN protocols and the mesh port. vpngw must then:

- take the client's address from `X-Forwarded-For` only from trusted proxies
  (`TRUSTED_PROXIES`): failed-login blocks, the journal and sessions use it;
- serve the portal over plain HTTP when the Ingress terminates TLS (or keep
  HTTPS for a re-encrypting Ingress);
- run with `PORTAL_HOSTNAME` different from `VPN_HOSTNAME` (already supported:
  the portal leaves 443 to AnyConnect).

The certificate from a Kubernetes Secret volume works as a file: the
certificate file is polled, and the Secret's symlink swap changes its
modification time.

The same image and settings run on plain hosts with Docker and in
Kubernetes; nothing switches modes. Docker's `DOCKER-USER` rules are added
only where Docker is installed. The namespace must allow privileged pods
(Pod Security `privileged`).

The Helm chart is in [deploy/k8s/vpngw](../deploy/k8s/vpngw/README.md).

### Checked on a cluster

Talos 1.14, Kubernetes 1.37, Cilium 1.20 (kube-proxy replacement, VXLAN,
iptables masquerading, BGP control plane announcing the load balancer
addresses), ingress-nginx in the pod network (2026-12-21, the gateway
`vpn-k8s` of the lab):

- Pod network: AnyConnect (TLS and DTLS), OpenVPN and IKEv2 (NAT-T on 4500)
  through one mixed-protocol `LoadBalancer` Service; sessions and the
  journal show the client's own address; the portal and the panel through
  the Ingress with the client's address from `X-Forwarded-For`; mesh links
  both ways with the four lab gateways; the gateway's clients reach the
  networks of two sites that list its pool in `ROUTED_SOURCES` with their
  own addresses, and a third site NATs them; a new pod keeps the node key,
  the overlay address and the pools.
- `hostNetwork`: the same, and the gateway as the destination of routed
  sources: a LAN host routing a site's pool back to the node gets that
  site's clients with their own addresses. Beside Cilium: vpngw's table
  `inet vpngw`, its rule 15250 and strongSwan's rule 220 next to Cilium's
  rules 9, 100, 1000; Cilium stays healthy, pods on the node reach the
  internet, cluster DNS and Services; a stopped gateway leaves no table,
  rule or device behind and Cilium's 42 iptables rules as they were.
- Not checked (the router is not the lab's): the LAN router's route to the
  load balancer address announced over BGP. The lab's LAN host routes to
  the node the pod is pinned to.
