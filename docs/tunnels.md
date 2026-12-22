# Tunnels to remote sites: the mesh

vpngw links gateways and sites (data centers, offices) into a mesh through
its node (`internal/mesh`): encrypted, obfuscated tunnels (Noise IKpsk2 over
UDP, TCP or TLS). VPN clients connected with AnyConnect, OpenVPN or IKEv2,
and hosts routed through a gateway, reach the networks of every node.
Where this is heading is in [mesh.md](mesh.md).

## Model

- A **node** is one vpngw. Its name is `NODE_NAME` (or the first label of
  `VPN_HOSTNAME`) and must be unique in the mesh; its identity is its public
  key.
- A **link** is a tunnel between two neighbours. Only links are configured,
  usually with a join string (see *Joining*); by hand: the neighbour's
  public key and either its addresses (we connect to it; several are tried
  in order, see *Link health*) or nothing (it connects to us; every node
  accepts links on `0.0.0.0:444` unless `TUNNEL_LISTEN` says otherwise).
- Every node **exports** what it offers to the mesh: `TUNNEL_EXPORTS`, its
  networks, and `0.0.0.0/0` if it is an internet exit;
  `TUNNEL_EXPORT_ACL` names the nodes that may use them (empty: all).
- Every node floods a **record** of itself over its links: its links (with
  round-trip time, loss, MTU), exports, ACL, overlay address, version.
  Neighbours compare what they know every 10 s, so a lost message is
  repaired; a node renews its record every 30 s and at once when its links
  or exports change.
- From all records each node computes the **cheapest path** to every other
  node (a link costs a base, its round-trip time and its loss; a slightly
  better path does not replace the current one, so paths do not flap).
  Traffic to a neighbour goes over the link; to a node further away it goes
  in a frame (destination and source node) through the nodes between, which
  pass it on by destination node, not by IP address.
- Every other node gets an interface of its own here, `gp-<name>`
  (neighbours: the name of the link). What the host routes into it goes to
  that node wherever it is; what that node sends comes out of it. You never
  point routes at interfaces by hand.

| What a client of this gateway sends | Where it goes |
|---|---|
| to a network another node exports | into that node's interface — for **every** client whose profile allows the destination (the firewall still decides); several nodes exporting it: see *Exits* |
| the internet, no rule | the host's default gateway |
| the internet, `vpnGateway: <node>` or a rule | that node's interface (the node must export `0.0.0.0/0` to us) |
| a `vpnDomains` name (domain proxy) | the login's internet exit as above; the gateway resolves the name with `vpnDNS` through it too |

A node that is known but unreachable keeps its interface: traffic only it
can carry is dropped, not sent through the host's default route. Records of
nodes unreachable for an hour are forgotten (`RecordTTL`).

**What other nodes reach here** is what this node exports, for the nodes
its ACL admits: their traffic arrives from their overlay address and leaves
with this node's address (masquerade), except the sources this node takes
untranslated (*Routed sources* below); new connections to anything else,
this host's own services included, are dropped (counter
`tunnel_in_dropped`). `0.0.0.0/0` means **the internet**: public addresses.
Private networks (10/8, 172.16/12, 192.168/16, 100.64/10, …) are reachable
only where they are exported explicitly — an exit does not open its LANs.

This node's own networks always leave through the host's routes, also for
logins whose internet goes through another node: its exports (except
`0.0.0.0/0`), `TUNNEL_TRANSIT_SOURCES`, and `TUNNEL_LOCAL_NETWORKS` for any
other network the host reaches through its own routers.

## Routed sources (no NAT)

By default every packet that crosses the mesh is translated twice: the
source node rewrites its clients and routed hosts to its overlay address,
the exporting node masquerades them to its own LAN address. Servers behind
a site then see only that site's gateway. When they must see the real
addresses, the **destination** lists the sources its LAN routes back to it:

```sh
ROUTED_SOURCES="10.241.0.0/16 10.221.0.0/24"   # on the node whose LAN routes these back to it
```

- Every node announces in its record its VPN pools in use (site pools,
  group pools with sessions), its `TUNNEL_TRANSIT_SOURCES` and its
  `ROUTED_SOURCES`. A node sending to another one skips its NAT for the
  sources that node lists; the destination does not masquerade them
  towards its own networks (its exports except `0.0.0.0/0`,
  `TUNNEL_TRANSIT_SOURCES`, `TUNNEL_LOCAL_NETWORKS`; counter `routed_kept`).
  The internet is always translated; so is everything not listed.
- This node's own pools may be listed too: its own clients then reach its
  networks with their addresses. Unlisted, they are translated on every
  interface but the tunnels (no silent "the LAN routes the pools back").
- Each listed range another node announces is routed in the main table
  into that node's interface (metric 7667, protocol 118), so the host and
  its LAN reach it there; replies to the sources' connections go back into
  the tunnel they came from anyway (conntrack mark). New connections from
  the LAN to VPN clients stay closed (the clients' own node drops them).
- *Mesh → Networks* (Routes the LANs need) shows the route the LAN routers need ("10.241.0.0/16 via
  <this host's address on that LAN>") and two problems: a listed range two
  nodes announce (the LAN can route it to one place only: give the nodes
  different pools; the default `10.250.0.0/18` is the same everywhere) and
  a listed range no node announces (a typo, or a group pool without
  sessions).
- What the destination's `site_allow` permits is unchanged; the sources
  only keep their addresses.

## Exits

The **candidates** for a destination are the nodes exporting a network that
contains it and whose ACL admits this node (an exit's `0.0.0.0/0` contains
public addresses only). Which one a client uses is decided per client:

- **No rule**: one candidate is used; several are **balanced** — each user
  (each routed host) gets one of them and keeps it while it is up. Nodes
  exporting a more specific network come first, the others are backups.
  The internet without a rule leaves through this host.
- **Rules of this gateway** (*Mesh → Networks*, or `TUNNEL_POLICY`, rules
  separated by `;` or new lines):

  | Rule | Effect |
  |---|---|
  | `192.168.1.0/24 pin office-a` | only office-a, even if others export it; nothing while it is down |
  | `10.20.0.0/16 failover dc1 dc2` | dc1; dc2 only while dc1 is down |
  | `0.0.0.0/0 balance lat nl` | clients spread over lat and nl, each stays on one |
  | `* deny test-site` | never test-site (`*` = every network) |

  The most specific network wins; `0.0.0.0/0` is the internet only, not
  every network. A rule may name this node itself: the host's routes.
- **Rules of groups** override the gateway's for the same network (deny
  rules of both always apply). In the IdP:

  ```json
  { "vpnRoutes": ["10.6.0.0/16", "0.0.0.0/0"],
    "vpnPolicy": { "0.0.0.0/0": "failover lat nl", "10.6.0.0/16": "pin lat" } }
  ```

  `vpnGateway: lat` is short for `"0.0.0.0/0": "pin lat"`, `vpnGateway:
  lat,nl` for `"0.0.0.0/0": "balance lat nl"`. What a user may reach is
  still only `vpnRoutes`: rules choose the way, never widen access. A login
  without `@group` has no internet; it keeps the groups' other rules.

**Failover.** When a client's exit (or every path to it) is down, the
client moves to the next candidate at once: open connections break (the
destination sees another address), new ones work. A node that comes back
takes its clients back only after it has been up for `TUNNEL_FAILBACK_HOLD`
(5 minutes), so a flapping node does not move them back and forth. With no
candidate left the traffic is dropped, never sent through the host's
default route. A changed rule moves clients at once, without reconnecting.

**Balance.** Users are spread by rendezvous hashing of the user name:
adding or losing a node moves only the clients of that node. Hosts routed
through this node (`TUNNEL_TRANSIT_SOURCES`) are spread by their address
over 64 buckets.

`vpnGateway` (and a rule for `0.0.0.0/0`) may also name an interface of
this host or an IPv4 next hop. A `vpnGateway` (or `EMERGENCY_GATEWAY`,
`TUNNEL_TRANSIT_GATEWAY`) equal to this node's own name means the host's
default route. Several gateways can therefore share one IdP: a group with
`vpnGateway: LV-EXIT` leaves through node LV-EXIT from every other gateway,
and directly on LV-EXIT itself.

*Mesh → Networks* shows every network with its rule, its exits in order
(up, down, or holding after a failure) and how many clients use each;
rules naming unknown nodes or networks nobody offers are flagged. A user's
page shows where each of their logins leaves. Metrics:
`vpngw_mesh_exit_clients{network,exit}`, `vpngw_mesh_failovers_total`.

**Routing.** Clients whose traffic goes the same ways share a *route set*:
a mark and two tables (networks of the mesh, internet exit). Sessions get
their set's mark (nftables map `sessmark`), routed hosts their bucket's
(`jhash` of the source address, map `transit_bucket`). Routing rules
(installed by vpngw, priorities 15000–15999):

```
15010+i fwmark 0x7667000i            lookup 15100+i                     # set i: networks of the mesh
15250   fwmark 0x76670000/0xffff0000 lookup main suppress_prefixlength 0  # the host's specific routes
15250+i fwmark 0x7667000i            lookup 15300+i                     # set i: internet exit
```

A set is installed before any client moves to it and removed after the last
one left. `0x76670000` alone means the host's routes (this site's own
networks).

## Transit traffic

Devices that use this host as their gateway (a LAN behind it) can reach the
networks of other nodes too: list their networks in
`TUNNEL_TRANSIT_SOURCES` (e.g. `192.168.10.0/24`). Forwarded packets from
these sources are marked in the `steer` chain (their bucket's route set)
and follow the exits like VPN clients; the other node sees them as this
node. Other sources and the host's own traffic keep the host's normal
routes.

Their remaining traffic (the internet) leaves through the host's default
gateway, or through a node that is an internet exit: choose it under
*Mesh → Nodes → this node → Settings → Internet for routed hosts*, or set
`TUNNEL_TRANSIT_GATEWAY=<node>` (several, `lat,nl`, are balanced; empty:
the rules for `0.0.0.0/0`). Destinations the host has specific routes
for (its LANs) stay local; if the chosen node is unreachable, that traffic
is dropped rather than sent through the host's default gateway.
With Docker installed, vpngw adds `DOCKER-USER` rules (comment
`vpngw-transit`) so these packets pass Docker's `FORWARD` policy.

Chosen **web sites** can leave through an exit while the rest of the internet
does not (domain proxy, like `vpnDomains` for VPN groups):

```sh
TUNNEL_TRANSIT_DOMAINS="youtube.com googlevideo.com *.com !google.com"  # names and subdomains; ! excludes
TUNNEL_TRANSIT_DOMAINS_GATEWAY=lat     # their exit; empty: TUNNEL_TRANSIT_GATEWAY
TUNNEL_TRANSIT_DOMAINS_DNS=8.8.8.8     # resolves them, queried through the exit
```

The hosts use this node's DNS server, the first address of
`VPN_DOMAIN_POOL` (`198.18.0.1` by default), e.g. from DHCP. It answers the
listed names with pool addresses, which the node translates to the real
ones and sends through the exit; other names go to the node's resolvers.
When this node is not the hosts' default gateway they also need a route to
`VPN_DOMAIN_POOL` through it (DHCP option 121). This works with and
without `OIDC_ISSUER`.

Without `OIDC_ISSUER` the gateway runs only the tunnels (no AnyConnect,
OpenVPN or IKEv2); transit is then the way traffic uses them.

## Roles

The same image serves every node; `OIDC_ISSUER` empty means tunnels only.

- **Site with a network** — exports its LAN (`TUNNEL_EXPORTS=10.6.0.0/16`):
  every node routes it here.
- **Internet exit** — exports `0.0.0.0/0`; groups choose it with
  `vpnGateway` or `vpnPolicy`, routed hosts with `TUNNEL_TRANSIT_GATEWAY`,
  everyone with a rule (`TUNNEL_POLICY`).
- **Gateway for local hosts** — `TUNNEL_TRANSIT_SOURCES`: hosts of this site
  reach the networks of other nodes (they route them via this node, or use
  it as their default gateway).
- **Transit** — a node with links to others passes their traffic on; nothing
  to configure. A mesh needs no link between every two nodes.
- **VPN gateway** — the above plus users (OIDC).

Keys: every node generates its own key pair on first start and keeps it
(encrypted) in its database; a join string carries it to the neighbour, so
nobody copies keys (by hand: *Mesh → Nodes → this node → Settings → Key*).
*New key…* there first asks every neighbour with a link whether it takes a
new key by itself, and lists the ones that do not: those without a link now
(they need the key by hand, or a new join) and those that declare the link
in their environment (`TUNNEL_PEER_<NAME>_PUBLIC_KEY` there). Confirmed, the
new public key goes to the neighbours over their links (the Noise session
proves who sends it), they store it, and the node restarts with it; the
overlay address, the PSKs and the path MTUs stay. For an hour its record
names the old key, so the other nodes drop the old record at once. To
manage keys yourself, set `TUNNEL_PRIVATE_KEY` (`docker run --rm
vpngw:latest keypair` prints a pair).
`make e2e-sites` runs three nodes in containers (a site with a network and
an exit, a gateway for its hosts, a transit node; two of them offer the same
networks: balance, pin, deny, failover and failback).

## Joining

A node that accepts links (every node does, on `0.0.0.0:444` by default:
`TUNNEL_LISTEN`) invites another one with a **join string**; nothing else
is copied between the two:

1. On the inviting node: *Mesh → Links → Invite a node* (the *Add node*
   button on Nodes, Links and Map leads there), or on its host
   `docker exec vpngw vpngw invite [-e host:port] [24h]`. Give the
   **address to connect to**: where the new node reaches this one, as the
   other side sees it — the load balancer's address in Kubernetes, the
   public one behind NAT. It is filled in with `TUNNEL_PUBLIC_ENDPOINTS`, or
   `VPN_HOSTNAME` with the `TUNNEL_LISTEN` ports, when that is set; change
   it as needed (host:port, several separated by commas, `tls://` or
   `aead://` for another transport). Valid for an hour, a day or a week;
   the string is shown once.
2. On the new node: paste it into *Mesh → Links → Join a mesh*, or run
   `vpngw join [-e host:port] '<string>'`, or start it with
   `TUNNEL_JOIN=<string>` (a node without any other tunnel settings joins
   this way; the variable is harmless to keep: a node linked with the
   string's node already ignores it). The panel shows the string's node and
   its **peer address**; change it (or give `-e`) when this node reaches
   that node at another address. It is kept as the link's address.

The new node connects to the inviting one with the string's one-time key;
in that handshake it tells its name, public key and overlay address, and
gets a fresh PSK for the link. The inviting node stores it as a neighbour
that connects to it, the new node stores the inviting one with the peer address
(the string's, or the one given); then they link like any neighbours, and what each offers is
announced in the mesh.

- The string is a secret until used: whoever has it can join the mesh. It
  works **once**; *Mesh → Links* lists the invitations (pending, used by
  which node, expired, revoked) and revokes pending ones. Ended ones are
  forgotten after a week.
- A join is refused, with the reason shown on the new node, when the
  invitation is used, expired or revoked, when the name (`NODE_NAME`) is
  taken in the mesh or too close to another (same interface name), when the
  node is linked already, or when its overlay address, set by hand there
  (`TUNNEL_ADDRESS`), is another node's. An automatic address that is taken
  is no refusal: the inviting node gives the new one a free address in the
  answer, and it moves there. Refusals and joins go to the journal of the inviting node.
- An unknown string key (a revoked invitation of a node that was reset, a
  wrong node) gets no answer, like any unknown key.
- More links between nodes of the mesh, for redundancy, are made the same
  way: the inviting node only checks that the name belongs to that node.

### Every node with every other, by itself

One join is enough: a node joined to any node of the mesh **links with
every other node by itself**, and they with it, so no node is a single
point of failure — not even the one everybody joined through. Every node
announces in its record that it does so (`TUNNEL_AUTO_LINKS`, on by
default) and where it is reached (`TUNNEL_PUBLIC_ENDPOINTS`, or
`VPN_HOSTNAME` with the `TUNNEL_LISTEN` ports). A node that sees another
such node reachable in the mesh stores a link to it (*Mesh → Links*, marked
**auto**): to the addresses of its record, with a PSK derived from the two
node keys, so the other end, doing the same, accepts it at once and
nothing secret is sent anywhere. The links are kept in the database: when
the node everybody joined through goes down, or a node restarts while it
is down, the others still reach each other directly.

- Where one end cannot reach the other (no address the other can connect
  to, a firewall between the two sites), the link stays down: traffic and
  records go through the other nodes, by the cheapest path, as for any
  missing link. *Mesh → Links* says which nodes carry it ("reached
  through"); a link that has never come up is not drawn on the map, and a
  link down while the mesh goes around it is a warning, not an error.
  Where neither end announces an address, no link is made.
- An automatic link follows its node's record: new addresses, a new name.
  A new key is passed on over the links as for any neighbour.
- *Disable* keeps two nodes apart (the link stays, disabled, and is not
  made again). *Delete* works once the node has left the mesh (no longer
  reachable); before that the link would come back, and the panel says so.
  *Edit* makes it a link set by hand: it keeps its PSK and no longer
  follows the record.
- Nodes of older versions announce nothing: they keep the links they have
  and get no new ones, and nothing changes for them. A mesh can be updated
  node by node; each updated node links with the updated ones.
- `TUNNEL_AUTO_LINKS=false` makes a node take part in none of this (a
  site that may only talk to its hub): it keeps the links made by joining
  or by hand, and the other nodes link with it only that way.

## Map

*Mesh* in the panel draws the mesh as this node sees it, updated every 3 s:
nodes (reachable or not, internet exit, VPN sessions), links (width =
traffic, colour = state, label = round trip and loss). Drag nodes to place
them; the places are saved on this node. Click a node for the path to it
(highlighted on the map), what it offers and what that means here, its
links; a link for its round trip, loss and traffic over the last hour.
*Show networks* (on by default) draws the networks the nodes offer (the
internet is the exit badge), tied to their nodes: solid when this node uses
that node for it, dashed for a backup, dotted when it is not used here (a
rule, the ACL, this node's own routes). A network offered by several nodes
is drawn once, between them. Click a network for the way to it, who offers
it and the rule. *Show users* adds the VPN users of every node, asked from
each node over the mesh (a node that does not answer is named). Both
toggles are remembered in the browser. Click a user for their routes, as
the node they are connected to decides them: per network they may reach,
the exit in use, the backups and the rule, with the path through the mesh
drawn on the map, and their traffic per exit (counted by the firewall per
session and interface: sets `usage_out`, `usage_in`).

*Trace* answers "where does this traffic go, and why?". Pick the node the
client is connected or routed to, the client (a VPN login of that node, the
address of a host routed through it, or nobody: a client without group
rules) and a destination (an address, a network, or a name the node
resolves). The node tells, with the inputs its firewall uses: whether the
client may reach it (vpnRoutes), whether the name is one of its vpnDomains
(domain proxy), the network of the mesh it falls in, the rule that decides
(the group's or TUNNEL_POLICY) and the exit with its backups and the path
to it; or that it stays on the node's own routes (its own networks, a
private network nobody offers, a host route that wins over the internet
exit) or is dropped. Without a particular client a balanced network names
every exit that takes some clients; a login or a routed host gets its own
share (a routed host by its firewall bucket). Every exit in use is then
asked what it does with the traffic: whether its exports and ACL take it
from that node, and where its host sends it. Without a destination the
trace lists every way of the client, like a user's routes. A user's and a
network's panel open the trace for them. Every trace also tells with which
source address the destination sees the client, hop by hop ([Reading "seen
as"](#reading-seen-as)), and the map labels the address on each stretch. A
group alone (`@group`, no particular user) is traced with its settings from
its members' claims: the what-if of the group pages.

## Configuration

Links can be added in the admin panel (*Mesh → Links*) or with environment
variables; links from the environment are read-only in the panel. Exports
can be changed in *Mesh → Nodes → this node → Settings → Offered to the mesh* and apply at once.

```sh
NODE_NAME=dc1                     # this node's name in the mesh (default: first label of VPN_HOSTNAME)
NODE_COUNTRY=LV                   # optional: its country on the map (default: from the address it is seen from)
TUNNEL_BANDWIDTH=1G               # optional: its uplink, bit/s, or down/up (500M/100M): the load of its links on the map
GEOIP_DB=                         # optional: an mmdb file or https URL for countries, or off (default: DB-IP's free database, downloaded)
TUNNEL_EXPORTS="10.20.0.0/16 0.0.0.0/0"   # what this node offers; 0.0.0.0/0 = internet exit
TUNNEL_EXPORT_ACL=                # nodes that may use it; empty = all
TUNNEL_PRIVATE_KEY=...            # optional; generated and kept encrypted when empty
TUNNEL_PSK=...                    # default PSK
TUNNEL_TRANSPORT=udp              # udp | aead | tls, for addresses written without one
TUNNEL_MTU=1320                   # see "MTU" below
TUNNEL_LISTEN=0.0.0.0:444         # default; where neighbours connect to us; several: 0.0.0.0:444, tls://0.0.0.0:8444; off: connect out only
TUNNEL_PUBLIC_ENDPOINTS=...       # optional: how others reach us (default: VPN_HOSTNAME with the TUNNEL_LISTEN ports); suggested for join strings
TUNNEL_JOIN=vpngw-join:...        # optional: join the mesh through another node on start (see "Joining")
TUNNEL_AUTO_LINKS=true            # default; link with every node of the mesh by itself (see "Every node with every other")
TUNNEL_ADDRESS=                   # optional: overlay address (default 10.255.x.y from the key, kept, moved on a clash)
TUNNEL_DEAD_AFTER=5s              # a link answering no probe this long is dropped and dialled again
TUNNEL_TRANSIT_SOURCES=...        # optional: local hosts that use this node as gateway
ROUTED_SOURCES=...                # optional: sources that reach this node's networks untranslated (see "Routed sources")
TUNNEL_POLICY="0.0.0.0/0 balance lat nl; 192.168.1.0/24 pin office-a"   # optional: exit rules (see "Exits")
TUNNEL_FAILBACK_HOLD=5m           # a node back after a failure takes its clients back after this long

# a neighbour we connect to: its addresses are tried in order
TUNNEL_PEER_GW_PUBLIC_KEY=<public key of the node>
TUNNEL_PEER_GW_ENDPOINT="gw.example.com:444, tls://gw-isp2.example.com:8444"

# a neighbour that connects to us
TUNNEL_PEER_OFFICE_PUBLIC_KEY=<public key of the node>
```

Less common, per link: `_TRANSPORT` (for addresses written without one),
`_PSK`, `_KEEPALIVE`, `_DISABLED`. Name links like the node they lead to
(its `NODE_NAME`). The settings of the time before the mesh
(`TUNNEL_PEER_<NAME>_SUBNETS`, `_EXIT`, `_ALLOW`, `_ADDRESS`, `_NAT`) are
refused at startup with what replaced them: each node exports its networks
itself.

What a user may reach comes from the IdP (`vpnRoutes` of the group); where it
goes comes from the mesh and the exit rules. The user's page in the admin
panel shows, for each login, the allowed networks, the node each of them
leaves through (with its backups and the rule) and where the internet goes.
The emergency admin uses `EMERGENCY_ROUTES` and `EMERGENCY_GATEWAY`. A
group whose internet should leave through node dc1 gets `vpnGateway: dc1`.

*Mesh → Nodes* lists every node this one knows: path (direct, or hops and
the neighbour it goes through), cost, overlay address and interface,
exports (and whether its ACL admits this node), its links with round-trip
times, traffic. *Mesh → Networks* shows where each network leaves.

## Addresses and NAT

### Reading "seen as"

Trace, a session's page, Networks and a group's page tell with which source
address the destination sees the client, hop by hop:

```
10.240.0.2 → 10.255.74.37 NAT at vpn-test → 10.201.0.1 masquerade at vpn-test2
10.240.0.0/20 → kept at vpn-test → kept at vpn-test3
10.50.0.7 → not translated at vpn-test
```

- **NAT at** the ingress node: into the mesh, to its overlay address,
  because the other node does not list the source in `ROUTED_SOURCES`.
- **masquerade at** the delivering node: to its address on the interface
  towards the destination (named in brackets). Always for the internet, and
  an upstream router may translate it again.
- **kept at**: the source keeps its address there (listed in that node's
  `ROUTED_SOURCES`, towards its own networks). The line then names the route
  its LAN routers need for the replies ("10.240.0.0/20 via 10.210.0.1").
- **not translated at**: a host routed through the node, sent on by that
  host's own routes; vpngw does not translate it (for the internet the
  host's gateway or an upstream router must).
- **domain proxy**: the destination's address changed at the ingress node
  (from its `VPN_DOMAIN_POOL` address to the real one); the source is not.
- A range instead of an address: no live session (the pool its address
  would come from). "not asked": the delivering node did not answer; the
  lines of a client's ways come from the records and name the delivering
  node's address only when a destination is traced.

Hover a hop for why it happens. Networks shows the routes each node's LAN
needs; Problems names a node that keeps this node's sources but cannot
route them back (another node announces the same addresses).

- Every node has an **overlay address**, unique in the mesh. By default
  `10.255.x.y`, derived from its key on first start and kept in the
  database (a new key keeps it). When two nodes announce the same address,
  one moves to the next free candidate of its key by itself: the automatic
  one if the other was set by hand, else the one whose key sorts higher
  (journal: "overlay address … is also used by node …: this node moved
  to …"). `TUNNEL_ADDRESS` sets it by hand; it then never moves, and two
  nodes with the same address set by hand are a problem. Every interface
  `gp-*` carries it.
- Traffic of VPN clients and routed hosts reaches other nodes with this
  node's overlay address (NAT in the node); the other node passes it on to
  its networks with its own address. Replies return into the interface they
  came from (conntrack mark per interface, rules 15500+i).
- Every node's overlay address is routed into its interface: a node can be
  pinged, and its own services stay closed (see above).

## Link health

Inside every tunnel the two nodes exchange probes about once a second (with
jitter, so they do not form a fixed heartbeat):

- **State** of a site in *Tunnels*: *up*; *degraded* when it loses more than
  5 % of the probes over the last 30 s or stopped answering for a few
  seconds; *down* with the reason; *waiting* for a site that connects to us.
  RTT and loss are shown for the session in use.
- **Dead links.** A tunnel that answers no probe for `TUNNEL_DEAD_AFTER`
  (5 s) is dropped and dialled again. When the host learns at once that the
  site is gone (ICMP port unreachable), the link goes down immediately.
- **Several addresses.** A site may have several endpoints, each with its
  transport (`host:port, tls://host2:8444`), e.g. through two ISPs or with
  TLS as a fallback where UDP is blocked. They are tried in order; while a
  later one is in use, the earlier ones are tried again every 30 s and the
  tunnel moves back to the first that answers. *Tunnels* shows each address
  with its last error and the one in use.
- **Why a site is down**, as the dialling side sees it: the name does not
  resolve; nothing listens on the port (ICMP); no route; *no answer* (the
  site does not know this node's key or has another key itself, or a
  firewall drops the traffic); the site closed the connection in the
  handshake (TCP transports: unknown key); *PSK mismatch* (the site knows our
  key but uses another PSK); TLS errors; probes no longer answered.
- **Refused connections**, as the listening side sees them, are listed in
  *Tunnels* with the address they came from: *unknown key* (with the key, and
  a button to add it as a site) or *not for this node's key* (the other side
  has another public key for this node). Clock differences above 90 s are
  refused too (replay protection): keep NTP running.
- **Older nodes** (before probes) are linked as before; their sessions show
  *no probes* and are only dropped when silent for 90 s.

Metrics (`/metrics`): `vpngw_mesh_link_up`, `vpngw_mesh_link_degraded`,
`vpngw_mesh_link_rtt_seconds`, `vpngw_mesh_link_loss_ratio`,
`vpngw_mesh_link_path_mtu`, `vpngw_mesh_link_bytes_total`,
`vpngw_mesh_link_reconnects_total` (label `site`) and
`vpngw_mesh_refused_total` (label `reason`).

## MTU

With the `udp` transport a tunnel packet is the inner packet plus 52 bytes
(IP, UDP, counter, tag), and random padding fills it up to the MTU.
`TUNNEL_MTU` is the largest inner packet; the two sides tell each other
theirs in the handshake and the tunnel uses the smaller one (the site's
interface `gp-*` gets it). Symptoms of a too large MTU: ping works, TCP
downloads stall.

What happens with packets of each size:

- Inside the tunnel every interface `gp-*` has the tunnel's MTU. TCP
  connections through it get their MSS clamped to fit, and larger packets
  with DF set get "fragmentation needed" back, so path MTU discovery works
  for VPN clients (OpenVPN, AnyConnect, IKEv2) and routed hosts alike.
- The tunnel's own UDP packets are sent without DF. On a path narrower than
  the MTU + 52 they are fragmented on the way and still arrive, but more
  slowly.
- If something on the path drops fragments, full-size packets vanish. Over
  `udp` the node finds this out itself: probes of increasing size (padded
  like data) find the largest size that crosses, and the interface MTU and
  MSS are lowered to it (*Tunnels* shows *path MTU*; the log says "the path
  carries N-byte packets"). The size is confirmed every minute and a larger
  one looked for every ten. It is kept per neighbour: after a restart the
  link starts with it and only confirms it (*Mesh → Links* shows *path MTU
  N (found)*). Nothing to set by hand; `TUNNEL_MTU` stays the ceiling.

`make e2e` and `make e2e-sites` check this: 1260-byte packets pass, larger
ones are signalled, 10 MB TCP transfers complete, also over a path narrower
than the tunnel and over one that drops fragments.

## Host requirements

- `net.ipv4.conf.all.rp_filter` 0 or 2 (loose). vpngw gives each `gp-*`
  interface the node's tunnel address, otherwise the kernel drops replies
  arriving on an interface without an address.
- The container needs `/dev/net/tun` and `NET_ADMIN` (already required).
