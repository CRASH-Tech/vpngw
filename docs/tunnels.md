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
- Every node **exports** what is behind it: `TUNNEL_EXPORTS`, its
  networks, and `0.0.0.0/0` if it is an internet exit. Who of the VPN users
  reaches a network is the IdP's call (`vpnRoutes`), not the node's. The
  one list also says, per network, what else it is:

  ```sh
  TUNNEL_EXPORTS="10.4.0.0/16 backup, 10.221.0.0/24 transit via lat,nl, 0.0.0.0/0"
  ```

  `backup` — this node carries the network only while no node offering it
  without the mark is reachable, for its own clients and routed hosts too
  (until 0.3.6 those always left through this host); `transit` — the network's
  hosts use this node as their gateway into the mesh (*Transit traffic*);
  `transit via a,b` — and reach the internet through those nodes. Every
  transit network of a node has the same `via`.
- Every node floods a **record** of itself over its links: its links (with
  round-trip time, loss, MTU), exports (backups marked), overlay address,
  version.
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
| the internet, no `vpnGateway` | the host's default gateway |
| the internet, `vpnGateway: <node>` | that node's interface (the node must export `0.0.0.0/0` to us) |
| a `vpnDomains` name (domain proxy) | the login's internet exit as above; the gateway resolves the name with `vpnDNS` through it too |
| a name the user excluded, on an internet login ([personal rules](#personal-rules)) | the host's routes (the internet from this node), whatever the `vpnGateway` |

A node that is known but unreachable keeps its interface: traffic only it
can carry is dropped, not sent through the host's default route. Records of
nodes unreachable for an hour are forgotten (`RecordTTL`).

**What other nodes reach here** is what this node exports: their traffic arrives from their overlay address and leaves
with this node's address (masquerade), except the sources this node takes
untranslated (*Routed sources* below); new connections to anything else,
this host's own services included, are dropped (counter
`tunnel_in_dropped`). `0.0.0.0/0` means **the internet**: public addresses.
Private networks (10/8, 172.16/12, 192.168/16, 100.64/10, …) are reachable
only where they are exported explicitly — an exit does not open its LANs.

This node's own networks always leave through the host's routes, also for
logins whose internet goes through another node: its exports (except
`0.0.0.0/0`), transit networks included. Only a network marked `backup`
(and not `transit`) goes through the node offering it without the mark
while one is up, else through this host. A network the host
reaches through its own routers belongs in `TUNNEL_EXPORTS` too.

## Routed sources (no NAT)

By default every packet that crosses the mesh is translated twice: the
source node rewrites its clients and routed hosts to its overlay address,
the exporting node masquerades them to its own LAN address. Servers behind
a site then see only that site's gateway. When they must see the real
addresses, the **destination** lists the sources its LAN routes back to it:

```sh
ROUTED_SOURCES="10.241.0.0/16 10.221.0.0/24"   # on the node whose LAN routes these back to it
```

In the panel it is *No NAT for* in the node's Settings tab (*Mesh → Nodes → this node*).

- Every node announces in its record its VPN pools in use (site pools,
  group pools with sessions), its transit networks and its
  `ROUTED_SOURCES`. A node sending to another one skips its NAT for the
  sources that node lists; the destination does not masquerade them
  towards its own networks (its exports except `0.0.0.0/0`; counter
  `routed_kept`).
  The internet is always translated; so is everything not listed.
- This node's own pools may be listed too: its own clients then reach its
  networks with their addresses. Unlisted, they are translated on every
  interface but the tunnels (no silent "the LAN routes the pools back").
- Each listed range another node announces is routed in the main table
  into that node's interface (metric 7667, protocol 118), so the host and
  its LAN reach it there; replies to the sources' connections go back into
  the tunnel they came from anyway (conntrack mark). New connections from
  the LAN to VPN clients stay closed (the clients' own node drops them).
- *Mesh → Networks* (LAN routes) shows the route the LAN routers need ("10.241.0.0/16 via
  <this host's address on that LAN>") and two problems: a listed range two
  nodes announce (the LAN can route it to one place only: give the nodes
  different pools; the default `10.250.0.0/18` is the same everywhere) and
  a listed range no node announces (a typo, or a group pool without
  sessions).
- What the destination's `site_allow` permits is unchanged; the sources
  only keep their addresses.

## Exits

The **candidates** for a destination are the nodes exporting a network that
contains it (an exit's `0.0.0.0/0` contains public addresses only). They
rank:

1. this host itself (its own networks stay here), unless it marks the
   network `backup`;
2. the node exporting the more specific network;
3. the nodes without the `backup` mark, nearest first;
4. the nodes with `backup`: this host first, then the nearest.

Mark a network `backup` with the same prefixes as the node it backs up: a
more specific one wins whatever the mark.

*Nearest* is the path cost from this node: the round-trip times of the links
on the way, plus their loss. The internet leaves through this host, unless
the client's group has a **`vpnGateway`**:

```json
{ "vpnRoutes": ["0.0.0.0/0"], "vpnGateway": "lat,nl" }
```

Its traffic then leaves through the nearest of these nodes that is up;
while none is, through the nearest internet exit (a node exporting
`0.0.0.0/0`, this host too if it does); with no exit at all it is dropped,
never sent through the host's default route. What a user may reach is still
only `vpnRoutes`: `vpnGateway` chooses the way, never widens access. A login
without `@group` has no internet.

**Sticky.** The exit in use keeps the traffic while it is up, also when
round-trip times change, so connections are not moved. When it (or every
path to it) goes down, the traffic moves to the next candidate at once:
open connections break (the destination sees another address), new ones
work. A higher ranking node that was down takes the traffic back only after
it has been up for 5 minutes, so a flapping node does not move it back and
forth; when the exit in use goes down, such a node is still taken before a
lower ranking one. In the first 30 seconds of a choice (after a start, before the
round-trip times are measured) it still moves to a nearer node of the same
rank. All clients of this node with the same `vpnGateway` use the same exit.

`vpnGateway` may also name an interface of this host or an IPv4 next hop. A `vpnGateway` (or a
`transit via`) equal to this node's own name means the host's
default route. Several gateways can therefore share one IdP: a group with
`vpnGateway: LV-EXIT` leaves through node LV-EXIT from every other gateway,
and directly on LV-EXIT itself.

*Mesh → Networks* shows every network with its exits, best first (in use,
up, down, or holding after a failure, with the path cost) and how many
clients use each, and the groups' `vpnGateway` values; names that are no
node, interface or next hop here, or nodes that are no internet exit, are
flagged. A user's
page shows where each of their logins leaves. Metrics:
`vpngw_mesh_exit_clients{network,exit}`, `vpngw_mesh_failovers_total`.

**Routing.** Clients whose traffic goes the same ways share a *route set*:
a mark and two tables (networks of the mesh, internet exit). Sessions get
their set's mark (nftables map `sessmark`), routed hosts theirs (chain
`transit_mark`). Routing rules
(installed by vpngw, priorities 15000–15999):

```
15010+i fwmark 0x7667000i            lookup 15100+i                     # set i: networks of the mesh
15250   fwmark 0x76670000/0xffff0000 lookup main suppress_prefixlength 0  # the host's specific routes
15250+i fwmark 0x7667000i            lookup 15300+i                     # set i: internet exit
```

A set is installed before any client moves to it and removed after the last
one left. `0x76670000` alone means the host's routes (this site's own
networks).

## Personal rules

What a login gets from its group (`vpnRoutes`, `vpnDomains`, `vpnGateway`),
the user may narrow on the portal: never more networks or names, never
another exit. Nothing is set by the operator; the panel shows a user's
rules on the user page (*Logins*, with *Reset rules* and the user's
profiles) and the settings each session connected with. The design and its reasons: [user-rules.md](user-rules.md).

An entry is a network (`192.168.1.0/24`), a name with its subdomains
(`example.com`; `*.com` for a top-level domain) or `*`, every name. Each
login (`alice`, `alice@vpn-internet`; *My logins → Rules*) has its own list:
an entry without `!` means "only this through the VPN" — one such entry
makes the login a whitelist; `!entry` goes direct (a home network, a network
behind another VPN, a site). *Use VPN DNS* off keeps the client's own
resolvers usable (below).

As in `vpnRoutes`, the most specific entry decides (on a tie the `!`):
`!10.0.0.0/8` and `10.4.0.0/16` leave 10.4.0.0/16 through the VPN. Limits: 100 networks and 500 names per user. Every change is previewed
on the portal before it is saved; errors (an exclusion over the VPN pools or
`VPN_DOMAIN_POOL`, a whitelisted network the login does not give at all,
rules with which a login reaches nothing, the limits) refuse the save,
warnings (a network given only in part, an exclusion without effect, a login
too long for AnyConnect and IKEv2) are shown on the login's row. The gateway's
own addresses and the mesh's nodes may be excluded: clients reach them
outside the tunnel anyway.

| Rule | The client | The gateway |
|---|---|---|
| excluded network, split tunnel | not routed | the firewall drops it |
| excluded network, internet login | OpenVPN: `redirect-gateway` and `route … net_gateway` per exclusion; AnyConnect and IKEv2: the complement (everything but the exclusions) as routes or traffic selectors, never widened over an exclusion | the firewall drops it |
| whitelisted networks only | a plain split tunnel; the client keeps its own DNS | — |
| whitelisted names | the gateway's DNS server (the first address of `VPN_DOMAIN_POOL`) | a name whose address is in the login's networks gets a pool address and leaves like the network: through the mesh, or for the internet through the login's exit (`vpnGateway`, else the nearest internet exit); a name outside them gets its real address, which the client does not route: outside the VPN; other names are resolved as usual and stay outside it |
| excluded name, split tunnel or whitelist | its real address is not routed: outside the VPN | — |
| excluded name, internet login | the gateway's DNS server; the packets still enter the tunnel | sends them to the internet from the node the user is connected to, not through `vpnGateway` (below) |
| `*` with `!*.ru` | only the domain pool and the listed networks are routed | every name gets a pool address, the excluded ones their real address: outside the VPN, through the user's provider; traffic without DNS (addresses typed in, browsers with their own DNS over HTTPS) goes outside the VPN too |

**Excluded names of an internet login.** The client routes by address, so
the gateway's DNS server marks the way: it resolves an excluded name with
this node's resolvers, answers the real addresses (HTTPS and SVCB records
empty) and puts each into the set `bypass` (*client . address*) for the
answer's TTL plus a minute (5 minutes at least, a day at most). A new
connection of the client to such an address gets the conntrack mark
`0x76690000` and the host's routes for its whole life (counter
`bypassed`): it leaves from this node to the internet, while the rest of the
login's internet goes through its exit. Private addresses keep the login's
routes. Nothing leaks: traffic without DNS stays in the tunnel. The
portal's *My logins* and the map show the addresses that bypass the exit
now. A new profile (changed rules or groups) and the end of the session
drop the client's elements. Names of a private network (home, another VPN)
are excluded with the network, not as names.

**DNS.** An internet login uses the gateway's DNS (`block-outside-dns` for
OpenVPN on Windows, `IncludeAllNetworks` in the Apple profile). Both break
another VPN's DNS for its own names, so *Use VPN DNS* off turns them off
for that login, and the Windows script sets no VPN
interface metric: the other VPN's client resolves its names (macOS, iOS,
systemd-resolved, Windows NRPT); Windows may then also ask the home
provider's resolvers.

**AnyConnect and IKEv2.** The complement of scattered exclusions takes about
24 routes per /24; with more than 200 these two protocols refuse the login
("too many exclusions for AnyConnect and IKEv2: merge them or use
OpenVPN"), its IKEv2 downloads too, and the portal warns on save; OpenVPN
keeps working. An internet login with exclusions is a split tunnel of the
complement to IKEv2 clients, with every name sent to the gateway's DNS
server (Windows: `SplitTunneling` with the VPN interface's metric at 1;
Apple: the empty match domain; strongSwan on Android: the exclusions as
`excluded`). Their split routes leave out 0.0.0.0/8.

**During a session.** A user's change never disconnects them: the firewall
and the DNS server take the new rules at once (sites follow at once), routes
when the client reconnects. The portal says *reconnect*, and for Windows
IKEv2 and strongSwan on Android *download the profile again* (their routes
are in the profile). The session keeps the profile its routes came with;
the panel and the map mark sessions whose rules changed since. Journal:
`rules.changed` (by the user), `rules.reset` (by an administrator).
Rules saved earlier never stop a login when its groups change: entries that
no longer apply are shown with a note. The emergency administrator has no
rules.

## Transit traffic

Devices that use this host as their gateway (a LAN behind it) can reach the
networks of other nodes too: mark their networks `transit` in
`TUNNEL_EXPORTS` (e.g. `192.168.10.0/24 transit`). Forwarded packets from
these sources are marked in the `steer` chain (their route set)
and follow the exits like VPN clients; the other node sees them as this
node. Other sources and the host's own traffic keep the host's normal
routes.

Their remaining traffic (the internet) leaves through the host's default
gateway, or through a node that is an internet exit: `192.168.10.0/24
transit via lat` (several, `via lat,nl`: the nearest that is up, like a
`vpnGateway`; no `via`: the host's default gateway). Destinations the host
has specific routes for (its LANs) stay local; with no exit left, that
traffic is dropped rather than sent through the host's default gateway.
With Docker installed, vpngw adds `DOCKER-USER` rules (comment
`vpngw-transit`) so these packets pass Docker's `FORWARD` policy.

Chosen **web sites** can leave through an exit while the rest of the internet
does not (domain proxy, like `vpnDomains` for VPN groups):

```sh
TUNNEL_TRANSIT_DOMAINS="youtube.com googlevideo.com *.com !google.com"  # names and subdomains; ! excludes
TUNNEL_TRANSIT_DOMAINS_GATEWAY=lat     # their exit; empty: the transit networks' via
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
  `vpnGateway`, transit hosts with `transit via`.
- **Gateway for local hosts** — a `transit` network: hosts of this site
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
overlay address and the path MTUs stay. For an hour its record
names the old key, so the other nodes drop the old record at once. To
manage keys yourself, set `TUNNEL_PRIVATE_KEY` (`docker run --rm
vpngw:latest keypair` prints a pair).
`make e2e-sites` runs three nodes in containers (a site with a network and
an exit, a gateway for its hosts, a transit node; two of them offer the same
networks: the nearest, the backup, failover and failback).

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
in that handshake it tells its name, public key and overlay address. The
link's PSK both derive from the two node keys, as for every link, so no
secret is sent. The inviting node stores it as a neighbour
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
announces in its record that it does so and where it is reached (`TUNNEL_PUBLIC_ENDPOINTS`, or
`VPN_HOSTNAME` with the `TUNNEL_LISTEN` ports). A node that sees another
such node reachable in the mesh stores a link to it (*Mesh → Links*, marked
**auto**): to the addresses of its record; the PSK of every link is
derived from the two node keys, so the other end, doing the same, accepts it at once and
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
  *Edit* makes it a link set by hand: it no longer follows the record.
- Nodes of older versions announce nothing: they keep the links they have
  and get no new ones, and nothing changes for them. A mesh can be updated
  node by node; each updated node links with the updated ones.
- Keeping two nodes apart is *Disable* on the link (above); a firewall
  rule does the same for a whole site.

## Map

*Mesh* in the panel draws the mesh as this node sees it, updated every 3 s:
nodes (reachable or not, internet exit, VPN sessions), links (width =
traffic, colour = state, label = round trip and loss). Drag nodes to place
them; the places are saved on this node. Click a node for the path to it
(highlighted on the map), what it offers and what that means here, its
links; a link for its round trip, loss and traffic over the last hour.
*Show networks* (on by default) lists the networks a node offers as rows of
its card (the internet is the exit badge), with the role there in short: in
use, backup, down, not used (this node's own routes). A network offered by
several nodes is a row of each of them; hovering one lights it in every
card. Click a network for the way to it and who offers it. *Show users*
adds the VPN users of every node, asked from each node over the mesh (a
node that does not answer is named); a user with [personal
rules](#personal-rules) gets a mark (amber: the session's routes are of
earlier rules), and their panel shows the rules and an internet login's
reach as "internet less …". Both
toggles are remembered in the browser. Click a user for their routes, as
the node they are connected to decides them: per network they may reach,
the exit in use and the backups, with the path through the mesh
drawn on the map, and their traffic per exit (counted by the firewall per
session and interface: sets `usage_out`, `usage_in`).

*Trace* answers "where does this traffic go, and why?". Pick the node the
client is connected or routed to, the client (a VPN login of that node, the
address of a host routed through it, or nobody: a client without group
vpnGateway) and a destination (an address, a network, or a name the node
resolves). The node tells, with the inputs its firewall uses: whether the
client may reach it (vpnRoutes), whether the name is one of its vpnDomains
(domain proxy), the network of the mesh it falls in, the vpnGateway that
decides the internet and the exit with its backups and the path to it; or
that it stays on the node's own routes (its own networks but those marked
`backup`, a private network
nobody offers, a host route that wins over the internet exit) or is
dropped. Every exit in use is then
asked what it does with the traffic: whether its exports take it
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
GEOIP_DB=                         # optional: an mmdb file or https URL for countries, or off (default: DB-IP's free database, downloaded)
TUNNEL_EXPORTS="10.20.0.0/16, 10.4.0.0/16 backup, 192.168.10.0/24 transit via lat, 0.0.0.0/0"   # behind this host; marks: backup, transit [via nodes]; 0.0.0.0/0 = internet exit
TUNNEL_PRIVATE_KEY=...            # optional; generated and kept encrypted when empty
TUNNEL_TRANSPORT=udp              # udp | aead | tls, for addresses written without one
TUNNEL_LISTEN=0.0.0.0:444         # default; where neighbours connect to us; several: 0.0.0.0:444, tls://0.0.0.0:8444; off: connect out only
TUNNEL_PUBLIC_ENDPOINTS=...       # optional: how others reach us (default: VPN_HOSTNAME with the TUNNEL_LISTEN ports); suggested for join strings
TUNNEL_JOIN=vpngw-join:...        # optional: join the mesh through another node on start (see "Joining")
TUNNEL_ADDRESS=                   # optional: overlay address (default 10.255.x.y from the key, kept, moved on a clash)
ROUTED_SOURCES=...                # optional: sources that reach this node's networks untranslated (see "Routed sources")

# a neighbour we connect to: its addresses are tried in order
TUNNEL_PEER_GW_PUBLIC_KEY=<public key of the node>
TUNNEL_PEER_GW_ENDPOINT="gw.example.com:444, tls://gw-isp2.example.com:8444"

# a neighbour that connects to us
TUNNEL_PEER_OFFICE_PUBLIC_KEY=<public key of the node>
```

Less common, per link: `_TRANSPORT` (for addresses written without one),
`_KEEPALIVE`, `_DISABLED`. No PSK is configured: every link's PSK is
derived from the two node keys, and tls endpoints are not checked (the
node keys authenticate the link; TLS only makes it look like HTTPS). Name links like the node they lead to
(its `NODE_NAME`). The settings of the time before the mesh
(`TUNNEL_PEER_<NAME>_SUBNETS`, `_EXIT`, `_ALLOW`, `_ADDRESS`, `_NAT`, `_PSK`) are
refused at startup with what replaced them: each node exports its networks
itself.

What a user may reach comes from the IdP (`vpnRoutes` of the group); where it
goes comes from the mesh and the group's `vpnGateway`. The user's page in
the admin panel shows, for each login, the allowed networks, the node each
of them leaves through (with its backups) and where the internet goes.
The emergency admin reaches every network, the internet through this host. A
group whose internet should leave through node dc1 gets `vpnGateway: dc1`.

*Mesh → Nodes* lists every node this one knows: path (direct, or hops and
the neighbour it goes through), cost, overlay address and interface,
exports (backups marked), its links with round-trip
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
- **Dead links.** A tunnel that answers no probe for 5 s is dropped and dialled again. When the host learns at once that the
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
  handshake (TCP transports: unknown key); TLS errors; probes no longer
  answered.
- **Refused connections**, as the listening side sees them, are listed in
  *Mesh → Links* (Refused) with the address they came from: *unknown key* (with the key, and
  a button to add it as a link) or *not for this node's key* (the other side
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

Nothing to set. A link carries inner packets of up to 1320 bytes; with the
`udp` transport a tunnel packet is the inner packet plus 52 bytes (IP, UDP,
counter, tag), 1372 bytes in all, and random padding fills it up to the MTU.
Over `udp` each link measures what its path carries and goes below 1320 when
needed (below); `aead` and `tls` links keep 1320, the stream below them
splits it. The interface `gp-*` of a node gets the smallest MTU on the path
to it (10 bytes less when it is reached through other nodes).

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
  N (found)*). It never goes above 1320.

`make e2e` and `make e2e-sites` check this: 1320-byte packets pass, larger
ones are signalled, 10 MB TCP transfers complete, also over a path narrower
than the tunnel and over one that drops fragments.

## Host requirements

- `net.ipv4.conf.all.rp_filter` 0 or 2 (loose). vpngw gives each `gp-*`
  interface the node's tunnel address, otherwise the kernel drops replies
  arriving on an interface without an address.
- The container needs `/dev/net/tun` and `NET_ADMIN` (already required).
