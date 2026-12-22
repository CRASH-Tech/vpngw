# Mesh of sites — design

Status: stages 0–5 done — links (probes, failover, reasons, path MTU), mesh
routing (records, transit, exports), exit policy (rules, group overrides,
balance, failover and failback), joining with a string and the mesh map
(topology, link history, networks, users of every node, their paths, trace);
see [tunnels.md](tunnels.md).

## Goals

1. **Join with one string.** A node prints a join string; pasting it on
   another node links the two. No keys, PSKs, MTUs or networks are copied by
   hand.
2. **Sites announce their networks.** What is behind a node is said by the
   node itself, not mirrored by hand on every other node.
3. **The operator still steers traffic.** For networks announced by several
   sites: pin one, never use another, or let them back each other up and
   share the clients.
4. **Full mesh with transit.** A reaches C through B without a direct A–C
   tunnel. Any number of sites. Every node links with every other by
   itself; one join is enough and no node is a single point of failure.
5. **Redundancy.** Several addresses per link, fast failure detection,
   automatic failover of paths and exits.
6. **Mesh map.** Interactive picture of nodes, links, load, networks and
   clients; clicking a user shows the paths their traffic can take and its
   traffic.

Non-goals: certificates (the deployment system provides them); compatibility
with standalone goproxy nodes — every node runs vpngw.

## Overview

```
          ┌──────── control: link-state, probes, queries ────────┐
   VPN    │                                                      │
 clients ─┤ ingress node ══ link ══ transit node ══ link ══ exit node ── network / internet
          │   policy picks            forwards by               delivers
          │   the exit node           destination node          (export ACL)
```

- A **node** is one vpngw. Its identity is its public key; its name
  (`NODE_NAME`) must be unique in the mesh.
- A **link** is an encrypted tunnel between two nodes (today's peer, without
  networks). Links are created by join strings.
- An **export** is a network a node offers to the mesh: its LANs, or
  `0.0.0.0/0` (it is an internet exit). Exports carry an ACL: which nodes may
  use them.
- The **ingress node** (where a VPN client or routed host is) chooses the
  **exit node** for each destination by policy. Transit nodes do not look at
  IP destinations: they forward by destination node. Overlapping networks at
  different sites are therefore no problem.

## Code ownership

`internal/goproxy` becomes part of the application (`internal/mesh`):
`scripts/sync-goproxy.sh` and the "do not edit" rule go away, and so do the
parts only a standalone goproxy needed (its web UI, peers file, `PUSH_ROUTES`,
`MASQUERADE`, env peers). Kept: Noise IKpsk2 handshake with Elligator2,
transports `udp`, `aead`, `tls`, padding/cover traffic, TUN handling.

The wire protocol has a version (2 since stage 1, told in the handshake).
Stage 1 stays compatible: control messages look like cover traffic to older
nodes, which are linked without probes. From stage 2 on, nodes refuse links
with another major version and say so in the panel; upgrading the mesh then
means upgrading every node.

## Links

- Each link has a list of endpoints (`host:port`, possibly via different
  ISPs) and an ordered list of transports, e.g. `udp` then `tls` when UDP is
  blocked. The dialer tries them in order and stays on the first that works;
  it moves back to a preferred one when it recovers.
- Either side may dial; every node accepts on `TUNNEL_LISTEN` (default
  `0.0.0.0:444`; a port taken by something else is a problem, not a stop;
  `off` turns it off). Two nodes that
  both listen keep one session (the one from the lower key wins).
- **Probes** on the control channel about every second (with jitter): RTT,
  loss over the last 30 s. A link is *down* after `TUNNEL_DEAD_AFTER` (5 s)
  without an answer, *degraded* above 5 % loss or after a few seconds
  without one. Probes replace "a session exists" as the meaning of *up*.
- **Down reasons** shown in the panel: name does not resolve, port refused
  (ICMP), no answer (wrong key, firewall on the path or at the site), protocol
  version mismatch, handshake rejected.
- **MTU** is negotiated in the handshake (minimum of both) and, over `udp`,
  checked with probes of increasing size; the link uses what passes.
  `TUNNEL_MTU` becomes an upper bound.

## Joining

On node A (*Mesh → Links → Invite a node*, reached by *Add node* on
Nodes, Links and Map, or `vpngw invite [-e host:port] [ttl]`), with the
address B connects to — given by the operator, filled in with
`TUNNEL_PUBLIC_ENDPOINTS` or `VPN_HOSTNAME` and the listen ports when set:
A creates a one-time join key pair, valid for one hour by default (at most
a week), keeps its public half as a pending invitation and prints:

```
vpngw-join:<base64url of {v, name, endpoints, A's public key, join private key, expires}>
```

On node B: paste it into *Mesh → Links → Join a mesh* (the peer address
from the string can be changed there), run `vpngw join [-e host:port] <string>`
or start B with `TUNNEL_JOIN=<string>` (nodes without OIDC have no portal
users but still have the panel).

The join happens inside one Noise handshake; no extra port, endpoint or
message type:

1. B connects to A with the **join key** as its static key. Message 1
   carries B's permanent public key, name and overlay address (encrypted to
   A, authenticated by the join key). A's authorizer sees an unknown key,
   finds it among its invitations and answers instead of refusing.
2. A checks the invitation (not used, expired or revoked), the name (free in
   the mesh, no interface clash), the key (not linked yet) and the overlay
   address; stores B as a neighbour that connects to it, with a fresh PSK;
   burns the invitation. Message 2 carries A's name and the PSK, or the
   reason for a refusal (shown on B). No session follows.
3. B stores A with the string's endpoints and the PSK and links with its
   own key.

A repeated request from the same key (message 2 lost over UDP) gets the same
answer; any other key gets "used already". A key that is no invitation is
refused like any unknown key (no answer). The string is a secret until
used: whoever has it can join the mesh. More links between already joined
nodes are made the same way, but are not needed (below).

### Every node with every other

Joining makes one link; the rest of the mesh is linked by the nodes
themselves, so a node that joined through X does not depend on X. Each
record says whether its node links with every node (`al`,
`TUNNEL_AUTO_LINKS`, on by default) and gives its endpoints (`ep`). The
owner of a node (`internal/tunnels/autolink.go`), whenever the mesh changes
and every 15 s, stores a link (source `auto`) to every node that is
reachable now and says `al`, with the endpoints of its record (the
dialable ones), unless a link with that key exists (set by hand, joined,
disabled). Nothing is negotiated: the PSK of such a link is
`BLAKE2s("vpngw-auto-link-psk:" ‖ X25519(a, B))`, which both ends compute
alone (`mesh.AutoPSK`; the static keys authenticate the session anyway,
Noise IK), and the other end stores the same link from our record. The
trust is that of the records: a node of the mesh vouches for the nodes it
floods.

- Stored, the links outlive the node they were learnt through and a
  restart while it is down.
- Where neither end can reach the other the link stays down and costs
  nothing: routing goes around it (link-state, cheapest path). Neither end
  dialable: no link. Never up: not on the map; down while the node is
  reached through others: a warning that names the way.
- The link follows the record (endpoints, name); a node's new key reaches
  its neighbours over the links as before.
- Disable keeps two nodes apart; delete is refused while the node is in the
  mesh (it would come back), allowed once it has left.
- Compatibility: older nodes send no `al` and ignore it in records; they
  get no automatic links and keep theirs. The database gains a column
  (`tunnel_peers.auto`) that older versions do not read: an automatic link
  is an ordinary one to them.

## Routing: link-state

Every node floods a **node record** over all its links with a sequence
number (its clock when made), every 30 s and on any change; neighbours
compare summaries every 10 s and request what they miss. Records of nodes
unreachable for an hour are dropped (their networks keep their interface
until then, so their traffic is dropped, not leaked). Records are not
signed: the mesh is one trust domain, and only configured keys form links
(signing with XEd25519 is a possible hardening):

- name, version, overlay address, whether it accepts links (endpoints);
- its links: neighbour, state, RTT, loss, throughput;
- its exports (networks; `0.0.0.0/0` = internet exit) and one ACL for all of
  them (all nodes, or listed nodes);
- summary: number of sessions, pools (for conflict warnings);
- its admin panel (`w`, `https://PORTAL_HOSTNAME:port/admin/`), so the panels
  of the other nodes link to it.

Every node thus has the whole topology and computes shortest paths to every
other node (cost from RTT and loss, with hysteresis so paths do not flap).

**Forwarding.** Data frames carry the source and destination node. A node
forwards a frame to the next hop towards its destination; the destination
delivers it into the kernel. Transit costs no IP lookups and needs no
knowledge of the networks.

**Kernel side.** Each remote node that is an exit for some policy, or sends
us traffic, gets a TUN `gp-<node>` (created on demand). What the kernel routes
into `gp-X` goes to node X wherever it is; what X sends to us comes out of
`gp-X`, so the existing reply routing (conntrack mark per tunnel) and NAT keep
working unchanged.

**New keys.** A node's new key is handed to its neighbours over the links
(control messages `rekey` and its answer, a check first, then the change);
they store it and drop the old key's record, and the node's record names
its previous key (`pk`) for an hour, so every other node drops that record
too and the new key gets the old interface name.

**Addresses.** Each node has an overlay address `10.255.x.y` derived from its
key once and kept, or set with `TUNNEL_ADDRESS`. A clash resolves itself:
the record says whether the address was set by hand (`af`), and the node
with the automatic address moves (of two automatic ones, the higher key);
a joining node whose automatic address is taken gets a free one in the join
answer. Every node's overlay address is routed into its interface. Traffic
leaving the ingress node is masqueraded to its overlay address, as with
`NAT=true` today; the exit node identifies the source node by it.

**Export ACL.** The exit node accepts traffic for an export only from nodes
its ACL allows (default: every node of the mesh). The mesh is one trust
domain: a joined node is our infrastructure. `0.0.0.0/0` is the internet:
private networks of an exit are reachable only where exported explicitly.

A network exported by several nodes is chosen per client by policy (below).

## Policy: choosing the exit

Candidates for a destination are the nodes exporting a network that contains
it (longest prefix first), reachable now, whose ACL admits us. Policy then
filters and orders them.

### Gateway rules (*Mesh → Networks*, or `TUNNEL_POLICY`)

| Network | Mode | Sites | Effect |
|---|---|---|---|
| `192.168.1.0/24` | pin | office-a | only office-a, even if others export it; nothing if it is down |
| `*` | deny | test-site | never use test-site as an exit |
| `10.20.0.0/16` | failover | dc1, dc2 | dc1; dc2 only while dc1 is down |
| `0.0.0.0/0` | balance | lat, nl | clients are spread over lat and nl; each client stays on one |

Without a rule: one candidate is used; several candidates are **balance**
(the most specific exporters first). The internet without a rule leaves
through the ingress node's host. The most specific rule wins; `0.0.0.0/0`
is the internet only, `*` every network; deny rules always apply. A rule may
name the node itself: the host's routes.

### Group overrides (IdP)

A group can override the gateway rules for its members (same syntax), e.g.:

```json
{ "vpnRoutes": ["10.6.0.0/16", "0.0.0.0/0"],
  "vpnPolicy": { "0.0.0.0/0": "failover lat nl", "10.6.0.0/16": "pin lat" } }
```

`vpnGateway: lat,nl` stays as a shorthand for `"0.0.0.0/0": "balance lat nl"`
(`vpnGateway: lat` = pin lat, as today). What a user may reach is still only
`vpnRoutes`; policy decides where it goes, never widens access.

### Stickiness and failover

- **balance** assigns each client one exit: rendezvous hashing of the user
  name (VPN clients) or source address (routed hosts) over the candidates.
  Adding or losing a node moves only the clients of that node.
- When the client's exit (or every path to it) is down, the client moves to
  the next candidate. Open connections break (the address the destination
  sees changes); new ones work at once.
- **Failback:** a client returns to its original exit only after it has been
  up for `TUNNEL_FAILBACK_HOLD` (default 5 minutes), so a flapping node does
  not move clients back and forth.
- No candidate left: traffic is dropped, never sent through the host's
  default route (as today).

### Data plane

Clients whose traffic goes the same ways share a *route set*: a mark and two
tables (the mesh's networks before the host's specific routes, the internet
exit after them). vpngw keeps an nftables map *client → set mark* for VPN
sessions and a `jhash` of the source address over 64 buckets for routed
hosts, each bucket with its set. A set is installed before clients move to
it and removed after the last one left. Failback without per-client state:
a node that comes back counts as available for its clients only after the
hold; until then everyone stays where they are.

## Mesh map (*Mesh*)

One SVG page, no external scripts, updated over SSE every 3 s: Mesh → Map in
the web UI (`web/src/components/MeshMap.vue`, the geometry in
`web/src/lib/meshmap.ts`; the classic `static/mesh.js` until U3 of
[rework.md](rework.md)). Any node shows the whole mesh: its own links live, the
rest from the link-state records.

Done:

- **Nodes** are cards: the country's flag, the name, an exit badge, the VPN
  sessions (each node puts its count in its record, refreshed with the
  records); the address it is seen from and its endpoint's name; then a row
  per range behind it: the networks only it offers (selectable), its VPN
  clients' pools, its routed hosts (`TUNNEL_TRANSIT_SOURCES`), the internet
  exit, each with a dot for what it is for this node. Positions are dragged
  and saved on this node (kv `mesh/positions`); unplaced nodes go on an
  ellipse. Ctrl + wheel (or a pinch) and the buttons zoom, dragging the
  background pans, *Fit* shows everything. By default (and with *Fit*) the
  map is drawn at its natural size, one unit a pixel, smaller when it does
  not fit: never magnified on a large screen; its height is that of what is
  drawn, at most what is left of the window below it.
- **Where a node is:** its endpoints come from its record; the address it
  is seen from is what its neighbours see: every record names, per link,
  the host the neighbour is seen from (`ra`: the source of the neighbour's
  own link, its address after any NAT, else the host dialled); this node's
  live links count first, public addresses win over private ones, names are
  resolved by the node serving the panel (cached for 10 minutes). Without
  any, its first endpoint's host, resolved.
- **Countries** (`internal/geoip`): the node serving the panel looks up the
  addresses nodes are seen from and the addresses users connect from in
  DB-IP's free *IP to Country Lite* database (CC BY 4.0), which every node
  downloads into `DATA_DIR/geoip/` on start when it is missing or older
  than 35 days: this month's file, last month's while this one is not out,
  and when DB-IP's server is out of reach (from some networks it is: the
  download stops after 16 KiB) the same database from jsDelivr
  (`@ip-location-db/dbip-country-mmdb`, which may lag behind). A download
  never replaces a newer file; a database built over 60 days ago is checked
  again daily, a failure is journalled and tried again the next day.
  `GEOIP_DB` names a file of one's own instead (a DB-IP or MaxMind country
  or city mmdb; *Problems* says when it does not open) or an https URL to
  download one from on the same schedule (one's own mirror), `off` turns
  countries off. Private, shared
  and special addresses have none. `NODE_COUNTRY` sets a node's country by
  hand (in its record), for nodes whose addresses say nothing (private
  ones, a provider registered elsewhere). Flags are emoji drawn with the
  Twemoji Country Flags font where the system has none (Windows); the map
  credits DB-IP when it shows a country from its database.
- **Links:** a lane each way, its width by that direction's traffic (log
  scale) and a flow moving its way, faster with more traffic; colour =
  state (degraded or loss over 1% is amber), or the load of a direction
  against its capacity: amber from 70 %, red from 90 %; dashed when down,
  grey when disabled. The label: RTT and loss, then the traffic each way in
  bit/s with an arrow, and the load when the capacity is known.
  `TUNNEL_BANDWIDTH` (in the record) is a node's uplink, `1G` or `500M/100M`
  for down/up; a direction carries what the sender's up and the receiver's
  down allow, one known is enough. A link both ends report is drawn once;
  its rates come from the byte counters in the records (received and sent
  per neighbour), tracked per reporting end so that two ends never mix.
- **Node panel:** country (and whether set by hand), the address it is seen
  from, its endpoints, its uplink, the path to it (every hop, from the shortest-path tree),
  exports and what each means for this node (offered here, in use, shares the
  clients, backup, left out by a rule, not offered to us, not used because it
  is a default route of the host), its links, traffic, record age, key.
  Selecting a node highlights the path on the map.
- **Link panel:** RTT, loss and throughput over the last hour, as one end
  measures it (this node when it is an end, otherwise asked from the other
  node); each way its traffic, capacity and load. Each node samples its
  links every 15 s and keeps one hour.
- **Show networks:** every network a node offers (not `0.0.0.0/0`: the exit
  badge) as a box tied to its node, the tie styled by the export's role here
  (in use, backup, down, not used); a network offered by several nodes is
  one box tied to all of them, placed where it covers the fewest links,
  nodes and boxes. Network panel: the path from here to the exits in use
  (highlighted), who offers it with their roles, the rule. Data from the map
  stream; no queries.
- **Show users:** VPN users beside their ingress node's card, a chip each
  (flag of the address they connect from, name, VPN address, the traffic
  now: ↓ to the user, ↑ from them, "idle" under 1 kbit/s); more than
  six are one bubble with the count that opens on a click. Fetched from
  every reachable node in parallel (4 s each); a node that does not answer
  is named, the others still show. Each session carries what the user may
  reach (vpnRoutes); a selected user lights the networks they may reach and
  dims the rest. User panel: login, group, protocol, VPN address, the
  address they connect from with its country, what they may reach, the
  traffic now and of this session, and the traffic history: the last hour
  by minute, 24 hours and 30 days, per node when several counted some.
- **Traffic history:** every node writes its sessions' traffic once a
  minute into its database, per user, by minute (kept two days), hour (40
  days) and day (400 days). Any node asks every reachable node (query
  `traffic`, body: the user name) for a user's series and sums them
  (`GET /api/users/{name}/traffic`: the sum, `nodes` each node's, `errors`);
  the user page's *Traffic* tab shows the same, with a row per node.
- **User paths:** clicking a user asks their ingress node (query `user`,
  body: the pool address) how its planner routes them, with the same inputs
  as the firewall (the user name, the group's exit rules): per network they
  may reach (vpnRoutes ∩ the destination), the exit in use, the backups in
  order, nodes a rule denies, the rule; the internet when they may reach it;
  the private networks nobody offers as the ingress node's own routes. Every
  exit comes with its path from the ingress node (its shortest-path tree,
  not the viewer's) and the user's traffic through it. The map draws the
  user to their node, then the hops to every exit: in use dotted, backups
  dashed, internet exits ringed, on to the network boxes.
- **Traffic per exit:** two dynamic nftables sets, `usage_out` and
  `usage_in`, keyed by *pool address . interface* with a counter per
  element (uploads counted in a postrouting filter chain after the forward
  chain accepted them, downloads in the forward chain before replies are
  accepted, in a rule of its own: a full set breaks its rule, never the
  accepting one). Interfaces map to exits: `gp-<node>` is that node,
  anything else the ingress host. Idle elements expire after an hour, a
  session's are deleted when it ends.
- **Trace:** *Trace* on the map asks a node (query `trace`, body: the
  destination and the client) where the traffic of one client to one
  destination goes. Clients: a VPN login of that node (the users with a
  password and the emergency admin, with the profile their sessions get),
  a host it routes (TUNNEL_TRANSIT_SOURCES; its key is its firewall
  bucket: `HostBucket` computes the kernel's `jhash` of the address, checked
  against a kernel), or none (gateway rules only). Destinations: an address,
  a network (its first address) or a name the node resolves; a name of the
  client's vpnDomains goes through the domain proxy, with the exit rules of
  its domain connections. The answer follows the firewall: the access check
  (vpnRoutes), the node's own networks (steer chain), overlay addresses, the
  most specific network of the mesh, the internet only for public
  addresses, the host's specific routes before the internet exit; then the
  rule (the group's or the gateway's), the exits in this client's order with
  their roles (in use, shares the clients, backup, waiting out the failback
  hold, down, bypassed), denied nodes, the path to each, and the decision in
  words. Without a particular client a balance names every exit that takes
  some clients. The asking node then asks every exit in use (query
  `deliver`) whether its exports and ACL take the traffic from the ingress
  node and how its host routes it (`ip route show table main match`).
  Without a destination the answer is every way of the client, as for a
  user's paths. Query `subjects` lists a node's logins and routed networks.

How other nodes are asked: **mesh RPC**, a control message (type 6) routed
by overlay address like data, through transit nodes: `dst | src | id | kind
| part/parts`, answers cut into 900-byte parts (at most ~1 MB), paced so a
burst does not overflow UDP buffers, one retry. Methods: `sessions`, `links`,
`user`, `subjects`, `trace`, `deliver`.
The asker is the node whose overlay address is the source; a node answers
only nodes it has a record of. Like data, this trusts every member of the
mesh (only nodes with a link reach it): any node can list the users of any
other. A query to an unreachable node fails at once.

## Configuration in the environment

Panel and environment stay equivalent, the environment fixed:

```sh
TUNNEL_LISTEN=0.0.0.0:444                      # the default
TUNNEL_PUBLIC_ENDPOINTS=gw1.example.com:444,gw1-isp2.example.com:444   # how others reach us
TUNNEL_EXPORTS=10.6.0.0/16 0.0.0.0/0          # what we offer to the mesh
TUNNEL_EXPORT_ACL=*                            # or node names
TUNNEL_JOIN=vpngw-join:...                     # join on first start
TUNNEL_POLICY="0.0.0.0/0 balance lat nl; 192.168.1.0/24 pin office-a"
TUNNEL_FAILBACK_HOLD=5m
```

`TUNNEL_PEER_<NAME>_SUBNETS/EXIT/ALLOW/ADDRESS/NAT` are gone (refused at
startup with what replaced them); `TUNNEL_PEER_<NAME>_PUBLIC_KEY/ENDPOINT`
remain for links set up without a join string.

## Metrics

Done: `vpngw_mesh_link_up`, `_degraded`, `_rtt_seconds`, `_loss_ratio`,
`_path_mtu`, `_bytes_total`, `_reconnects_total` per link;
`vpngw_mesh_node_reachable`, `_hops`, `_bytes_total` per node;
`vpngw_mesh_transit_bytes_total`; `vpngw_mesh_refused_total`;
`vpngw_mesh_exit_clients` per network and exit, `vpngw_mesh_failovers_total`.

## Stages

| # | Stage | Result |
|---|---|---|
| 0 | Own the code (done) | goproxy moved to `internal/mesh`, standalone-only parts removed |
| 1 | Links (done) | control channel, probes, down reasons, several endpoints and transports, MTU negotiation and path MTU search, metrics |
| 2 | Mesh routing (done) | link-state records, forwarding by destination node, TUN per remote node, exports and ACL replace SUBNETS/EXIT/ALLOW |
| 3 | Policy (done) | gateway rules, group overrides, per-client stickiness, failover/failback; panel pages and user page updated |
| 4 | Join (done) | invitations, join strings in the handshake, `TUNNEL_JOIN`, `vpngw invite` / `vpngw join` |
| 5 | Map (done) | mesh RPC, topology, load, node/link panels, link history, networks, users of every node, users' paths and traffic per exit, trace |
| 6 | Every node with every other (done) | records say `al`; links made by the nodes themselves, PSK from the two keys, kept in the database and in step with the records; no single point of failure after one join |

Each stage ships with e2e scenarios in containers (`make e2e-sites`, three
nodes since stage 2, to grow): transit A→B→C, two sites with the same network (pin, deny,
balance), exit failover and failback, link failover between endpoints, join.

## Open questions

- Does a joined node need approval on the inviting node, or is the one-time
  string enough? (Stage 4: the string is enough.)
- Should gateway rules be shared mesh-wide (flooded like records), or stay per
  node with the IdP as the shared part? (Proposed: per node first.)
