# Personal rules — plan

Users choose on the portal what goes through the VPN and what does not.
Agreed on 2026-12-23. A user only narrows what their groups give: never
more networks, never another exit.

## Rules

Each user has two kinds of lists. An entry is a network (`192.168.1.0/24`)
or a domain with its subdomains (`google.com` = `*.google.com`; `*.com`
for a top-level domain).

- **Not through the VPN, for every login**: exclusions only (home
  networks, a network behind another VPN, sites). An excluded network can
  be marked **has its own DNS** (see *DNS*).
- **Per login** (`alice`, `alice@vpn-internet`, `alice@vpn-dc1`): one list
  of rules. An entry without `!` means "only this through the VPN"; as soon
  as the list has one, the login is a whitelist. `!entry` excludes from it.

Limits: 100 networks and 500 domains per user, all lists together.

### What a login gets

1. Start with the group's profile: networks G, domains D, exit.
2. The login's list has entries without `!`: networks = G ∩ those,
   domains = those (within D when the group has `vpnDomains`).
3. Remove the login's `!` entries and the exclusions for every login.

Within the user's lists, and from now on within a group's `vpnRoutes`
too, the most specific entry decides, for networks as for domains:
`10.4.0.0/16, !10.4.5.0/24, 10.4.5.10/32` keeps 10.4.5.10. On a tie `!`
wins. (Today `!` in `vpnRoutes` always wins; docs/authentik.md already
describes the most specific rule.)

### Whitelisted domains

The client gets the gateway's DNS server. Listed names that resolve
inside G get a domain pool address and leave through the group's exit
(`vpnGateway`, without it the nearest internet exit); names inside the
group's networks reach those networks, so internal names such as
`jira.corp.lan` work. A listed name whose address is outside G gets its
real address: the client does not route it, it goes outside the VPN.
Other names are resolved by the gateway's resolvers and go outside the
VPN. A whitelist of networks only is a plain split tunnel: the client
keeps its own DNS.

### Excluded networks

They are never routed into the tunnel, on every protocol, and the
firewall does not let them through either.

- OpenVPN with internet access: `redirect-gateway` stays, each exclusion
  is one `route … net_gateway`; all 100 fit.
- AnyConnect and IKEv2: the client gets the complement (everything but
  the exclusions): about 24 routes per scattered /24, the limit is 200.
  Widening must never close an exclusion. When a login does not fit, the
  portal says so on save ("too many exclusions for AnyConnect and IKEv2:
  merge them or use OpenVPN") and that protocol refuses the login with
  the same message; the other protocols work.
- "Internet access" (the group has 0.0.0.0/0) becomes its own flag apart
  from "the routes are exactly 0.0.0.0/0": with exclusions the login still
  gets the full-tunnel DNS, Windows IKEv2 `SplitTunneling` off plus its
  routes, and so on.

### Excluded domains

- Split tunnel or whitelist: the gateway's DNS gives the real address,
  the client does not route it: outside the VPN. Works today.
- Internet access (full tunnel): when the session starts the gateway
  resolves the excluded names and removes their addresses from the routes
  (/32 each, within the route limits above): they go through the user's
  own provider. When an address changed since, or did not fit, the packet
  still enters the tunnel; the gateway knows from its DNS answers that the
  address is an excluded name and sends it to the internet from the node
  the user is connected to, not through `vpnGateway` (a set of client and
  address the DNS server fills, with a timeout, which steering skips).
  The portal lists the addresses that bypass the VPN and says "reconnect"
  when they are out of date.
- Excluded networks need no such thing: their packets never reach the
  gateway. Names of a private network (home, another VPN) are excluded
  with the network, not as domains.

### DNS

With internet access the client uses the gateway's DNS, and OpenVPN
pushes `block-outside-dns` on Windows; the macOS/iOS profile sets
`IncludeAllNetworks`. Both break another VPN's own DNS for its names.
When an excluded network is marked **has its own DNS**, neither is used
for that user: their names are resolved by the other VPN's client
(macOS, iOS, Linux systemd-resolved, Windows NRPT). The price, shown next
to the checkbox: Windows may then ask the home provider's resolvers too.

### Checks on save

- Error: an exclusion that covers the VPN pools, the domain pool, a mesh
  node's address or the gateway's own addresses; a whitelisted network
  outside G (with the part that is reachable: "of 10.0.0.0/8 only
  10.4.0.0/16"); over the limits.
- Warning: an exclusion that overlaps a group's networks ("192.168.1.0/24
  of vpn-dc1 becomes unreachable"); a login that does not fit AnyConnect
  or IKEv2.

### Changes during a session

A user's own change never disconnects them. The firewall and the DNS
server take the new rules at once (new sites work at once, removed ones
stop); routes change when the client reconnects. The portal says
"reconnect", for Windows IKEv2 and strongSwan on Android "download the
profile again" (their routes are in the profile). Changes of groups by
the IdP work as today.

## Pages

### Portal

- **Not through the VPN** card: the exclusions for every login, quick
  picks (`192.168.0.0/24`, `192.168.1.0/24`, `10.0.0.0/24`), the
  *has its own DNS* checkbox per network.
- **My logins** table replaces *My networks* and the profile buttons of
  *Connect*: a row per login with *Through the VPN* (networks, sites,
  exit), *Not through the VPN* (the login's and every login's exclusions,
  addresses that bypass now), *DNS*, *Mode* (all traffic, split, only
  listed) and *Profiles* (the files of the protocol and platform chosen in
  *Connect*). A row opens to edit the login's list, with the result shown
  before saving. *Connect* keeps the instructions.
- Notes on rows: "reconnect", "download again", "AnyConnect and IKEv2:
  too many exclusions".

### Admin panel

- User page, *Networks* tab: the same table, read-only, with the user's
  lists and a *Reset rules* button (journal: `rules.reset`; the user's
  changes: `rules.changed`).
- Sessions and the session page: the rules the session connected with
  (kept in the session's profile) and "rules changed since" when they no
  longer match.

### Map

- **Networks in the cards.** The boxes between the nodes go: each network
  is a row of every node card that offers it, with its role there
  (active, backup, transit via …). Hovering a network lights it in every
  card that has it; selecting a user lights the rows they may reach.
- **Users.** A chip with personal rules gets a mark; the user panel shows
  the session's rules (only through the VPN, not through the VPN,
  addresses that bypass now).

## Stages

Every stage: unit tests, docs, lab rollout and check, commit and push to
master.

### R1 — Rules in the policy

- `policy`: the rule lists, parsing and checks; the most specific entry
  for networks (groups too); the effective profile of a login from the
  group's profile and the user's rules; "internet access" apart from
  "exactly 0.0.0.0/0"; exclusions without widening over them; route
  counts per protocol.
- Tests: whitelist ∩ group, exclusions over a full tunnel, the most
  specific entry, limits, service ranges.

### R2 — Storage and API

- `store.User.Rules` (JSON, with the user like the password); the rules
  in the session's profile.
- Portal: `GET/PUT /api/me/rules`, `POST /api/me/rules/preview` (the
  logins as they would be). Admin: the rules in `GET /api/users/{name}`,
  `DELETE /api/users/{name}/rules`. Journal entries.
- Live sessions: firewall and DNS policy updated in place, no disconnect.

### R3 — Protocols

- OpenVPN `net_gateway` exclusions; AnyConnect and IKEv2 complements,
  refusal over the limit; Windows script, `.sswan`, `.mobileconfig`
  (`IncludeAllNetworks`, routes) from the effective profile.
- *Has its own DNS*: no `block-outside-dns`, no `IncludeAllNetworks`.

### R4 — Excluded domains with internet access

- Resolution when a session starts, /32 exclusions within the limits.
- DNS server: excluded names answered with real addresses and put in the
  client's bypass set; steering sends that set to the internet from this
  node.
- The addresses that bypass now, in the API.

### R5 — Portal and admin pages

- *Not through the VPN* card, *My logins* table with editing and
  preview, notes.
- Admin user page and session pages.

### R6 — Map

- Networks as rows of the node cards, the free network boxes removed,
  highlight across cards.
- The users' rules mark and panel.

### R7 — Docs and e2e

- README and docs/authentik.md (the most specific entry in `vpnRoutes`),
  a "Personal rules" section in docs/tunnels.md.
- e2e: a whitelist login, an excluded home network over a full tunnel,
  an excluded site reached outside the VPN.
