# Personal rules — plan

Users choose on the portal what goes through the VPN and what does not.
Agreed on 2026-12-23. A user only narrows what their groups give: never
more networks, never another exit.

## Rules

Each login (`alice`, `alice@vpn-internet`, `alice@vpn-dc1`) keeps all its
rules (2026-12-23: the list for every login is gone). An entry is a
network (`192.168.1.0/24`), a domain with its subdomains (`example.com` =
`*.example.com`; `*.com` for a top-level domain) or `*`, every name
(without `!`).

- An entry without `!` means "only this through the VPN"; as soon as the
  list has one, the login is a whitelist. `!entry` goes direct.
- **Use VPN DNS** (on unless turned off, `own_dns` in the API): off, the
  client's own resolvers stay usable on a login with the internet (see
  *DNS*).

Rules saved with the old list for every login get its entries in each of
the user's logins, and its *has its own DNS* as *Use VPN DNS* off.

Limits: 100 networks and 500 domains per user, all lists together.

### What a login gets

Start with the group's profile: networks G, domains D, exit. In the
login's list the most specific entry decides, for networks as for
domains: `!10.0.0.0/8` and `10.4.0.0/16` leave 10.4.0.0/16 through the
VPN. On a tie `!` wins. Without entries lacking
`!`, the list starts from "everything"; with them, from nothing. The
login gets G ∩ the list, and the names of D the list allows (without D:
the names the list includes).

The most specific entry also decides within a group's `vpnRoutes` now:
`10.4.0.0/16, !10.4.5.0/24, 10.4.5.10/32` keeps 10.4.5.10 (before, `!`
always won).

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
  gets the full-tunnel DNS, but to IKEv2 clients it is a split tunnel of
  the complement (a full tunnel would send the exclusions in too):
  Windows `SplitTunneling` on with the complement's routes and the VPN
  interface's metric at 1, so that its DNS server comes first; Apple
  `IncludeAllNetworks` and `OverridePrimary` off, every name (the empty
  match domain) to the gateway's DNS server; strongSwan on Android the
  server's selectors and the exclusions as `excluded`.
- Split routes of AnyConnect and IKEv2 leave out 0.0.0.0/8 ("this
  network"): openconnect takes a route to 0.0.0.0 for the default one.

### Excluded domains

The client routes by address, never by name: the gateway's DNS chooses
the address it answers, not the way the client sends it. Addresses are
not resolved ahead into routes (they change, they are shared, they eat
the route limits). So:

- Split tunnel or whitelist: the gateway's DNS gives the real address,
  the client does not route it: outside the VPN.
- Internet access (full tunnel, no entry without `!`): the client gets
  the gateway's DNS server when the user excludes names. An excluded
  name's packets still enter the tunnel; the gateway knows from its DNS
  answers that the address is an excluded name and sends it to the
  internet from the node the user is connected to, not through
  `vpnGateway` (a set of client and address the DNS server fills, with a
  timeout, which steering skips). Nothing leaks: traffic without DNS
  stays in the tunnel too.
- Every name through the VPN, the excluded ones through the user's own
  provider: `*` with `!*.ru`. Only the domain pool (and the networks
  listed) is routed; the gateway answers every name with a pool address
  except the excluded ones, which get their real address. The price:
  traffic without DNS (addresses typed in, some games and calls, browsers
  with their own DNS over HTTPS) goes outside the VPN.
- Excluded networks need no such thing: their packets never reach the
  gateway. Names of a private network (home, another VPN) are excluded
  with the network, not as domains.

With `*` every name a user visits holds a pool address for an hour:
`VPN_DOMAIN_POOL` is now `198.18.0.0/15` by default (131 072 addresses).

### DNS

With internet access the client uses the gateway's DNS, and OpenVPN
pushes `block-outside-dns` on Windows; the macOS/iOS profile sets
`IncludeAllNetworks`. Both break another VPN's own DNS for its names.
With *Use VPN DNS* off, neither is used on that login: another VPN's
names are resolved by its client (macOS, iOS, Linux systemd-resolved,
Windows NRPT). The price: Windows may then ask the home provider's
resolvers too.

### Checks on save

- Error: an exclusion that covers the VPN pools or the domain pool (the
  gateway's own addresses and the mesh's nodes may be excluded: clients
  reach the server outside the tunnel anyway); a whitelisted network
  the login does not give at all; rules with which a login reaches
  nothing; invalid entries; over the limits.
- Warning: a whitelisted network the login gives only in part ("of
  10.0.0.0/8 the login gives only 10.4.0.0/16"); an exclusion that
  overlaps a split tunnel's networks ("10.4.5.0/24 of this login's
  networks become unreachable"); a login that does not fit AnyConnect or
  IKEv2; an exclusion with no effect (in a whitelist, one outside every
  entry it lists: "has no effect, the login sends only what is listed").

Rules saved earlier never stop a login when the groups change: entries
that no longer apply are shown with their note.

### Changes during a session

A user's own change never disconnects them. The firewall and the DNS
server take the new rules at once (new sites work at once, removed ones
stop); routes change when the client reconnects. The portal says
"reconnect", for Windows IKEv2 and strongSwan on Android "download the
profile again" (their routes are in the profile). Changes of groups by
the IdP work as today.

## Pages

### Portal

Reworked 2026-12-23 (mockups agreed with the user): short labels, no
helper text, no examples, no presets.

- **Connect**: protocol and device in one row (selects on a phone), the
  server; a short table of what the app needs (with copy; profiles are a
  link to *My logins*, no user name row: the logins are there), its
  *Password* row is the password itself (show, copy, how long it is valid,
  *New*), two or three steps, a command where there is one, the manual
  setup folded.
- **My logins**: a row per login, a card on a phone, columns *Login*
  (with copy, a green dot while connected), *Exit* (the internet's exit
  node, or the node the portal runs on without the internet, with its
  country's flag), *Via VPN*, *Direct* (and "rest" when the login is not a
  full tunnel), *VPN DNS*, *Profile* (the file of the protocol and
  platform chosen in *Connect*), *Rules*. *Rules* turns the row into its
  editor: a list under *Via VPN* (only these; empty, it shows what the
  group gives), a list under *Direct*, one entry a line (paste several at
  once), *Use* under *VPN DNS* (logins with the internet), *Save* and
  *Cancel* at the end. The row shows what the rules would do before they
  are saved.
- Notes under a row only when there are some: "reconnect", "download
  again", "AnyConnect and IKEv2: too many exclusions", the notes of the
  rules.
- **Active connections**: a table, cards on a phone.

### Admin panel

Reworked 2026-12-23 in the portal's style (mockups agreed with the
user): no subtitles or footnotes, short headers, hints as tooltips, cards
on a phone.

- User page: a line of facts (groups, signed in, how long the password
  lasts, the IdP check, traffic of 24 hours and 30 days); *Reset rules*
  (journal: `rules.reset`; the user's changes: `rules.changed`) and
  *Disconnect* at the top. Tabs *Logins*, *Sessions*, *Traffic*,
  *Activity*. *Logins* is the portal's table, read-only, with the exit
  this node uses for each login now and every profile as a link
  (`.ovpn` with the password saved, `.cmd`, `.mobileconfig`, `.sswan`,
  `.conf`: `GET /api/users/{name}/download/{kind}?login=`, journal
  `admin.download`); a row opens its details (profile id, the rules as
  written, the networks behind other nodes, DNS, pool, widened routes).
  *IdP* below: subject, groups, the claim.
- Sessions (this node and the mesh), a user's sessions, the map's user
  panel: what each session connected with as the logins show it: *Exit*
  (with its country), *Via VPN*, *Direct*, *VPN DNS*, and "reconnect"
  when its routes are older than its rules or groups. A mesh session
  carries its exit and VPN DNS from its node (older nodes: none).
- Users: *Online*, *Checked*, *24h*, *30d*; disconnecting is on the user
  page.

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

### R1 — Rules in the policy (done)

- `policy`: the rule lists, parsing and checks; the most specific entry
  for networks (groups too); the effective profile of a login from the
  group's profile and the user's rules; "internet access" apart from
  "exactly 0.0.0.0/0" (a group's `0.0.0.0/0, !net` now gets the
  full-tunnel DNS and OpenVPN's `block-outside-dns`); `Fit`: routes
  within a limit without widening over exclusions; the name decisions
  of the DNS server (`NameRules`).
- Tests: whitelist ∩ group, exclusions over a full tunnel, the most
  specific entry, limits, service ranges.

### R2 — Storage and API (done)

- `store.User.Rules` (JSON column `rules`, written only by
  `SetUserRules`, so a revalidation never overwrites it); the session
  keeps the profile its routes came with (`Routed`) beside the current
  one (`Profile`), and the admin API shows both when they differ.
- Portal: `GET/PUT /api/me/rules`, `POST /api/me/rules/preview` (the
  logins as they would be). Admin: the rules in `GET /api/users/{name}`,
  `DELETE /api/users/{name}/rules`. Journal entries.
- Live sessions: firewall and DNS policy updated in place, no disconnect.
- DNS server: `NameRules` instead of the group's list; a whitelisted name
  inside the login's networks gets a pool address translated to its
  real one, reached through the mesh like the network itself.

### R3 — Protocols (done)

- OpenVPN `net_gateway` exclusions with `redirect-gateway` (without it a
  client of "internet less a network" had no route to the server outside
  the tunnel), no `block-outside-dns` with *has its own DNS*.
- AnyConnect routes and IKEv2 selectors: the complement within the limit,
  never widened over an exclusion; a login that does not fit is refused
  by both protocols ("too many exclusions for AnyConnect and IKEv2: merge
  them or use OpenVPN"), its IKEv2 downloads too, and the portal warns on
  save; OpenVPN keeps it.
- Windows script, `.sswan`, `.mobileconfig` from the effective profile,
  the same networks as the server's selectors.
- *Has its own DNS*: no `block-outside-dns`, no `IncludeAllNetworks`, no
  VPN interface metric on Windows.

### R4 — Excluded domains with internet access (done)

- An internet login whose user excludes names gets the gateway's DNS
  server; the DNS servers it had (the group's, `VPN_DNS` or the
  full-tunnel ones) stay its resolvers for other names, asked along its
  routes (through its exit).
- DNS server: an excluded name is resolved by this node's resolvers and
  answered with its real addresses (HTTPS/SVCB records empty), each put
  in the set `bypass` (client . address) for its TTL plus a minute, at
  least 5 minutes, at most a day. Private addresses keep the login's
  routes.
- Steering: a new connection of the client to such an address gets a
  conntrack mark and the host's routes for its whole life: the internet
  from this node, not through `vpnGateway` (counter `bypassed`). New
  rules (another profile) and the end of the session drop the client's
  elements.
- Fixed on the way: a top-level domain (`*.ru`) was saved as `ru`, which
  the next reading dropped.

### R5 — Portal and admin pages (done)

- Portal: *Not through the VPN* card (quick picks, *has its own DNS*),
  *My logins* table (components/LoginsTable.vue) with each login's
  *Rules* opened in place; every change is previewed (the table shows
  the result, a bar saves or discards); *How to set it up* beside them
  with the examples. The profiles of the protocol and platform chosen in
  *Connect* are the table's *Profiles* column; *Connect* keeps the
  instructions. Rows note "reconnect" (and "download again" for IKEv2),
  the rules' notes and addresses that go around the exit now.
- Panel: the user page's *Networks* tab shows the user's lists, the same
  table read-only and *Reset rules*; the sessions list marks "rules
  changed since", the session page shows the rules the client connected
  with and the current ones.

### R6 — Map (done)

- Networks as rows of the node cards: every node offering a network has
  its row, with the role there in short (in use, backup, down, not used)
  when it fits; the free network boxes and their ties are gone. Hovering
  a network lights it in every card; the ways of a selection, a user or a
  trace end at the rows they reach (dashed for a backup), the addresses
  seen beside them.
- Mesh sessions carry the user's own rules (`rules`: only listed, the
  names, the excluded networks, the addresses bypassing the exit now,
  `changed` when the routes are of another profile) and `internet`. A
  chip with rules gets a mark (amber: changed); the user panel shows
  them, and an internet login's reach as "internet less …". The way list
  shows an internet way less exclusions in one line (its networks in the
  tooltip).

### R7 — Docs and e2e (done)

- README and docs/authentik.md (the most specific entry in `vpnRoutes`),
  a "Personal rules" section in docs/tunnels.md (and its map paragraph
  brought up to R6).
- e2e (`E2E_RULES_GROUP`, a group with 0.0.0.0/0, and `E2E_HOME`, an
  address the client reaches without the VPN), on every protocol: an
  exclusion over the pools refused on save; a whitelist of a network and a
  site (a pool address through the VPN, other names and the internet
  outside); a full tunnel less the home network (reached outside the VPN)
  and less a VPN network (not routed, dropped with a route by hand); an
  excluded site (its real address in `bypass`, shown on the portal, leaving
  from this node while the rest goes through the exit). The user's saved
  rules are put back.
- Fixed on the way: govici's `CallStreaming` locks the VICI connection only
  while it builds the iterator, so a `load-conn` during a `list-sas` poll
  mixed their packets ("unexpected response type"), the profile did not
  load and IKEv2 logins of new profiles (a user's new rules) failed until
  the session was renewed, minutes later. Every exchange with charon is
  now serialized. And saving rules loads the new profiles' IKEv2
  connections before it answers: charon picks a login's connection when
  its IKE_SA starts, so the one loaded at the login (or by the next
  housekeeping, up to 30 s later) came too late, and an IKEv2 client
  reconnecting right after a save was refused. The e2e's AnyConnect
  connect waits for vpnc-script, which adds the routes after the address.
